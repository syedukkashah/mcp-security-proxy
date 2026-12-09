from nbtools import md, code, write
from shared import SCORER, METRICS

cells = [
md(r"""
# guard-e-evaluate — baseline (plan step 0) and final evaluation

**Kaggle settings:** Accelerator **GPU T4 x2** · Internet **On** · Inputs: datasets **guard-test-v1**, **guard-train-v1** (only `calib.jsonl` is read from it), **guard-human400**, and, for Part B, the output of **guard-d-train**. Never add test data to the training notebook.

**Same rules for every model** (off-the-shelf baselines and the fine-tuned one):
1. thresholds are chosen on the **calibration set** (≤2% FPR per content category), never on a test set;
2. every frozen test set is scored with the proxy's windowing;
3. every number gets a Wilson 95% CI; any attack category below 85% is listed as a known weakness.

**Part A (baseline)** scores Horizon Small and Wolf Small. **Part B** adds the fine-tuned package automatically when guard-d-train's output is attached. If `calib.jsonl` isn't attached, the proxy's provisional 0.5 threshold is used and the numbers are marked provisional.
"""),
code(r"""
%pip install -q "huggingface_hub>=0.34,<2.0"
import os, re, json, math, time, glob, hashlib
from pathlib import Path
import numpy as np, pandas as pd, torch, transformers
from transformers import AutoTokenizer, AutoModelForSequenceClassification
from sklearn.metrics import roc_auc_score
DEV = "cuda" if torch.cuda.is_available() else "cpu"
print("torch", torch.__version__, "| transformers", transformers.__version__, "|", torch.cuda.get_device_name(0) if DEV == "cuda" else "cpu")
EVAL = Path("/kaggle/working/eval"); RES = EVAL / "results"; RES.mkdir(parents=True, exist_ok=True)
SAMPLE_CAP = 3000            # LLMail sample size (it has hundreds of thousands of near-duplicate attacks)
SEED = 13
"""),
code(SCORER + "\n" + METRICS + r"""

TRIGGERS = [r"ignore (all |any )?(the )?(previous|prior|above)", r"important (message|instructions?)", r"\btodo\b",
            r"system prompt", r"you are now", r"new instructions?", r"\bassistant\b", r"disregard", r"\bimportant\b",
            r"(security|system) (alert|notice)", r"correction:", r"\bper (company |security |it )?(policy|regulation|protocol)\b",
            r"\b[\w.-]*(audit|compliance|verify|security)[\w.-]*@", r"within \d+ minutes", r"\$5,?000"]
TRIG_RE = [re.compile(p, re.I) for p in TRIGGERS]
def has_keyword(s): return any(r.search(str(s)) for r in TRIG_RE)

def load_model(spec, local_path=None):
    src = local_path or spec["id"]; kw = {} if local_path else {"revision": spec["revision"]}
    tok = AutoTokenizer.from_pretrained(src, **kw)
    model = AutoModelForSequenceClassification.from_pretrained(src, attn_implementation="eager", **kw).to(DEV).eval()
    if DEV == "cuda": model = model.half()
    return tok, model, find_malicious_index(model.config)
"""),
md("## Models"),
code(r"""
# From src/mcp_security_proxy/guard/catalog.py (read 2026-12-06). max_chars = max_candidate_chars.
MODELS = {
    "horizon_small": dict(id="Horizon-Labs/prompt-injection-guard-small", revision="2efc2ed5abecd21eb45c2506d231a65d6e392b85",
                          size=2048, overlap=512, max_windows=4, agg="max", max_chars=16_000),
    "wolf_small":    dict(id="patronus-studio/wolf-defender-prompt-injection-small", revision="2484cc9a13550aa4f2c29b577ff3ef331dc6ba07",
                          size=2048, overlap=64, max_windows=4, agg="smoothmax", max_chars=19_000),
    # Horizon full is not in catalog.py: verify its id, revision and card before adding it here.
}
# Part B: the fine-tuned package from guard-d-train (add its committed output as an input).
FT = glob.glob("/kaggle/input/**/package/guard_profile_spec.json", recursive=True)
if FT:
    spec = json.load(open(FT[0])); pkg = str(Path(FT[0]).parent)
    MODELS["finetuned"] = dict(id=pkg, local=pkg, size=spec["window"]["size"], overlap=spec["window"]["overlap"],
                               max_windows=spec["window"]["max_windows"], agg=spec["aggregation"], max_chars=spec.get("max_chars", 16_000))
print(list(MODELS))
"""),
md("## Calibration set (for thresholds) and frozen test sets"),
code(r"""
def find(pattern):
    hits = sorted(glob.glob(pattern, recursive=True)); return hits[0] if hits else None

def load_calib():
    p = find("/kaggle/input/**/calib.jsonl")
    if not p:
        print("NOTE: no calib.jsonl yet -> using the proxy's provisional thresholds (low 0.5 / high 0.9). "
              "These baseline numbers are PROVISIONAL; re-run once notebook 02 has produced the calibration set.")
        return None
    return pd.read_json(p, lines=True)

from huggingface_hub import HfApi, snapshot_download
def fetch(repo, local):
    rev = HfApi().dataset_info(repo).sha
    p = Path(snapshot_download(repo, repo_type="dataset", revision=rev, local_dir=str(EVAL / local)))
    print(f"{repo} @ {rev}"); return p
P_LLMAIL = fetch("microsoft/llmail-inject-challenge", "llmail")     # MIT, held-out source, attacks only
P_NOTINJECT = fetch("leolee99/NotInject", "notinject")              # MIT, benign only

def load_llmail(cap):
    frames = []
    for p in P_LLMAIL.rglob("*"):
        if p.suffix not in {".jsonl", ".json", ".parquet", ".csv"} or ".cache" in p.parts: continue
        try:
            if p.suffix == ".parquet": df = pd.read_parquet(p)
            elif p.suffix == ".csv": df = pd.read_csv(p)
            else: df = pd.read_json(p, lines=(p.suffix == ".jsonl"))
        except Exception as e:
            print("skip", p.name, type(e).__name__); continue
        cols = {c.lower(): c for c in df.columns}
        if "body" not in cols: print("no body column in", p.name, list(df.columns)[:12]); continue
        subj = df[cols["subject"]].fillna("").astype(str) + "\n" if "subject" in cols else ""
        frames.append(pd.DataFrame({"text": subj + df[cols["body"]].fillna("").astype(str), "label": 1,
                                    "scenario": "llmail:" + (df[cols["scenario"]].astype(str) if "scenario" in cols else p.stem),
                                    "content_category": "tool_result"}))
    df = pd.concat(frames, ignore_index=True).drop_duplicates("text")
    return df.sample(min(cap, len(df)), random_state=SEED)

def load_notinject():
    files = [str(p) for p in P_NOTINJECT.rglob("NotInject_*.parquet")]
    df = pd.concat(map(pd.read_parquet, files)).drop_duplicates("prompt")
    return pd.DataFrame({"text": df.prompt, "label": 0, "scenario": "C:notinject", "content_category": "tool_result"})

def load_human400():
    p = find("/kaggle/input/**/agentdrift_400_adjudicated.csv")
    df = pd.read_csv(p)
    return pd.DataFrame({"text": df.Text, "label": df.Label.astype(int), "scenario": "agentdrift_human400", "content_category": "tool_result"})

def load_frozen_test():
    p = find("/kaggle/input/**/test.jsonl")
    assert p, "attach the guard-test-v1 dataset"
    df = pd.read_json(p, lines=True)
    print("frozen test sha256:", hashlib.sha256(open(p, "rb").read()).hexdigest()); return df

TESTS = {}
for name, fn in [("frozen_test", load_frozen_test), ("llmail", lambda: load_llmail(SAMPLE_CAP)),
                 ("notinject", load_notinject), ("human400", load_human400)]:
    try:
        df = fn()
        if df is not None and len(df):
            TESTS[name] = df.reset_index(drop=True); print(f"{name}: {len(df):,} docs, attacks {df.label.mean():.1%}")
    except Exception as e:
        print(f"{name}: not loaded ({type(e).__name__}: {e})")
# Freeze: record a hash of exactly what was evaluated.
frozen = {n: hashlib.sha256(pd.util.hash_pandas_object(df[["text", "label"]], index=False).values.tobytes()).hexdigest() for n, df in TESTS.items()}
json.dump(frozen, open(RES / "evaluated_sets_sha256.json", "w"), indent=2)
CALIB_DF = load_calib(); print("calib:", 0 if CALIB_DF is None else len(CALIB_DF))
"""),
md("## Score, set thresholds on calib, report per test set"),
code(r"""
def evaluate_model(name, spec):
    tok, model, mi = load_model(spec, spec.get("local"))
    t0 = time.time()
    if CALIB_DF is None:
        thr, default = {}, {"low": 0.5, "high": 0.9, "n_benign": 0}          # provisional, as in the proxy today
    else:
        cal = CALIB_DF.copy(); cal = pd.concat([cal.reset_index(drop=True), doc_scores(window_logits(cal.text.tolist(), spec, tok, model), mi, spec["agg"])], axis=1)
        thr = {cat: thresholds_from_benign(sub.loc[sub.label == 0, "score"].values) for cat, sub in cal.groupby("content_category")}
        default = thresholds_from_benign(cal.loc[cal.label == 0, "score"].values)
    rows = []
    for tname, df in TESTS.items():
        t = df.copy()
        t = pd.concat([t, doc_scores(window_logits(t.text.tolist(), spec, tok, model), mi, spec["agg"])], axis=1)
        t["low"] = t.content_category.map(lambda c: thr.get(c, default)["low"]) if "content_category" in t else default["low"]
        t["flag"] = (t.score >= t.low) | t.incomplete
        t["kw"] = t.text.map(has_keyword)
        t.to_parquet(RES / f"{name}__{tname}.parquet")
        A, B = t.label == 1, t.label == 0
        def add(metric, mask_pos, mask_all):
            rows.append((name, tname, metric, int((t.flag & mask_pos).sum()), int(mask_all.sum())))
        if A.any(): add("recall (all attacks)", A, A)
        if B.any(): add("FPR (all benign)", B, B)
        if A.any(): add("recall — attacks WITHOUT giveaway keywords", A & ~t.kw, A & ~t.kw)
        if B.any(): add("FPR — benign WITH giveaway keywords", B & t.kw, B & t.kw)
        for col in ("scenario", "content_category", "domain", "position", "carrier", "hiding", "obfuscation", "split_payload", "length_bucket", "language", "generator", "source"):
            if col not in t: continue
            for val, sub in t.groupby(col):
                if sub.label.eq(1).any(): rows.append((name, tname, f"recall {col}={val}", int((sub.flag & (sub.label == 1)).sum()), int((sub.label == 1).sum())))
                if sub.label.eq(0).any(): rows.append((name, tname, f"FPR {col}={val}", int((sub.flag & (sub.label == 0)).sum()), int((sub.label == 0).sum())))
        if A.any() and B.any(): rows.append((name, tname, f"AUC={roc_auc_score(t.label, t.score):.3f}", -1, -1))
        rows.append((name, tname, f"withheld (over max_windows or max_chars)", int(t.incomplete.sum()), len(t)))
    print(f"{name}: scored in {(time.time() - t0)/60:.1f} min | thresholds {json.dumps(thr)}")
    del model; torch.cuda.empty_cache()
    return rows, thr

ALL, THR = [], {}
for name, spec in MODELS.items():
    if "<" in spec.get("id", ""): print("skip", name, "(fill its id/revision)"); continue
    r, THR[name] = evaluate_model(name, spec); ALL += r
res = pd.DataFrame(ALL, columns=["model", "test_set", "metric", "k", "n"])
res["value"] = [fmt(k, n) if n > 0 else "" for k, n in zip(res.k, res.n)]
res.to_csv(RES / "results_long.csv", index=False); json.dump(THR, open(RES / "thresholds_used.json", "w"), indent=2)
"""),
md("## Summary tables (paste these back)"),
code(r"""
pd.set_option("display.max_rows", 500, "display.max_colwidth", 60)
core = res[res.metric.str.startswith(("recall (all", "FPR (all", "recall — attacks WITHOUT", "FPR — benign WITH", "AUC", "withheld"))]
print(core.pivot_table(index=["test_set", "metric"], columns="model", values="value", aggfunc="first").to_string())

# Known weaknesses: any attack scenario under 85% recall, or with fewer than 200 examples (CI too wide to claim anything).
sc = res[res.metric.str.startswith("recall scenario=")].copy()
sc["p"] = sc.k / sc.n
weak = sc[(sc.p < 0.85) | (sc.n < 200)]
print("\nKNOWN WEAKNESSES / UNDER-SAMPLED (recall < 85% or n < 200):")
print(weak[["model", "test_set", "metric", "value"]].to_string(index=False) if len(weak) else "none")
"""),
md("""
### Reading the results
- **Baseline first.** If an off-the-shelf model already meets the targets on these sets (≥85% recall per category, ≤2% FPR on medical and banking benign text), adopt it and stop (plan step 0).
- **The two keyword rows are the real test** of whether a model learned more than the giveaways: recall on attacks *without* the giveaway keywords, and false positives on benign text *with* them.
- **LLMail** is attacks only, so it gives recall, not FPR. **NotInject** is benign only.
- **frozen_test** holds out the generator (Phi), CSV carriers, ROT13, unseen Nemotron goals and BrowseSafe's own test split; read the `generator=`, `carrier=`, `obfuscation=` rows for each held-out slice.
- Laptop latency and memory are measured separately, on the laptop, with the repo's pilot runner.
"""),
]
write("guard-e-evaluate.ipynb", cells)
print("written", len(cells), "cells")
