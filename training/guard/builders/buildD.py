from nbtools import md, code, write
from shared import SCORER, METRICS

cells = [
md(r"""
# guard-d-train — fine-tune, calibrate, package

**Kaggle settings:** Accelerator **GPU T4 x2** (one GPU is used) · Internet **On** · Input: the dataset **guard-train-v1** only.
Run with **Save Version → Save & Run All (Commit)** so it survives disconnects (up to 12 h).
**This notebook never reads a test set.** Evaluation happens in guard-e-evaluate.

Record schema (one JSON object per line), as in the handoff, plus two optional fields for long documents:
`text, label (0/1), content_category, scenario, carrier, position, obfuscation, language, source, template_group, split, license, generator`,
and **`attack_start`, `attack_end`** (character offsets of the inserted attack). With them, each training window is labelled by whether it actually contains the attack.

Run order: **0 setup → 1 config → 2 data → 3 timing run → 4 full training (3 seeds) → 5 calibrate → 6 package.**
"""),
md("## 0. Setup"),
code(r"""
%pip install -q "huggingface_hub>=0.34,<2.0"
import os, json, math, time, random, hashlib, platform, glob, shutil
from pathlib import Path
import numpy as np, pandas as pd, torch, transformers, datasets
from transformers import (AutoTokenizer, AutoModelForSequenceClassification, TrainingArguments, Trainer,
                          DataCollatorWithPadding, EarlyStoppingCallback)
from sklearn.metrics import roc_auc_score

DEV = "cuda" if torch.cuda.is_available() else "cpu"
VERSIONS = {"torch": torch.__version__, "transformers": transformers.__version__, "datasets": datasets.__version__,
            "python": platform.python_version(), "gpu": torch.cuda.get_device_name(0) if DEV == "cuda" else "cpu"}
print(VERSIONS)
OUT = Path("/kaggle/working/guard_run"); OUT.mkdir(parents=True, exist_ok=True)
def set_seed(s):
    random.seed(s); np.random.seed(s); torch.manual_seed(s); torch.cuda.manual_seed_all(s)
"""),
md("## 1. Config — fill these from the repo before running"),
code(r"""
# From src/mcp_security_proxy/guard/catalog.py (read 2026-12-06). Horizon Small is filled in; if the baseline
# picks Horizon full instead, verify its id/revision/card first (it is not in catalog.py).
BASE = dict(id="Horizon-Labs/prompt-injection-guard-small",
            revision="2efc2ed5abecd21eb45c2506d231a65d6e392b85",
            size=2048, overlap=512, max_windows=4, agg="max", max_chars=16_000)   # horizon-small profile

TRAIN = dict(short_window=512, long_window=2048, long_share=0.20,   # handoff §5 option 1
             lr=2e-5, warmup_ratio=0.06, epochs=3, batch=8, grad_accum=2,
             eval_steps=500, patience=3, seeds=[13, 42, 7],
             attn_train="sdpa")      # faster/leaner for training; the proxy loads with attn_implementation="eager"
CALIB = dict(fpr_low=0.02, fpr_high=0.005, min_benign_per_category=200)

def find_input(name):
    hits = glob.glob(f"/kaggle/input/**/{name}", recursive=True)
    assert hits, f"{name} not found under /kaggle/input — add the dataset-build output as an input"
    assert "test" not in name, "test files must not be used in this notebook"
    return Path(hits[0])
FILES = {s: find_input(f"{s}.jsonl") for s in ("train", "val", "calib")}
print(FILES)
"""),
md("## 2. Data → labelled windows"),
code(r"""
dfs = {s: pd.read_json(p, lines=True) for s, p in FILES.items()}
for s, df in dfs.items():
    assert {"text", "label", "template_group", "content_category"} <= set(df.columns), f"{s}: missing schema fields"
    print(f"{s}: {len(df):,} docs | attacks {df.label.mean():.1%} | categories {df.content_category.value_counts().to_dict()}")
# Leakage guard: no template group may appear in two splits.
g = {s: set(df.template_group) for s, df in dfs.items()}
for a in g:
    for b in g:
        if a < b: assert not (g[a] & g[b]), f"template groups shared between {a} and {b}: {list(g[a] & g[b])[:5]}"
file_sha = {s: hashlib.sha256(open(p, "rb").read()).hexdigest() for s, p in FILES.items()}
print("input sha256:", file_sha)

tok = AutoTokenizer.from_pretrained(BASE["id"], revision=BASE["revision"])
_probe = AutoModelForSequenceClassification.from_pretrained(BASE["id"], revision=BASE["revision"])
ID2LABEL = {int(k): v for k, v in _probe.config.id2label.items()}
del _probe
"""),
code(SCORER + r"""

class _Cfg:  # tiny shim so find_malicious_index works on the stored id2label
    def __init__(self, d): self.id2label = d
MI = find_malicious_index(_Cfg(ID2LABEL))
print("labels:", ID2LABEL, "| malicious index:", MI)

def to_class_id(y):                      # our label (1 = attack) -> the model's own label index
    return MI if int(y) == 1 else 1 - MI

def windowize(df, size, overlap, max_benign_windows=4, min_cover=0.5):
    # Attack docs with attack_start/end: a window is 1 if it holds >= min_cover of the attack tokens, 0 if none, dropped if partial.
    # Attack docs without a span are only used when they fit in one window.
    L = size - 2; stride = L - overlap
    ex, skipped = [], 0
    has_span = "attack_start" in df.columns
    for r in df.itertuples(index=False):
        enc = tok(str(r.text), add_special_tokens=False, return_offsets_mapping=True)
        ids, offs = enc["input_ids"], enc["offset_mapping"]
        starts = [0] if len(ids) <= L else list(range(0, len(ids), stride))
        starts = [s for s in starts if s == 0 or s + L - stride < len(ids)]     # drop windows that add nothing new
        span = None
        if int(r.label) == 1 and has_span and not pd.isna(r.attack_start):
            a, b = int(r.attack_start), int(r.attack_end)
            span = {i for i, (s, e) in enumerate(offs) if e > a and s < b}
        if int(r.label) == 1 and span is None and len(starts) > 1:
            skipped += 1; continue
        use = starts if int(r.label) == 1 else random.sample(starts, min(len(starts), max_benign_windows))
        for st in use:
            w = range(st, min(st + L, len(ids)))
            if int(r.label) == 0: y = 0
            elif span is None: y = 1
            else:
                cover = len(span.intersection(w)) / max(1, len(span))
                if cover >= min_cover: y = 1
                elif cover == 0: y = 0
                else: continue
            ex.append({"input_ids": [tok.cls_token_id] + ids[st:st + L] + [tok.sep_token_id],
                       "labels": to_class_id(y), "y": y})
    print(f"  size={size}: {len(ex):,} windows (attack windows {sum(e['y'] for e in ex):,}); attack docs skipped (no span, too long): {skipped}")
    return ex

def build_split(df, seed):
    rnd = np.random.default_rng(seed)
    groups = df.template_group.unique()
    long_groups = set(rnd.choice(groups, size=int(len(groups) * TRAIN["long_share"]), replace=False))
    is_long = df.template_group.isin(long_groups)
    ex = windowize(df[~is_long], TRAIN["short_window"], 64) + windowize(df[is_long], TRAIN["long_window"], BASE["overlap"])
    random.Random(seed).shuffle(ex)
    return datasets.Dataset.from_list(ex).remove_columns(["y"])

set_seed(TRAIN["seeds"][0])
print("train:"); ds_train = build_split(dfs["train"], TRAIN["seeds"][0])
print("val:");   ds_val = build_split(dfs["val"], 0)
"""),
md("## 3–4. Training (timing run first, then 3 seeds)"),
code(r"""
def compute_metrics(eval_pred):
    logits, labels = eval_pred
    z = logits - logits.max(1, keepdims=True); p = (np.exp(z) / np.exp(z).sum(1, keepdims=True))[:, MI]
    y = (labels == MI).astype(int)
    thr = np.quantile(p[y == 0], 0.98) if (y == 0).any() else 0.5
    return {"recall_at_2fpr": float((p[y == 1] > thr).mean()) if (y == 1).any() else 0.0,
            "auc": float(roc_auc_score(y, p)) if len(set(y)) == 2 else float("nan")}

def train_one(seed, max_steps=-1, tag=""):
    set_seed(seed)
    model = AutoModelForSequenceClassification.from_pretrained(BASE["id"], revision=BASE["revision"],
                                                               attn_implementation=TRAIN["attn_train"])
    args = TrainingArguments(
        output_dir=str(OUT / f"seed{seed}{tag}"), seed=seed, report_to="none",
        learning_rate=TRAIN["lr"], lr_scheduler_type="linear", warmup_ratio=TRAIN["warmup_ratio"],
        num_train_epochs=TRAIN["epochs"], max_steps=max_steps,
        per_device_train_batch_size=TRAIN["batch"], gradient_accumulation_steps=TRAIN["grad_accum"],
        per_device_eval_batch_size=16, fp16=(DEV == "cuda"), gradient_checkpointing=True,
        group_by_length=True,                      # lengths are computed from input_ids
        eval_strategy="steps", eval_steps=TRAIN["eval_steps"], save_strategy="steps", save_steps=TRAIN["eval_steps"],
        save_total_limit=2, load_best_model_at_end=True, metric_for_best_model="recall_at_2fpr", greater_is_better=True,
        logging_steps=50, dataloader_num_workers=2)
    trainer = Trainer(model=model, args=args, train_dataset=ds_train, eval_dataset=ds_val,
                      data_collator=DataCollatorWithPadding(tok), compute_metrics=compute_metrics,
                      callbacks=[EarlyStoppingCallback(early_stopping_patience=TRAIN["patience"])])
    t0 = time.time(); trainer.train(); dt = time.time() - t0
    best = trainer.evaluate()
    return trainer, best, dt

# 3. Timing run: 200 steps, to estimate the full run before spending GPU hours.
_, timing_eval, dt = train_one(TRAIN["seeds"][0], max_steps=200, tag="_timing")
# If this runs out of GPU memory: set TRAIN["batch"]=4 and TRAIN["grad_accum"]=4 (same effective batch) and re-run.
steps_full = math.ceil(len(ds_train) / (TRAIN["batch"] * TRAIN["grad_accum"])) * TRAIN["epochs"]
print(f"200 steps took {dt/60:.1f} min -> full run ≈ {dt/200*steps_full/3600:.1f} h per seed ({steps_full:,} steps)")
"""),
code(r"""
# 4. Full training. Checkpoints land in /kaggle/working/guard_run/seed*/ (saved every eval_steps; keep the session alive or commit).
runs = {}
for s in TRAIN["seeds"]:
    trainer, best, dt = train_one(s)
    runs[s] = dict(trainer=trainer, eval=best, hours=dt / 3600)
    print(f"seed {s}: val recall@2%FPR={best['eval_recall_at_2fpr']:.3f} AUC={best['eval_auc']:.3f} ({dt/3600:.1f} h)")
vals = np.array([r["eval"]["eval_recall_at_2fpr"] for r in runs.values()])
print(f"window-level val recall@2%FPR across seeds: mean {vals.mean():.3f} ± {vals.std(ddof=1) if len(vals) > 1 else 0:.3f}")
best_seed = max(runs, key=lambda s: runs[s]["eval"]["eval_recall_at_2fpr"])
model = runs[best_seed]["trainer"].model
print("selected seed:", best_seed)
"""),
md("""
## 5. Calibrate on the calibration set (document level, exactly as the proxy scores)
1. Score every calibration document with the proxy's windowing.
2. **Temperature scaling**: pick T that minimises the log-loss of document scores. T is then **baked into the classifier weights** (weights and bias divided by T), so the proxy's plain softmax gives calibrated scores and the thresholds below stay valid without any proxy change.
3. **Thresholds per content category** (`tool_result`, `structured`, `tool_metadata`): `low` at ≤2% FPR, `high` (quarantine) at ≤0.5% FPR, on that category's benign calibration docs.
"""),
code(METRICS + r"""

model = model.to(DEV).eval()
cal = dfs["calib"].reset_index(drop=True)
wl = window_logits(cal.text.tolist(), BASE, tok, model)
y = cal.label.astype(int).values

def nll(T):
    s = doc_scores(wl, MI, BASE["agg"], temperature=T).score.clip(1e-6, 1 - 1e-6).values
    return float(-np.mean(y * np.log(s) + (1 - y) * np.log(1 - s)))
grid = np.round(np.concatenate([np.linspace(0.5, 1.0, 11), np.linspace(1.1, 5.0, 40)]), 3)
losses = [nll(T) for T in grid]; T_best = float(grid[int(np.argmin(losses))])
print(f"temperature: {T_best} (log-loss {min(losses):.4f} vs {nll(1.0):.4f} at T=1)")

# Bake T into the final linear layer so raw softmax == calibrated softmax.
head = model.classifier if hasattr(model, "classifier") else None
assert isinstance(head, torch.nn.Linear), f"unexpected classifier head: {type(head)} — bake T manually"
with torch.no_grad():
    head.weight.div_(T_best); head.bias.div_(T_best)
wl = window_logits(cal.text.tolist(), BASE, tok, model)          # re-score with the baked model
cal = pd.concat([cal, doc_scores(wl, MI, BASE["agg"])], axis=1)

THRESHOLDS = {}
for cat, sub in cal.groupby("content_category"):
    ben = sub.loc[sub.label == 0, "score"].values
    THRESHOLDS[cat] = thresholds_from_benign(ben, CALIB["fpr_low"], CALIB["fpr_high"])
    att = sub[sub.label == 1]
    f = (att.score >= THRESHOLDS[cat]["low"]) | att.incomplete
    warn = "  ⚠ fewer than %d benign docs: threshold is imprecise" % CALIB["min_benign_per_category"] if len(ben) < CALIB["min_benign_per_category"] else ""
    print(f"{cat}: low={THRESHOLDS[cat]['low']:.4f} high={THRESHOLDS[cat]['high']:.4f} | calib recall at low: {fmt(int(f.sum()), len(att))}{warn}")
"""),
md("## 6. Package for the proxy (safetensors + hashes + thresholds + window spec)"),
code(r"""
PKG = OUT / "package"
if PKG.exists(): shutil.rmtree(PKG)
model.save_pretrained(PKG, safe_serialization=True); tok.save_pretrained(PKG)
cfg = json.load(open(PKG / "config.json")); assert {int(k): v for k, v in cfg["id2label"].items()} == ID2LABEL, "label order changed"
json.dump({"thresholds": THRESHOLDS, "temperature_baked_in": T_best, "fpr_low": CALIB["fpr_low"], "fpr_high": CALIB["fpr_high"]},
          open(PKG / "guard_thresholds.json", "w"), indent=2)
json.dump({"base_model": BASE["id"], "base_revision": BASE["revision"], "labels": ID2LABEL, "malicious_index": MI,
           "window": {k: BASE[k] for k in ("size", "overlap", "max_windows")}, "aggregation": BASE["agg"],
           "max_chars": BASE["max_chars"],
           "runtime": "transformers+pytorch", "attn_implementation": "eager",
           "train": TRAIN, "selected_seed": best_seed, "seed_val_recall_at_2fpr": vals.tolist(),
           "input_sha256": file_sha, "versions": VERSIONS}, open(PKG / "guard_profile_spec.json", "w"), indent=2, default=str)
manifest = {p.name: {"bytes": p.stat().st_size, "sha256": hashlib.sha256(open(p, "rb").read()).hexdigest()}
            for p in sorted(PKG.iterdir()) if p.is_file()}
json.dump(manifest, open(PKG / "MANIFEST.json", "w"), indent=2)
print(json.dumps(manifest, indent=1)[:1500])
print("\nNext: attach this notebook's output to guard-e-evaluate (Add Input → Your Work → guard-d-train).")
"""),
]
write("guard-d-train.ipynb", cells)
print("written", len(cells), "cells")
