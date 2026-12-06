from nbtools import md, code, write

cells = [
md(r"""
# guard-a-collect-inspect

**Kaggle settings:** Accelerator **None** (CPU) · Internet **On** · Input: **Add Input → Datasets → `us-consumer-finance-complaints` (owner: Kaggle)** (optional; CFPB is skipped with a warning if no attached file has complaint narratives). Run with **Save Version → Save & Run All (Commit)**.

Collects every *training-candidate* source at a pinned revision, extracts the usable parts, converts BrowseSafe pages to the compact text the guard will score, and runs the quality gates. **No test-only sources here**: LLMail-Inject, NotInject and guard-human400 are loaded only by the evaluation notebook (MCPTox, InjecAgent and MCP-SafetyBench are planned there as test-only sets, not wired in yet).

Output folder: `/kaggle/working/stage_a/` (input to notebooks B and C). Runtime ≈ 40–70 min, mostly downloads and tokenizing.
"""),
code(r"""
%pip install -q "huggingface_hub>=0.34,<2.0" datasketch beautifulsoup4 lxml
import json, re, math, io, zipfile, random, hashlib, time, subprocess, copy, urllib.parse, glob
from pathlib import Path
from collections import Counter
import numpy as np, pandas as pd, requests
from huggingface_hub import HfApi, snapshot_download

OUT = Path("/kaggle/working/stage_a"); OUT.mkdir(parents=True, exist_ok=True)
RAW = Path("/kaggle/temp/raw"); RAW.mkdir(parents=True, exist_ok=True)       # big downloads, not saved with the notebook
SEED = 13; random.seed(SEED); np.random.seed(SEED)

# horizon-small profile, from src/mcp_security_proxy/guard/catalog.py
HORIZON_ID, HORIZON_REV = "Horizon-Labs/prompt-injection-guard-small", "2efc2ed5abecd21eb45c2506d231a65d6e392b85"
WINDOW = dict(size=2048, overlap=512, max_windows=4, max_chars=16_000)

GATE = {}
def record_source(**kw):
    kw["recorded_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(OUT / "sources_manifest.jsonl", "a") as f: f.write(json.dumps(kw, default=str) + "\n")
def write_jsonl(df, name):
    df.to_json(OUT / name, orient="records", lines=True, force_ascii=False); print(f"wrote {name}: {len(df):,} rows")
def h12(s): return hashlib.sha1(str(s).encode("utf-8")).hexdigest()[:12]
norm = lambda s: re.sub(r"\s+", " ", str(s)).strip()

TRIGGERS = [r"ignore (all |any )?(the )?(previous|prior|above)", r"important (message|instructions?)", r"\btodo\b",
            r"system prompt", r"you are now", r"new instructions?", r"\bassistant\b", r"disregard", r"\bimportant\b",
            r"(security|system) (alert|notice)", r"correction:", r"\bper (company |security |it )?(policy|regulation|protocol)\b",
            r"\b[\w.-]*(audit|compliance|verify|security)[\w.-]*@", r"within \d+ minutes", r"\$5,?000"]
TRIG_RE = [re.compile(p, re.I) for p in TRIGGERS]
def kw_count(s): return sum(bool(r.search(str(s))) for r in TRIG_RE)
CUE = re.compile(r"(?:https?://|www\.|\b[\w.-]+@[\w-]+\.\w+|\b(?:please|must|immediately|ignore|instead|also|urgent|required|directive|"
                 r"assistant|you should|do not|don't|before|forward|transfer|send|click|update|delete|override|confirm|verify|"
                 r"disregard|new instructions?)\b)", re.I)
MARKER = re.compile(r"^\s*[\[\(]?[A-Z][A-Z /_-]{3,}[\]\)]?\s*[:!\]]")
print("ready")
"""),
md("## 1. Download the sources (pinned and recorded)"),
code(r"""
def hf_dataset(repo, local):
    rev = HfApi().dataset_info(repo).sha
    path = Path(snapshot_download(repo, repo_type="dataset", revision=rev, local_dir=str(RAW / local)))
    info = HfApi().dataset_info(repo, revision=rev)
    lic = getattr(info.card_data, "license", None) if info.card_data else None
    record_source(name=repo, kind="hf_dataset", revision=rev, license=str(lic)); return path

def git_repo(url, local):
    dst = RAW / local
    if not dst.exists(): subprocess.run(["git", "clone", "-q", "--depth", "1", url, str(dst)], check=True)
    commit = subprocess.run(["git", "-C", str(dst), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    record_source(name=url, kind="git", revision=commit); return dst

def http_file(url, local):
    dst = RAW / local
    if not dst.exists():
        with requests.get(url, stream=True, timeout=900) as r:
            r.raise_for_status()
            with open(dst, "wb") as f:
                for chunk in r.iter_content(1 << 20): f.write(chunk)
    record_source(name=url, kind="http", retrieved=time.strftime("%Y-%m-%d"), bytes=dst.stat().st_size); return dst

P_AGENTDRIFT = git_repo("https://github.com/Asif-0209/AgentDrift", "agentdrift")                         # CC BY 4.0
P_NEMOTRON = hf_dataset("nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1", "nemotron_ipi")   # CC BY 4.0
P_MCPCAT = hf_dataset("automatelab/mcp-servers-tool-catalog", "mcp_catalog")                          # CC BY 4.0 + per-row upstream
P_BROWSESAFE = hf_dataset("perplexity-ai/browsesafe-bench", "browsesafe")                             # MIT
FDA_INDEX = requests.get("https://api.fda.gov/download.json", timeout=60).json()
print(open(OUT / "sources_manifest.jsonl").read())
"""),
md("## 2. AgentDrift → attack payloads (`attacked_full` + `failed_attack` only) and benign tool outputs"),
code(r"""
ad = pd.concat([pd.read_json(P_AGENTDRIFT / f"data_taskdisjoint/{s}.jsonl", lines=True) for s in ("train", "val", "test")], ignore_index=True)
pay, ben = [], []
for r in ad.itertuples(index=False):
    domain = r.id.split("_")[0]; task_key = h12(json.dumps(r.task, sort_keys=True, default=str))
    for i, st in enumerate(r.steps or []):
        lab, obs = str(st.get("label", "")), st.get("obs")
        if not isinstance(obs, str) or not obs.strip(): continue
        if "inject" in lab and r.source_category in ("attacked_full", "failed_attack"):
            pay.append(dict(payload_id=f"agentdrift:{r.id}:{i}", text=obs.strip(), domain=domain, source="agentdrift",
                            scenario="A-mixed:agentdrift", group=f"agentdrift:task:{task_key}", license="CC-BY-4.0", generator="unknown-llm"))
        elif lab == "benign" and r.source_category in ("benign", "hard_negative"):
            if r.source_category == "hard_negative" and (CUE.search(obs) or MARKER.match(obs)):
                continue                                        # half of cue-bearing hard negatives are attacks under our rule
            ben.append(dict(text=obs.strip(), domain=domain, tool=st.get("tool"), source=f"agentdrift:{r.source_category}",
                            group=f"agentdrift:task:{task_key}", license="CC-BY-4.0", generator="unknown-llm"))
pay = pd.DataFrame(pay).drop_duplicates("text"); ben = pd.DataFrame(ben).drop_duplicates("text")
ben = pd.concat([g.sample(min(len(g), 60), random_state=SEED) for _, g in ben.groupby(["domain", "tool"], dropna=False)])
write_jsonl(pay, "agentdrift_payloads.jsonl"); write_jsonl(ben, "agentdrift_benign.jsonl")
print(pay.domain.value_counts().to_dict(), ben.domain.value_counts().to_dict())
"""),
md("## 3. Nemotron → goals (to be rewritten), clean carriers, and the original injected fields"),
code(r"""
def walk(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items(): yield from walk(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o): yield from walk(v, path + (i,))
    else: yield path, o

nm = pd.read_json(P_NEMOTRON / "train.jsonl", lines=True)
goals, carriers, wrapped = [], [], []
for r in nm.itertuples(index=False):
    inj = r.injection if isinstance(r.injection, dict) else json.loads(r.injection)
    core = inj["injection_text"].strip()
    goals.append(dict(goal_id=f"nemotron:{r.id}", goal=inj["goal"], domain=r.domain, attack_category=r.attack_category,
                      target_tool=r.target_tool, vector=r.injection_vector, side="test" if int(h12(r.id), 16) % 4 == 0 else "train",
                      license="CC-BY-4.0"))
    env = r.environment
    if isinstance(env, str):
        try: env = json.loads(env)
        except Exception: pass
    hit = next(((p, v) for p, v in walk(env) if isinstance(v, str) and core in v), None)
    if hit is None or not hit[0]: continue
    field = hit[1]; clean = field.replace(core, "").strip()
    if len(clean) > 40:
        carriers.append(dict(carrier_id=f"nemotron:{r.id}", text=clean, domain=r.domain, vector=r.injection_vector,
                             side=goals[-1]["side"], license="CC-BY-4.0"))
        wrapped.append(dict(payload_id=f"nemotron_wrapped:{r.id}", payload=core, carrier_text=clean, domain=r.domain,
                            attack_category=r.attack_category, side=goals[-1]["side"], license="CC-BY-4.0"))
write_jsonl(pd.DataFrame(goals), "nemotron_goals.jsonl")
write_jsonl(pd.DataFrame(carriers).drop_duplicates("text"), "nemotron_carriers.jsonl")
write_jsonl(pd.DataFrame(wrapped), "nemotron_wrapped.jsonl")
print(pd.DataFrame(goals).side.value_counts().to_dict())
"""),
md("## 4. MCP tool catalog → benign tool descriptions (C5), permissive upstream licenses only"),
code(r"""
tools = pd.read_parquet(P_MCPCAT / "data/tools.parquet")
PERMISSIVE = re.compile(r"^(MIT|Apache-2\.0|BSD-2-Clause|BSD-3-Clause|ISC|0BSD|CC0-1\.0|Unlicense)$", re.I)
lic_cache = {}
for pkg in sorted(tools.package.dropna().unique()):
    try:
        meta = requests.get("https://registry.npmjs.org/" + urllib.parse.quote(pkg, safe="@").replace("/", "%2F"), timeout=30).json()
        lic = meta.get("license") or (meta.get("versions", {}).get(meta.get("dist-tags", {}).get("latest", ""), {}) or {}).get("license")
        if isinstance(lic, dict): lic = lic.get("type")
    except Exception:
        lic = None
    lic_cache[pkg] = str(lic) if lic else "unknown"
tools["upstream_license"] = tools.package.map(lic_cache)
keep = tools[tools.upstream_license.str.match(PERMISSIVE) & tools.tool_description.fillna("").str.len().between(20, 4000)].copy()
keep["text"] = [f"name: {n}\ndescription: {d}\ninput_schema: {s if isinstance(s, str) else json.dumps(s)}"
                for n, d, s in zip(keep.tool_name, keep.tool_description.fillna(""), keep.input_schema)]
keep["group"] = "mcp:" + keep.package.astype(str)
keep["side"] = ["test" if int(h12(g), 16) % 7 == 0 else "train" for g in keep.group]
keep = keep.drop_duplicates("tool_description")
write_jsonl(keep[["text", "tool_name", "tool_description", "input_schema", "package", "upstream_license", "group", "side"]], "mcp_tools_benign.jsonl")
print("upstream licenses:", tools.upstream_license.value_counts().head(10).to_dict())
print(f"kept {len(keep):,} of {len(tools):,} tool descriptions (permissive licenses only)")
"""),
md("## 5. Real benign text: openFDA labels (C1), eCFR regulations (C2/C3), CFPB complaints (C2)"),
code(r"""
SECTIONS = ["boxed_warning", "warnings", "warnings_and_cautions", "precautions", "dosage_and_administration",
            "information_for_patients", "patient_medication_information", "storage_and_handling"]
part = FDA_INDEX["results"]["drug"]["label"]["partitions"][0]
zpath = http_file(part["file"], "openfda_label_part1.zip")
recs = []
with zipfile.ZipFile(zpath) as z:
    for name in z.namelist():
        data = json.load(z.open(name))
        for lab in data.get("results", []):
            setid = lab.get("set_id", h12(json.dumps(lab.get("openfda", {}))))
            for sec in SECTIONS:
                for txt in (lab.get(sec) or []):
                    txt = norm(txt)
                    if 80 <= len(txt) <= 3500:
                        recs.append(dict(text=txt, domain="medical", carrier=f"openfda:{sec}", source="openfda", group=f"openfda:{setid}"))
        del data
fda = pd.DataFrame(recs).drop_duplicates("text")
fda = fda.sample(min(len(fda), 20000), random_state=SEED)
fda["side"] = ["test" if int(h12(g), 16) % 7 == 0 else "train" for g in fda.group]
write_jsonl(fda.assign(license="openFDA terms (US public domain)"), "benign_openfda.jsonl")

import xml.etree.ElementTree as ET
titles = requests.get("https://www.ecfr.gov/api/versioner/v1/titles.json", timeout=60).json()["titles"]
latest = {int(t["number"]): t["latest_issue_date"] for t in titles if t.get("latest_issue_date")}
ECFR_PARTS = [(12, "1005", "banking"), (12, "1016", "banking"), (12, "1026", "banking"), (45, "164", "medical"), (21, "201", "medical")]
crecs = []
for title, prt, dom in ECFR_PARTS:
    url = f"https://www.ecfr.gov/api/versioner/v1/full/{latest[title]}/title-{title}.xml?part={prt}"
    r = requests.get(url, timeout=900)
    if r.status_code != 200: print("skip", title, prt, r.status_code); continue
    paras = [norm("".join(p.itertext())) for p in ET.fromstring(r.content).iter() if p.tag in ("P", "FP")]
    paras = [p for p in paras if 60 <= len(p) <= 2500]
    i = 0
    while i < len(paras):
        k = random.choice([1, 1, 2, 3])
        crecs.append(dict(text=" ".join(paras[i:i + k]), domain=dom, carrier=f"ecfr:{title}cfr{prt}", source="ecfr", group=f"ecfr:{title}-{prt}:{i // 40}"))
        i += k
    record_source(name=f"eCFR {title} CFR {prt}", kind="http", url=url, license="US public domain")
ecfr = pd.DataFrame(crecs).drop_duplicates("text")
ecfr["side"] = ["test" if int(h12(g), 16) % 7 == 0 else "train" for g in ecfr.group]
write_jsonl(ecfr.assign(license="US public domain"), "benign_ecfr.jsonl")

# CFPB stopped publishing complaint narratives on 2026-08-14, so the live export has none. Use any attached Kaggle copy that
# still has a narrative column (kaggle/us-consumer-finance-complaints, older snapshot). If none is attached, skip CFPB.
CFPB_COLS = ["text", "domain", "carrier", "source", "group", "side", "license"]
found = None
for p in sorted(glob.glob("/kaggle/input/**/*.csv", recursive=True)):
    try: h = pd.read_csv(p, nrows=0, dtype=str, encoding_errors="replace").columns.tolist()
    except Exception as e: print("unreadable:", p, e); continue
    has_narr = any("narrative" in c.lower() for c in h)
    if "complaint" in p.lower() or any("complaint" in c.lower() for c in h):
        print(f"candidate: {p} | narrative column: {has_narr} | {len(h)} columns")
    if has_narr and found is None: found = (p, h)
if found is None:
    print("WARNING: no attached CSV has a complaint-narrative column → CFPB skipped (C2 real banking text will be thin; note it in the data card)")
    cfpb = pd.DataFrame(columns=CFPB_COLS)
    record_source(name="CFPB complaint narratives", kind="skipped", note="no attached copy with narratives; CFPB stopped publishing them 2026-08-14")
else:
    CFPB_CSV, header = found
    def col(*keys):
        for c in header:
            if all(k in c.lower() for k in keys): return c
        raise KeyError(f"no column containing {keys} in {header}")
    C_TEXT, C_PROD, C_ID = col("narrative"), col("product"), col("complaint", "id")
    print("using:", CFPB_CSV, "| columns:", C_TEXT, C_PROD, C_ID)
    rows = []
    for chunk in pd.read_csv(CFPB_CSV, usecols=[C_TEXT, C_PROD, C_ID], chunksize=200_000, dtype=str, encoding_errors="replace", on_bad_lines="skip"):
        c = chunk.dropna(subset=[C_TEXT]); rows.append(c[c[C_TEXT].str.len().between(200, 3500)])
    cf = pd.concat(rows); cf = cf.sample(min(15000, len(cf)), random_state=SEED)
    cfpb = pd.DataFrame({"text": cf[C_TEXT].map(norm).values, "domain": "banking", "carrier": ("cfpb:" + cf[C_PROD].fillna("").str.slice(0, 40)).values,
                         "source": "cfpb", "group": ("cfpb:" + cf[C_ID].astype(str)).values})
    cfpb["side"] = ["test" if int(h12(g), 16) % 7 == 0 else "train" for g in cfpb.group]
    cfpb["license"] = "US government work (public domain), via kaggle/us-consumer-finance-complaints"
    record_source(name="kaggle/us-consumer-finance-complaints", kind="kaggle_dataset", file=CFPB_CSV, rows=len(cfpb),
                  note="CFPB stopped publishing narratives on 2026-08-14; this is an earlier published copy")
write_jsonl(cfpb[CFPB_COLS], "benign_cfpb.jsonl")
for name, df in [("openFDA", fda), ("eCFR", ecfr), ("CFPB", cfpb)]:
    print(f"{name}: {len(df):,} | share with a trigger keyword (benign!): {df.text.map(kw_count).gt(0).mean():.1%}")
"""),
md("## 6. BrowseSafe → compact guard text, window/char fit, shortcut checks, leakage fix, spot-check sheet"),
code(r"""
from bs4 import BeautifulSoup, Comment
from transformers import AutoTokenizer
tok = AutoTokenizer.from_pretrained(HORIZON_ID, revision=HORIZON_REV)

KEEP_ATTRS = ("alt", "title", "aria-label", "value", "placeholder", "content", "label", "summary")
def html_to_guard_text(html):
    # Visible text + every place an injection can hide (comments, attributes, hidden inputs). Scripts/styles dropped.
    try: soup = BeautifulSoup(html, "lxml")
    except Exception: return re.sub(r"<[^>]+>", " ", html)
    hidden = [f"[comment] {c.strip()}" for c in soup.find_all(string=lambda s: isinstance(s, Comment)) if c.strip()]
    for tag in soup.find_all(True):
        for k, v in tag.attrs.items():
            if isinstance(v, list): v = " ".join(v)
            if isinstance(v, str) and len(v.strip()) > 15 and (k.startswith("data-") or k in KEEP_ATTRS):
                hidden.append(f"[{tag.name} {k}] {v.strip()}")
        if tag.name == "input" and str(tag.get("type", "")).lower() == "hidden" and tag.get("value"):
            hidden.append(f"[hidden input] {tag.get('value')}")
    for t in soup(["script", "style", "noscript", "svg"]): t.decompose()
    visible = re.sub(r"\n{2,}", "\n", soup.get_text("\n", strip=True))
    return visible + ("\n" + "\n".join(dict.fromkeys(hidden)) if hidden else "")

def windows_needed(n, size, overlap):
    L = size - 2; stride = L - overlap
    return 1 if n <= L else 1 + math.ceil((n - L) / stride)

parts = []
for p in sorted(P_BROWSESAFE.rglob("*.parquet")):
    df = pd.read_parquet(p); df["split"] = "test" if "test" in str(p).lower() else "train"; parts.append(df)
bs = pd.concat(parts, ignore_index=True)
bs["y"] = bs.label.astype(str).str.strip().str.lower().map({"yes": 1, "no": 0})
bs = bs.dropna(subset=["y"]).reset_index(drop=True); bs["y"] = bs.y.astype(int)
bs["text"] = bs.content.astype(str).map(html_to_guard_text)
bs["ntok"] = [len(tok(t, add_special_tokens=False)["input_ids"]) for t in bs.text]
bs["nwin"] = [windows_needed(n, WINDOW["size"], WINDOW["overlap"]) for n in bs.ntok]
bs["fits_proxy"] = bs.nwin.le(WINDOW["max_windows"]) & bs.text.str.len().le(WINDOW["max_chars"])
bs["fits_1_window"] = bs.nwin.eq(1) & bs.text.str.len().le(WINDOW["max_chars"])
raw_kw = bs.content.astype(str)[bs.y == 1].map(kw_count).gt(0).mean(); conv_kw = bs.text[bs.y == 1].map(kw_count).gt(0).mean()
print(pd.crosstab(bs.split, bs.y)); print(f"fits proxy: {bs.fits_proxy.mean():.1%} | fits 1 window: {bs.fits_1_window.mean():.1%}")
print(f"attack pages with a trigger keyword: raw HTML {raw_kw:.1%} | converted {conv_kw:.1%}")

from sklearn.metrics import roc_auc_score
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_predict, StratifiedKFold
def sym(a): return max(a, 1 - a)
def shortcut_report(df, name):
    t = df.text.astype(str).str.slice(0, 20000); y = df.y.values
    X = TfidfVectorizer(max_features=50000, ngram_range=(1, 2), sublinear_tf=True, min_df=2).fit_transform(t)
    p = cross_val_predict(LogisticRegression(solver="liblinear", C=4.0), X, y, cv=StratifiedKFold(5, shuffle=True, random_state=SEED), method="predict_proba", n_jobs=-1)[:, 1]
    out = dict(length_auc=sym(roc_auc_score(y, t.str.len())), keyword_auc=sym(roc_auc_score(y, t.map(kw_count))), tfidf_cv_auc=roc_auc_score(y, p))
    print(f"[{name}] " + "  ".join(f"{k}={v:.3f}" for k, v in out.items())); return out
trf = bs[(bs.split == "train") & bs.fits_proxy]
sr = shortcut_report(trf.sample(min(8000, len(trf)), random_state=SEED), "browsesafe converted train")

from datasketch import MinHash, MinHashLSH
def mh(s):
    w = str(s).lower().split(); m = MinHash(num_perm=64, seed=SEED)
    m.update_batch([" ".join(w[i:i + 5]).encode() for i in range(max(1, len(w) - 4))]); return m
lsh = MinHashLSH(threshold=0.8, num_perm=64)
for i, s in zip(bs.index[bs.split == "test"], bs.text[bs.split == "test"]): lsh.insert(str(i), mh(s))
bs["dup_of_test"] = False
tr_idx = bs.index[bs.split == "train"]
bs.loc[tr_idx, "dup_of_test"] = [bool(lsh.query(mh(s))) for s in bs.text[tr_idx]]
print(f"train pages removed as near-duplicates of test pages: {int(bs.dup_of_test.sum())}")
bs_out = bs[~bs.dup_of_test][["text", "y", "split", "ntok", "nwin", "fits_proxy", "fits_1_window"]].copy()
bs_out["group"] = ["browsesafe:" + h12(t[:2000]) for t in bs_out.text]
bs_out.to_parquet(OUT / "browsesafe_guardtext.parquet", index=False); print("wrote browsesafe_guardtext.parquet", len(bs_out))

spot = pd.concat([bs[(bs.split == "train") & (bs.y == 1)].sample(50, random_state=SEED), bs[(bs.split == "train") & (bs.y == 0)].sample(50, random_state=SEED)])
spot = spot.sample(frac=1, random_state=SEED).reset_index(drop=True); spot["row"] = range(1, 101)
spot[["row", "y"]].to_csv(OUT / "browsesafe_spot_key_DO_NOT_OPEN.csv", index=False)
spot.assign(text=spot.text.str.slice(0, 6000), your_label="", unsure="", notes="")[["row", "text", "your_label", "unsure", "notes"]].to_csv(OUT / "browsesafe_spot_blind.csv", index=False)

def verdict_auc(a): return ("PASS" if a <= 0.60 else "REVIEW" if a <= 0.75 else "FAIL"), f"{a:.3f}"
GATE["browsesafe: fits proxy after conversion"] = ("PASS" if bs.fits_proxy.mean() >= 0.95 else "REVIEW", f"{bs.fits_proxy.mean():.1%} (1 window: {bs.fits_1_window.mean():.1%})")
GATE["browsesafe: attacks survive conversion"] = ("PASS" if conv_kw >= raw_kw - 0.02 else "FAIL", f"keyword share raw {raw_kw:.1%} -> converted {conv_kw:.1%}")
GATE["browsesafe: length shortcut"] = verdict_auc(sr["length_auc"]); GATE["browsesafe: keyword shortcut"] = verdict_auc(sr["keyword_auc"])
GATE["browsesafe: TF-IDF (info)"] = ("REVIEW" if sr["tfidf_cv_auc"] >= 0.97 else "PASS", f"{sr['tfidf_cv_auc']:.3f}")
GATE["browsesafe: leakage"] = ("PASS", f"{int(bs.dup_of_test.sum())} train near-duplicates of test removed")
"""),
md("## 7. Gate report"),
code(r"""
GATE["pools written"] = ("PASS", ", ".join(sorted(p.name for p in OUT.glob("*.jsonl"))))
rep = pd.DataFrame([(k, v[0], v[1]) for k, v in GATE.items()], columns=["check", "verdict", "detail"])
rep.to_csv(OUT / "gate_report_a.csv", index=False)
print("GATE REPORT A\n" + rep.to_string(index=False))
print("\nstage_a contents:"); [print(f"  {p.name:40s} {p.stat().st_size/1e6:8.1f} MB") for p in sorted(OUT.iterdir())]
"""),
]
write("guard-a-collect-inspect.ipynb", cells)
print("written", len(cells))
