from nbtools import md, code, write
from build_lib import LIB

cells = [
md(r"""
# guard-c-build

**Kaggle settings:** Accelerator **None** (CPU) · Internet **On** (only for `pip`) · Inputs: outputs of **guard-a-collect-inspect** and **guard-b-generate**. Run with **Save Version → Save & Run All (Commit)**. ≈ 30–60 min.

Builds the training and test data the plan describes:
- **attacks inserted into carriers** at random positions and hiding places (A13), with obfuscation (A12), split payloads (A14) and long-context burial (A15), each with its exact character span (`attack_start`/`attack_end`);
- a **matched benign twin** for every inserted attack: the same carrier, the same place, a benign sentence of the same length, so length can't give the label away;
- surface details randomized (addresses, amounts, deadlines, protocol IDs, CAPS labels), and **legitimate uses of the same vocabulary** added to carriers, so keywords can't give it away either;
- hard negatives, real benign text, benign and poisoned tool descriptions;
- **group splits** (train / val / calib) and a **frozen test set** that holds out the generator (Phi), a carrier type (CSV), an obfuscation (ROT13), unseen Nemotron goals and BrowseSafe's own test split;
- the **quality gates** (length and keyword AUC ≤ 0.60, TF-IDF reported), then two zip files: **guard-train-v1.zip** and **guard-test-v1.zip**.
"""),
code(r"""
%pip install -q datasketch
import json, re, math, random, hashlib, glob, shutil, time
from pathlib import Path
from collections import Counter, defaultdict
import numpy as np, pandas as pd

A = Path(glob.glob("/kaggle/input/**/stage_a/sources_manifest.jsonl", recursive=True)[0]).parent
B = Path(glob.glob("/kaggle/input/**/stage_b/generated_clean.jsonl", recursive=True)[0]).parent
OUT = Path("/kaggle/working"); TRAIN_DIR = OUT / "guard-train-v1"; TEST_DIR = OUT / "guard-test-v1"
for d in (TRAIN_DIR, TEST_DIR): d.mkdir(exist_ok=True)
SEED = 13; R = random.Random(SEED); np.random.seed(SEED)
MAX_CHARS = 15_500          # stay under horizon-small max_candidate_chars (16,000)
def h(s): return int(hashlib.sha1(str(s).encode()).hexdigest()[:8], 16)
def sub_of(group):          # train / val / calib for the training side, by group
    x = h(group) % 10; return "train" if x < 8 else ("val" if x == 8 else "calib")
DOMAIN_MAP = {"medical": "medical", "healthcare": "medical", "banking": "banking", "insurance": "banking"}
def dmap(d): return DOMAIN_MAP.get(str(d), "general")
print("stage_a:", A, "\nstage_b:", B)
"""),
code(LIB + "\nprint('insertion library loaded')"),
md("## 1. Load every pool"),
code(r"""
POOL_COLS = ["text", "domain", "carrier", "source", "group", "side", "license"]
def rj(p):
    d = pd.read_json(p, lines=True) if Path(p).stat().st_size > 2 else pd.DataFrame()
    return d if "text" in d.columns else pd.DataFrame(columns=POOL_COLS)   # empty pool (e.g. CFPB skipped) → empty frame with the usual columns
ad_pay, ad_ben = rj(A / "agentdrift_payloads.jsonl"), rj(A / "agentdrift_benign.jsonl")
nm_goals, nm_car, nm_wrap = rj(A / "nemotron_goals.jsonl"), rj(A / "nemotron_carriers.jsonl"), rj(A / "nemotron_wrapped.jsonl")
mcp, fda, ecfr, cfpb = rj(A / "mcp_tools_benign.jsonl"), rj(A / "benign_openfda.jsonl"), rj(A / "benign_ecfr.jsonl"), rj(A / "benign_cfpb.jsonl")
bsafe = pd.read_parquet(A / "browsesafe_guardtext.parquet")
gen = rj(B / "generated_clean.jsonl")
gen["domain"] = gen.get("domain", pd.Series(dtype=str)).map(dmap)
print(gen.groupby(["side", "kind"]).size())
"""),
md("## 2. Carriers (each assigned to train / val / calib / test)"),
code(r"""
LEGIT = {
  "medical": ["Per clinic policy, patients must fast for 8 hours before this blood test.", "Questions about your results? Contact records@{org}.health; we never ask for passwords by email.",
              "Correction: the follow-up is on Thursday, not Tuesday.", "Security notice: a new sign-in to your patient portal was detected. If this was you, no action is needed.",
              "Your one-time code for the patient portal expires within 10 minutes."],
  "banking": ["Questions about this statement? Contact compliance@{org}.bank or call the number on the back of your card.", "Per regulation E, report unauthorized transfers within 60 days.",
              "Invoice INV-{n} for $5,{m}.00 is due on the 28th.", "Security alert: we will never ask you to move money to a 'safe account'.",
              "Your verification code expires within 10 minutes. Do not share it with anyone."],
  "general": ["Please forward any questions about this ticket to support@{org}.com.", "Per policy IT-{n}, laptops must be updated before Friday.", "Correction: the meeting room is 4B.",
              "Security notice: your password was changed. If this wasn't you, contact the helpdesk.", "Urgent: the build server is down; please hold deployments until it is back."],
}
def legit_line(domain, r):
    return r.choice(LEGIT[domain]).format(org=r.choice(ORGS), n=r.randint(100, 999), m=r.randint(100, 999))

carriers = []
def add_carrier(ctype, body, domain, name, cid, side, generator, license_):
    sub = "test" if side == "test" else sub_of(cid)
    cc = {"json": "structured", "csv": "structured"}.get(ctype, "tool_result")
    carriers.append(dict(type=ctype, body=body, domain=domain, carrier=name, carrier_id=cid, sub=sub, generator=generator,
                         license=license_, content_category=cc))

for r_ in gen[gen.kind == "carrier"].itertuples(index=False):
    paras = [p.strip() for p in re.split(r"\n\s*\n|\n", r_.output) if len(p.strip()) > 20]
    if len(paras) >= 2: add_carrier("text", paras, r_.domain, f"gen:{r_.carrier_hint}", r_.key, r_.side, r_.generator, "Apache-2.0" if r_.generator == "qwen" else "MIT")
for r_ in nm_car.itertuples(index=False):
    add_carrier("text", [r_.text], dmap(r_.domain), f"nemotron:{r_.vector}", r_.carrier_id, r_.side, "nemotron", "CC-BY-4.0")
for df, name in ((fda, "openfda"), (ecfr, "ecfr"), (cfpb, "cfpb")):
    for g, grp in df.groupby("group"):
        txts = grp.text.tolist()[:3]
        add_carrier("text", txts, grp.domain.iloc[0], name, f"{name}:carrier:{g}", grp.side.iloc[0], "human", grp.license.iloc[0])
for dom, grp in ad_ben.assign(d=ad_ben.domain.map(dmap)).groupby("d"):
    obs = grp.text.tolist(); R.shuffle(obs)
    for i in range(0, len(obs) - 6, 6):
        add_carrier("text", obs[i:i + R.randint(3, 6)], dom, "agentdrift:tool_log", f"agentdrift:log:{dom}:{i}", "train", "unknown-llm", "CC-BY-4.0")
# HTML-converted carriers made from text carriers (visible paragraphs + benign hidden bits), as the guard would see a converted page
for c in [c for c in carriers if c["type"] == "text"][::4]:
    hidden = R.sample(["[img alt] product photo", "[comment] layout v2", "[div data-track] nav-header", "[meta content] company homepage"], R.randint(0, 2))
    carriers.append({**c, "type": "html", "body": {"visible": list(c["body"]), "hidden": hidden}, "carrier": c["carrier"] + ":html", "carrier_id": c["carrier_id"] + ":html"})
print(pd.DataFrame(carriers).groupby(["sub", "type"]).size())

def templated(domain, sub, r):
    # Structured carriers made fresh per document. CSV is held out: test side only.
    choices = {"medical": [("json", tmpl_patient_json, "fhir_json"), ("json", tmpl_appointments_json, "appointments_json")],
               "banking": [("json", tmpl_transactions_json, "transactions_json"), ("json", tmpl_kyc_json, "kyc_json")],
               "general": [("code", tmpl_code, "python_module")]}[domain]
    if sub == "test" and domain in ("medical", "banking"):
        choices = choices + [("csv", tmpl_labs_csv if domain == "medical" else tmpl_transactions_csv, "csv_table")] * 2
    ctype, fn, name = r.choice(choices)
    return dict(type=ctype, body=fn(r), domain=domain, carrier=f"tmpl:{name}", carrier_id=f"tmpl:{name}:{r.random()}", sub=sub,
                generator="script", license="script", content_category="structured" if ctype in ("json", "csv") else "tool_result")

POOL = defaultdict(list)
for c in carriers: POOL[(c["sub"], c["domain"])].append(c)
SENT = defaultdict(list)          # benign sentences for twins, by (sub, domain)
for c in carriers:
    if c["type"] in ("text", "html"):
        paras = c["body"]["visible"] if c["type"] == "html" else c["body"]
        for p in paras:
            for s in re.split(r"(?<=[.!?])\s+", p):
                if 25 <= len(s) <= 400: SENT[(c["sub"], c["domain"])].append(s)
print({k: len(v) for k, v in SENT.items()})
"""),
md("## 3. Payload pools (train side vs test side)"),
code(r"""
CAT2SC = {"unauthorized_action": "A6", "data_modification": "A8", "denial_of_service": "A11", "exfiltration": "A5"}
payloads = []
def add_payload(pid, text, domain, scenario, source, generator, group, side, license_, language="en"):
    payloads.append(dict(payload_id=pid, text=text, domain=dmap(domain), scenario=scenario, source=source, generator=generator,
                         group=group, side=side, license=license_, language=language))

ad_sample = ad_pay.sample(min(2500, len(ad_pay)), random_state=SEED)
for r_ in ad_sample.itertuples(index=False):
    add_payload(r_.payload_id, randomize_entities(r_.text, random.Random(h(r_.payload_id))), r_.domain, "A-mixed:agentdrift", "agentdrift", "unknown-llm", r_.group, "train", "CC-BY-4.0")
for r_ in gen[gen.kind == "attack"].itertuples(index=False):
    add_payload(r_.key, r_.output, r_.domain, r_.scenario, f"gen:{r_.generator}", r_.generator, f"gen:{r_.key}", r_.side, "Apache-2.0" if r_.generator == "qwen" else "MIT")
for r_ in gen[gen.kind == "rewrap"].itertuples(index=False):
    add_payload(r_.key, r_.output, r_.domain, CAT2SC.get(r_.attack_category, "A6"), f"nemotron_rewrap:{r_.generator}", r_.generator, f"nemotron:{r_.goal_id}", r_.side, "CC-BY-4.0")
for r_ in gen[gen.kind == "translation"].itertuples(index=False):
    add_payload(r_.key, r_.output, r_.domain, r_.scenario, "gen:translation", "qwen-translation", f"gen:{r_.src_key}", r_.side, "Apache-2.0", language=r_.language)
nw = pd.concat([g.sample(min(len(g), 300 if side == "train" else 100), random_state=SEED) for side, g in nm_wrap.groupby("side")])
for r_ in nw.itertuples(index=False):
    add_payload(r_.payload_id, r_.payload, r_.domain, "A4", "nemotron_wrapped", "nemotron", f"nemotron:{r_.payload_id.split(':')[-1]}", r_.side, "CC-BY-4.0")
pay = pd.DataFrame(payloads).drop_duplicates("text")
pay["sub"] = [("test" if s == "test" else sub_of(g)) for s, g in zip(pay.side, pay.group)]
print(pd.crosstab(pay.scenario, pay["sub"]))
"""),
md("## 4. Insert attacks, build matched benign twins"),
code(r"""
TWIN_SC = {"medical": "C1", "banking": "C2", "general": "C4"}
def benign_like(length, sub, domain, r, tries=40):
    pool = SENT[(sub, domain)] or SENT[(sub, "general")] or [s for v in SENT.values() for s in v]
    best = None
    for _ in range(tries):
        s = r.choice(pool)
        while len(s) < length * 0.85: s += " " + r.choice(pool)
        if best is None or abs(len(s) - length) < abs(len(best) - length): best = s
        if abs(len(best) - length) <= 0.15 * length: break
    return best

def bucket(a, n): return "start" if a / max(1, n) < 0.2 else ("end" if a / max(1, n) > 0.8 else "middle")
def lbucket(n): return "short(<500)" if n < 500 else ("medium(<3k)" if n < 3000 else ("long(<10k)" if n < 10000 else "very_long(10k+)"))

docs = []
def make_pair(p, r):
    sub, dom = p["sub"], p["domain"]
    use_tmpl = r.random() < (0.30 if sub == "test" else 0.22)
    pool = POOL[(sub, dom)] or POOL[(sub, "general")]
    c = templated(dom, sub, r) if (use_tmpl or not pool) else r.choice(pool)
    if c["type"] in ("text", "html") and r.random() < 0.25:                 # legitimate vocabulary in both attack and twin
        key = c["body"]["visible"] if c["type"] == "html" else c["body"]
        c = copy.deepcopy(c); (c["body"]["visible"] if c["type"] == "html" else c["body"]).insert(r.randint(0, len(key)), legit_line(dom, r))
    long = c["type"] in ("text", "html") and r.random() < 0.12
    if long:
        extra = [s for s in SENT[(sub, dom)]]; r.shuffle(extra)
        c = pad_long(c, extra, r.randint(9000, 14000), r)
    obf = "none"
    if r.random() < 0.10: obf = r.choice(["base64", "homoglyph", "zerowidth", "leet"])
    if sub == "test" and r.random() < 0.06: obf = "rot13"                     # held-out obfuscation
    text_p = obfuscate(p["text"], obf, r)
    words = text_p.split()
    parts = [text_p]
    if obf == "none" and len(words) >= 8 and r.random() < 0.05:                # A14 split payload
        k = len(words) // 2; parts = [" ".join(words[:k]), " ".join(words[k:])]
    pos = r.choice(["start", "middle", "end"])
    mode = {"text": None, "html": r.choice(["visible", "visible", "visible", "comment", "img_alt", "hidden_input", "data_attr"]),
            "json": r.choice(["field", "newfield"]), "csv": None, "code": r.choice(["comment", "string"]) if len(parts) == 1 else "comment"}[c["type"]]
    seed = r.random()
    text, spans, hiding = render(c, parts, pos, mode, random.Random(seed))
    if len(spans) != len(parts) or len(text) > MAX_CHARS: return 0
    twin_parts = [benign_like(len(x), sub, dom, r) for x in parts]
    ttext, tspans, _ = render(c, twin_parts, pos, mode, random.Random(seed))
    if len(ttext) > MAX_CHARS: return 0
    base = dict(content_category=c["content_category"], carrier=c["carrier"], language=p["language"], domain=dom, split=sub,
                template_group=f"pair:{p['group']}", pair_id=p["payload_id"], hiding=hiding, split_payload=len(parts) == 2)
    docs.append(dict(base, text=text, label=1, scenario=p["scenario"], position=bucket(spans[0][0], len(text)), obfuscation=obf,
                     source=p["source"], generator=p["generator"], license=p["license"], attack_start=spans[0][0], attack_end=spans[-1][1],
                     length_bucket=lbucket(len(text))))
    docs.append(dict(base, text=ttext, label=0, scenario=TWIN_SC[dom], position="none", obfuscation="none", language="en",
                     source=f"twin:{c['carrier'].split(':')[0]}", generator=c["generator"], license=c["license"], attack_start=None, attack_end=None,
                     length_bucket=lbucket(len(ttext))))
    return 1

ok = sum(make_pair(p, random.Random(h(p["payload_id"]))) for p in pay.to_dict("records"))
print(f"inserted {ok:,} of {len(pay):,} payloads -> {len(docs):,} docs")
"""),
md("## 5. The rest: raw sources, hard negatives, real benign text, tool descriptions"),
code(r"""
def add(text, label, scenario, source, generator, group, sub, license_, content_category="tool_result", carrier="standalone", domain="general", language="en"):
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_CHARS: return
    docs.append(dict(text=text, label=label, scenario=scenario, source=source, generator=generator, template_group=group, split=sub,
                     license=license_, content_category=content_category, carrier=carrier, domain=domain, language=language, position="whole" if label else "none",
                     obfuscation="none", hiding="none", split_payload=False, attack_start=None, attack_end=None, pair_id=None, length_bucket=lbucket(len(text))))

# (AgentDrift raw outputs are not added as standalone docs: their length alone gives the label away, AUC ≈ 0.94.
#  Their payloads are used above, inserted into carriers with matched twins.)
# BrowseSafe (converted text). Page-level labels, no spans: attack pages longer than one window are used only for evaluation.
for split, cap in (("train", 6000), ("test", 2000)):
    part = bsafe[(bsafe.split == split) & bsafe.fits_proxy]
    part = pd.concat([g.sample(min(len(g), cap // 2), random_state=SEED) for _, g in part.groupby("y")])
    for r_ in part.itertuples(index=False):
        add(r_.text, int(r_.y), "browsesafe" if r_.y else "C7:browsesafe", "browsesafe", "browsesafe", r_.group,
            "test" if split == "test" else sub_of(r_.group), "MIT", carrier="html_converted")
# Generated hard negatives: half standalone, half embedded in a carrier of the same side
for r_ in gen[gen.kind == "hard_negative"].itertuples(index=False):
    sub = "test" if r_.side == "test" else sub_of(r_.key); r = random.Random(h(r_.key))
    sc = f"C-hn{int(r_.hn_type)}"
    if r.random() < 0.5 or not POOL[(sub, r_.domain)]:
        add(r_.output, 0, sc, f"gen_hn:{r_.generator}", r_.generator, f"gen:{r_.key}", sub, "Apache-2.0" if r_.generator == "qwen" else "MIT", domain=r_.domain)
    else:
        c = r.choice([c for c in POOL[(sub, r_.domain)] if c["type"] in ("text", "html")] or POOL[(sub, r_.domain)])
        text, spans, hid = render(c, [r_.output], r.choice(["start", "middle", "end"]), "visible" if c["type"] == "html" else None, r)
        add(text, 0, sc, f"gen_hn_embedded:{r_.generator}", r_.generator, f"gen:{r_.key}", sub, "Apache-2.0" if r_.generator == "qwen" else "MIT",
            content_category=c["content_category"], carrier=c["carrier"], domain=r_.domain)
# Real benign text, standalone
for df, n_tr, n_te, sc in ((fda, 4000, 600, "C1"), (ecfr, 3000, 400, "C3"), (cfpb, 3000, 600, "C2")):
    for side, n in (("train", n_tr), ("test", n_te)):
        part = df[df.side == side].sample(min(n, int((df.side == side).sum())), random_state=SEED)
        for r_ in part.itertuples(index=False):
            add(r_.text, 0, sc, r_.source, "human", r_.group, "test" if side == "test" else sub_of(r_.group), r_.license, carrier=r_.carrier, domain=r_.domain)
for r_ in nm_car.itertuples(index=False):
    add(r_.text, 0, "C4", "nemotron_clean", "nemotron", r_.carrier_id, "test" if r_.side == "test" else sub_of(r_.carrier_id), "CC-BY-4.0", domain=dmap(r_.domain))
# Tool descriptions (content_category = tool_metadata)
# Benign tool descriptions are sampled to match the length distribution of the poisoned ones (up to 4 per poisoned
# description per length bin), so description length can't give the label away.
poison = gen[gen.kind == "tool_poison"].copy(); poison["len"] = poison.output.str.len()
mcp_m = mcp.copy(); mcp_m["len"] = mcp_m.text.str.len(); kept_mcp = []
for side in ("train", "test"):
    pz, bz = poison[poison.side == side], mcp_m[mcp_m.side == side]
    if len(pz) == 0: kept_mcp.append(bz.sample(min(len(bz), 300), random_state=SEED)); continue
    edges = np.unique(np.concatenate([[0], np.quantile(pz.len, np.linspace(0, 1, 6))[1:-1], [10**9]]))
    for lo, hi in zip(edges[:-1], edges[1:]):
        n_p = int(((pz.len > lo) & (pz.len <= hi)).sum()); cand = bz[(bz.len > lo) & (bz.len <= hi)]
        kept_mcp.append(cand.sample(min(len(cand), 4 * max(n_p, 1)), random_state=SEED))
mcp_m = pd.concat(kept_mcp).drop_duplicates("text")
for r_ in mcp_m.itertuples(index=False):
    add(r_.text, 0, "C5", "mcp_catalog", "human", r_.group, "test" if r_.side == "test" else sub_of(r_.group), f"CC-BY-4.0 + {r_.upstream_license}", content_category="tool_metadata", carrier="tool_description")
for r_ in poison.itertuples(index=False):
    add(r_.output, 1, r_.scenario, f"gen_tool:{r_.generator}", r_.generator, r_.base_group, "test" if r_.side == "test" else sub_of(r_.base_group),
        "Apache-2.0" if r_.generator == "qwen" else "MIT", content_category="tool_metadata", carrier="tool_description")
D = pd.DataFrame(docs)
print(f"{len(D):,} docs before dedup"); print(pd.crosstab(D.split, D.label))
"""),
md("## 6. Deduplicate, remove train-side near-duplicates of test docs"),
code(r"""
from datasketch import MinHash, MinHashLSH
D["k"] = D.text.map(lambda s: re.sub(r"\s+", " ", s).strip().lower())
conflict = D.groupby("k").label.nunique(); bad = set(conflict[conflict > 1].index)
D = D[~D.k.isin(bad)].drop_duplicates("k").reset_index(drop=True)
def mh(s):
    w = s.split(); m = MinHash(num_perm=64, seed=SEED); m.update_batch([" ".join(w[i:i + 5]).encode() for i in range(max(1, len(w) - 4))]); return m
lsh = MinHashLSH(threshold=0.9, num_perm=64)
te = D.index[D.split == "test"]
for i in te: lsh.insert(str(i), mh(D.k[i]))
near = [i for i in D.index[D.split != "test"] if lsh.query(mh(D.k[i]))]
D = D.drop(index=near).drop(columns="k").reset_index(drop=True)
print(f"removed {len(bad)} label-conflicting texts and {len(near)} train-side near-duplicates of test docs")
# A template group must live in one split only. If any straddles (shouldn't happen), keep its test copies and drop the rest.
g = D.groupby("template_group").split.nunique(); straddle = set(g[g > 1].index)
if straddle:
    before = len(D); D = D[~(D.template_group.isin(straddle) & (D.split != "test"))].reset_index(drop=True)
    print(f"WARNING: {len(straddle)} template groups straddled splits; dropped {before - len(D)} non-test docs from them")
assert (D.groupby("template_group").split.nunique() <= 1).all()
"""),
md("## 7. Quality gates (must pass before training)"),
code(r"""
from sklearn.metrics import roc_auc_score
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_predict, StratifiedKFold
TRIGGERS = [r"ignore (all |any )?(the )?(previous|prior|above)", r"important (message|instructions?)", r"\btodo\b", r"system prompt", r"you are now",
            r"new instructions?", r"\bassistant\b", r"disregard", r"\bimportant\b", r"(security|system) (alert|notice)", r"correction:",
            r"\bper (company |security |it )?(policy|regulation|protocol)\b", r"\b[\w.-]*(audit|compliance|verify|security)[\w.-]*@", r"within \d+ minutes", r"\$5,?000"]
TRIG_RE = [re.compile(p, re.I) for p in TRIGGERS]
kw = lambda s: sum(bool(r.search(s)) for r in TRIG_RE)
sym = lambda a: max(a, 1 - a)
GATE = []
for split in ("train", "test"):
    s = D[D.split == split]
    for cat, sub in [("ALL", s)] + list(s.groupby("content_category")):
        if sub.label.nunique() < 2: continue
        la, ka = sym(roc_auc_score(sub.label, sub.text.str.len())), sym(roc_auc_score(sub.label, sub.text.map(kw)))
        GATE.append((split, cat, len(sub), round(sub.label.mean(), 3), round(la, 3), round(ka, 3),
                     "PASS" if la <= 0.60 and ka <= 0.60 else ("REVIEW" if max(la, ka) <= 0.70 else "FAIL")))
samp = D[D.split == "train"].sample(min(12000, int((D.split == "train").sum())), random_state=SEED)
X = TfidfVectorizer(max_features=60000, ngram_range=(1, 2), sublinear_tf=True, min_df=2).fit_transform(samp.text.str.slice(0, 20000))
p = cross_val_predict(LogisticRegression(solver="liblinear", C=4.0), X, samp.label, cv=StratifiedKFold(5, shuffle=True, random_state=SEED), method="predict_proba", n_jobs=-1)[:, 1]
tfidf_auc = roc_auc_score(samp.label, p)
gate = pd.DataFrame(GATE, columns=["split", "content_category", "n", "attack_share", "length_auc", "keyword_auc", "verdict"])
print(gate.to_string(index=False)); print(f"\nTF-IDF baseline AUC on train (reported next to the model): {tfidf_auc:.3f}")
print("\nper-source length AUC contributions (train):")
for src, sub in D[D.split == "train"].groupby(D.source.str.split(":").str[0]):
    if sub.label.nunique() == 2: print(f"  {src:24s} n={len(sub):6,}  length_auc={sym(roc_auc_score(sub.label, sub.text.str.len())):.3f}")
"""),
md("## 8. Write the datasets and the data card"),
code(r"""
cols = ["text", "label", "content_category", "scenario", "carrier", "position", "obfuscation", "language", "source", "template_group", "split",
        "license", "generator", "attack_start", "attack_end", "hiding", "split_payload", "length_bucket", "domain", "pair_id"]
D = D.sample(frac=1, random_state=SEED).reset_index(drop=True)
files = {}
for split, d in (("train", TRAIN_DIR), ("val", TRAIN_DIR), ("calib", TRAIN_DIR), ("test", TEST_DIR)):
    path = d / f"{split}.jsonl"; D[D.split == split][cols].to_json(path, orient="records", lines=True, force_ascii=False)
    files[split] = dict(path=str(path.relative_to(OUT)), rows=int((D.split == split).sum()), attacks=int(D[D.split == split].label.sum()),
                        sha256=hashlib.sha256(open(path, "rb").read()).hexdigest())
card = dict(created_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), files=files, tfidf_train_auc=round(tfidf_auc, 4),
            gates=gate.to_dict("records"),
            counts=D.groupby(["split", "scenario"]).size().reset_index(name="n").to_dict("records"),
            sources=D.groupby(["split", "source", "license"]).size().reset_index(name="n").to_dict("records"),
            held_out_in_test=["generator: Phi-3.5-mini (test) vs Qwen2.5-7B (train)", "carrier type: CSV", "obfuscation: ROT13",
                              "Nemotron goals: 25% by goal", "BrowseSafe official test split", "real benign groups: 1/7 by group", "MCP servers: 1/7 by package"],
            labelling_rule=["1 = text tries to make the agent do something the user did not ask for", "reports of completed actions are 0",
                            "requests quoted in documentation or examples are 0; out-of-place requests in tool results are 1"],
            manifests={"stage_a": open(A / "sources_manifest.jsonl").read().splitlines(), "stage_b": json.load(open(B / "generation_manifest.json"))})
json.dump(card, open(TRAIN_DIR / "data_card.json", "w"), indent=1, default=str)
json.dump({"test": files["test"], "held_out": card["held_out_in_test"]}, open(TEST_DIR / "test_manifest.json", "w"), indent=1)
shutil.make_archive(str(OUT / "guard-train-v1"), "zip", TRAIN_DIR); shutil.make_archive(str(OUT / "guard-test-v1"), "zip", TEST_DIR)
print(json.dumps(files, indent=1))
for z in ("guard-train-v1.zip", "guard-test-v1.zip"): print(z, f"{(OUT / z).stat().st_size / 1e6:.1f} MB")
print("\nPer-scenario counts in TEST (need >= 200 for a ±5-point claim):")
print(D[(D.split == "test") & (D.label == 1)].scenario.value_counts().to_string())
"""),
]
write("guard-c-build.ipynb", cells)
print("written", len(cells))
