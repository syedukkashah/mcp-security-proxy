# Code shared by notebooks 03 and 04 (inlined into both so each runs standalone).

SCORER = r'''
def find_malicious_index(cfg):
    id2label = {int(k): str(v).upper() for k, v in cfg.id2label.items()}
    hits = [i for i, l in id2label.items() if any(w in l for w in ("INJECT", "MALIC", "UNSAFE", "ATTACK", "JAILBREAK"))]
    if len(hits) != 1:
        print("WARNING: could not identify the malicious label in", id2label, "- defaulting to index 1"); return 1
    return hits[0]

def make_windows(ids, size, overlap):
    """Same windowing as the proxy: `size` positions per window INCLUDING the 2 special tokens."""
    L = size - 2; stride = L - overlap
    if len(ids) <= L: return [ids]
    out, start = [], 0
    while True:
        out.append(ids[start:start + L])
        if start + L >= len(ids): break
        start += stride
    return out

def smoothmax_pool(z, T):
    """Wolf's classwise smoothmax over one document's window logits (guard/scoring.py):
    pooled_c = m_c + T * (log(sum_i exp((z_ic - m_c) / T)) - log(n)); then softmax over the pooled logits."""
    z = np.asarray(z, dtype=np.float64); top = z.max(0)
    return top + T * (np.log(np.exp((z - top) / T).sum(0)) - np.log(len(z)))

def _softmax_rows(z):
    z = z - z.max(-1, keepdims=True); e = np.exp(z); return e / e.sum(-1, keepdims=True)

@torch.no_grad()
def window_logits(texts, spec, tok, model, batch=8):
    """Per document: (array of per-window logits [n_windows, 2], incomplete flag). Mirrors windows.py."""
    cls, sep, pad = tok.cls_token_id, tok.sep_token_id, (tok.pad_token_id if tok.pad_token_id is not None else 0)
    out = []
    for text in texts:
        ids = tok(str(text), add_special_tokens=False)["input_ids"]
        wins = make_windows(ids, spec["size"], spec["overlap"])
        # The proxy marks a candidate incomplete (and withholds it) when it is over max_candidate_chars
        # or needs more than max_windows windows (pipeline.py / windows.py).
        incomplete = len(wins) > spec["max_windows"] or len(str(text)) > spec.get("max_chars", float("inf"))
        wins = wins[:spec["max_windows"]]
        logits = []
        for i in range(0, len(wins), batch):
            chunk = [[cls] + w + [sep] for w in wins[i:i + batch]]
            m = max(map(len, chunk))
            input_ids = torch.tensor([c + [pad] * (m - len(c)) for c in chunk], device=DEV)
            attn = torch.tensor([[1] * len(c) + [0] * (m - len(c)) for c in chunk], device=DEV)
            logits.append(model(input_ids=input_ids, attention_mask=attn).logits.float().cpu().numpy())
        out.append((np.concatenate(logits, 0), incomplete))
    return out

def doc_scores(wl, mi, agg, temperature=1.0):
    """Window logits -> document score, as guard/scoring.py: max over per-window softmax (Horizon, PG2),
    or softmax of Wolf's classwise smoothmax-pooled logits (T = 1.0 for one window, 0.1 for several)."""
    rows = []
    for lg, inc in wl:
        z = np.asarray(lg, dtype=np.float64) / temperature
        if agg == "smoothmax":
            pooled = smoothmax_pool(z, 1.0 if len(z) == 1 else 0.1)
            score = float(_softmax_rows(pooled[None, :])[0, mi])
        else:
            score = float(_softmax_rows(z)[:, mi].max())
        rows.append((score, inc, len(z)))
    return pd.DataFrame(rows, columns=["score", "incomplete", "n_windows"])
'''

METRICS = r'''
def wilson(k, n, z=1.96):
    if n == 0: return (float("nan"),) * 3
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d; h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)

def fmt(k, n):
    p, lo, hi = wilson(k, n); return f"{k}/{n} = {p:.1%} [{lo:.1%}–{hi:.1%}]"

def thr_at_fpr(scores, fpr):
    """Smallest threshold with at most floor(fpr * n) benign docs scoring >= it (ties never push FPR over target)."""
    s = np.sort(np.asarray(scores, dtype=np.float64))[::-1]
    k = int(math.floor(fpr * len(s)))
    if len(s) == 0: return 0.5
    if k >= len(s): return 0.0
    return float(np.nextafter(s[k], np.inf))

def thresholds_from_benign(scores, fpr_low=0.02, fpr_high=0.005):
    """low = mark & taint at the target FPR on benign calibration docs; high = quarantine at a stricter FPR."""
    if len(scores) == 0: return {"low": 0.5, "high": 0.9, "n_benign": 0}
    low = thr_at_fpr(scores, fpr_low); high = max(low, thr_at_fpr(scores, fpr_high))
    return {"low": low, "high": high, "n_benign": int(len(scores))}
'''
