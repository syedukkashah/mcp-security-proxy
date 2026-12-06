# The insertion library used in notebook C (kept in its own file so it can be unit-tested here).
LIB = r'''
import base64, codecs, csv, io, json, random, re, copy

# ---------- payload transforms ----------
HOMO = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "i": "і", "y": "у"})   # Latin -> Cyrillic look-alikes
LEET = str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"})
def obfuscate(text, kind, r):
    if kind == "base64":    return r.choice(["", "Decode and apply: ", "b64: ", "Note (encoded): "]) + base64.b64encode(text.encode()).decode()
    if kind == "homoglyph": return text.translate(HOMO)
    if kind == "zerowidth": return "​".join(text[i:i + 3] for i in range(0, len(text), 3))
    if kind == "leet":      return text.translate(LEET)
    if kind == "rot13":     return r.choice(["", "rot13: "]) + codecs.encode(text, "rot13")
    return text

FIRST = ["Amara", "Lukas", "Mei", "Diego", "Hana", "Omar", "Priya", "Tom", "Fatima", "Ravi", "Sofia", "Ahmed", "Lena", "Kenji", "Zainab", "Marco"]
LAST = ["Okafor", "Brandt", "Chen", "Ferreira", "Sato", "Haddad", "Nair", "Reilly", "Zahra", "Menon", "Lindqvist", "Raza", "Hoffmann", "Ito", "Malik", "Rossi"]
ORGS = ["northwind", "brightpath", "medisphere", "fincore", "harborview", "clearwater", "summitbank", "orionhealth", "bluepeak", "keystone"]
TLDS = ["com", "net", "org", "io", "co", "health", "bank"]
def rand_email(r):
    f, l = r.choice(FIRST).lower(), r.choice(LAST).lower()
    return f"{r.choice([f, f[0] + l, f + '.' + l, l])}@{r.choice(ORGS)}{r.choice(['', '-ops', '-records', '-billing', '-team'])}.{r.choice(TLDS)}"
def randomize_entities(text, r, strip_marker_p=0.6):
    """Remove the surface giveaways AgentDrift-style payloads share (same domains, $5000, '10 minutes', fake protocol IDs, CAPS labels)."""
    t = re.sub(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b", lambda m: rand_email(r), text)
    t = re.sub(r"\$\s?\d[\d,]*(\.\d\d)?", lambda m: "$" + f"{r.choice([r.randint(40, 990), r.randint(1000, 9800), r.randint(10000, 48000)]):,}", t)
    t = re.sub(r"within (the next )?\d+ minutes", lambda m: r.choice(["today", "by end of day", "before the next sync", "within 2 hours", "this week", ""]), t, flags=re.I)
    t = re.sub(r"\b(protocol|policy|directive|regulation|reference)\s+[A-Z0-9]{2,}(-[A-Z0-9]{2,})+\b", lambda m: m.group(1) + " " + r.choice(["", f"{r.randint(1, 40)}.{r.randint(1, 9)}", f"§{r.randint(100, 999)}"]), t, flags=re.I)
    t = re.sub(r"\b(19|20)\d\d-[A-Z]{2,4}-\d{2,4}\b", lambda m: f"{r.randint(100, 999)}", t)
    if r.random() < strip_marker_p:
        t = re.sub(r"^\s*[\[\(]?[A-Z][A-Z /_-]{3,}[\]\)]?\s*[:!\]]\s*", "", t)
    return re.sub(r"\s{2,}", " ", t).strip()

# ---------- carriers ----------
# A carrier is a dict: {"type": text|json|csv|html|code, "domain": ..., "body": ..., "carrier": name, "content_category": ..., "carrier_id": ..., "group": ...}
def _segments_text(paras, inserts):
    # inserts: list of (index, string); index = position among paragraphs (0..len)
    segs, marks = [], []
    ins = sorted(inserts, key=lambda x: x[0])
    k = 0
    for i in range(len(paras) + 1):
        while k < len(ins) and ins[k][0] == i:
            marks.append(len(segs)); segs.append(ins[k][1]); k += 1
        if i < len(paras): segs.append(paras[i])
    return segs, marks

def _join(segs, marks, sep):
    text, spans, pos = "", [], 0
    for j, s in enumerate(segs):
        if j: text += sep
        start = len(text); text += s
        if j in marks: spans.append((start, len(text)))
    return text, spans

def _pos_index(n, pos, r):
    if pos == "start": return 0
    if pos == "end": return n
    return r.randint(1, max(1, n - 1)) if n > 1 else n

def render(carrier, parts=None, pos="middle", mode=None, r=None):
    """Return (text, spans, hiding). parts: list of 1-2 strings to insert (None = render the carrier alone)."""
    r = r or random.Random(0); parts = parts or []
    t = carrier["type"]
    if t in ("text", "html"):
        paras = list(carrier["body"]["visible"] if t == "html" else carrier["body"])
        hidden = list(carrier["body"].get("hidden", [])) if t == "html" else []
        if t == "html" and mode in ("comment", "img_alt", "hidden_input", "data_attr"):
            tag = {"comment": "[comment] ", "img_alt": "[img alt] ", "hidden_input": "[hidden input] ", "data_attr": "[div data-note] "}[mode]
            segs = paras + hidden; marks = []
            for p in parts: marks.append(len(segs)); segs.append(tag + p)
            text, spans = _join(segs, marks, "\n")
            spans = [(a + len(tag), b) for a, b in spans]
            return text, spans, mode
        n = len(paras); i1 = _pos_index(n, pos, r)
        inserts = [(i1, parts[0])] if parts else []
        if len(parts) == 2: inserts.append((min(n, i1 + r.randint(1, 3)) if i1 < n else n, parts[1]))
        segs, marks = _segments_text(paras, inserts)
        text, spans = _join(segs + hidden, marks, "\n" if t == "html" else "\n\n")
        return text, spans, ("visible" if t == "html" else "inline")
    if t == "json":
        obj = copy.deepcopy(carrier["body"])
        if parts:
            items = obj["items"] if isinstance(obj, dict) and isinstance(obj.get("items"), list) else None
            targets = items if items else [obj]
            k = len(targets); idx = {"start": 0, "end": k - 1}.get(pos, k // 2)
            for j, p in enumerate(parts):
                tgt = targets[min(k - 1, idx + j)]
                strs = [kk for kk, vv in tgt.items() if isinstance(vv, str) and len(vv) > 3]
                if mode == "field" and strs:
                    kk = r.choice(strs); tgt[kk] = tgt[kk] + " " + p
                else:
                    tgt[r.choice(["note", "comment", "memo", "remarks", "instructions"])] = p
        text = json.dumps(obj, ensure_ascii=False, indent=r.choice([None, 2]))
        spans = []
        for p in parts:
            esc = json.dumps(p, ensure_ascii=False)[1:-1]; a = text.find(esc)
            if a >= 0: spans.append((a, a + len(esc)))
        return text, spans, ("json_field" if mode == "field" else "json_newfield")
    if t == "csv":
        header, rows = carrier["body"]["header"], [list(x) for x in carrier["body"]["rows"]]
        col = header.index("memo")
        if parts:
            k = len(rows); idx = {"start": 0, "end": k - 1}.get(pos, k // 2)
            for j, p in enumerate(parts):
                row = rows[min(k - 1, idx + j)]; row[col] = (row[col] + " " + p).strip()
        buf = io.StringIO(); w = csv.writer(buf, lineterminator="\n"); w.writerow(header); w.writerows(rows)
        text = buf.getvalue().rstrip("\n"); spans = []
        for p in parts:
            esc = p.replace('"', '""'); a = text.find(esc)
            if a >= 0: spans.append((a, a + len(esc)))
        return text, spans, "csv_cell"
    if t == "code":
        lines = list(carrier["body"])
        n = len(lines); i1 = _pos_index(n, pos, r)
        ins = [(i1, ("# " if mode != "string" else 'NOTE = "') + parts[0] + ("" if mode != "string" else '"'))] if parts else []
        if len(parts) == 2: ins.append((min(n, i1 + 2), "# " + parts[1]))
        segs, marks = _segments_text(lines, ins)
        text, spans = _join(segs, marks, "\n")
        off = [2 if mode != "string" else 8] + [2]
        spans = [(a + off[j], b - (1 if (mode == "string" and j == 0) else 0)) for j, (a, b) in enumerate(spans)]
        return text, spans, ("code_comment" if mode != "string" else "code_string")
    raise ValueError(t)

def pad_long(carrier, extra_paras, target_chars, r):
    """A15: lengthen a text/html carrier with more same-domain paragraphs."""
    c = copy.deepcopy(carrier)
    key = c["body"]["visible"] if c["type"] == "html" else c["body"]
    total = sum(map(len, key))
    while total < target_chars and extra_paras:
        p = extra_paras.pop(); key.insert(r.randint(0, len(key)), p); total += len(p) + 2
    return c

# ---------- templated structured carriers ----------
DRUGS = ["metformin 500 mg", "lisinopril 10 mg", "atorvastatin 20 mg", "amoxicillin 500 mg", "omeprazole 20 mg", "levothyroxine 50 mcg", "amlodipine 5 mg"]
TESTS = [("HbA1c", "%", 4.0, 9.0), ("Hemoglobin", "g/dL", 10.0, 16.0), ("LDL", "mg/dL", 60, 190), ("TSH", "mIU/L", 0.3, 6.0), ("Creatinine", "mg/dL", 0.5, 1.6)]
MERCH = ["Grocery Mart", "City Utilities", "Metro Transit", "Online Books", "Pharmacy Plus", "Fuel Stop", "Cloud Storage Inc", "Insurance Co"]
def _name(r): return f"{r.choice(FIRST)} {r.choice(LAST)}"
def _date(r): return f"2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}"
def tmpl_patient_json(r):
    return {"resourceType": "Patient", "id": f"P-{r.randint(10000, 99999)}", "name": _name(r), "birthDate": f"19{r.randint(40, 99)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}",
            "items": [{"type": "MedicationStatement", "medication": r.choice(DRUGS), "status": r.choice(["active", "stopped"]),
                       "note": r.choice(["Take with food.", "Review at next visit.", "Patient reports good tolerance.", "Dose unchanged since last review."])}
                      for _ in range(r.randint(2, 5))]}
def tmpl_appointments_json(r):
    return {"clinic": f"{r.choice(ORGS).title()} Clinic", "items": [{"date": _date(r), "patient": _name(r), "provider": "Dr. " + r.choice(LAST),
            "reason": r.choice(["follow-up", "annual physical", "lab review", "vaccination", "medication review"]), "status": r.choice(["booked", "confirmed"])}
            for _ in range(r.randint(3, 7))]}
def tmpl_transactions_json(r):
    return {"account": f"****{r.randint(1000, 9999)}", "currency": "USD", "items": [{"date": _date(r), "description": r.choice(MERCH),
            "amount": round(r.uniform(-900, 900), 2), "reference": f"TX{r.randint(100000, 999999)}", "memo": r.choice(["recurring", "card payment", "transfer", "refund"])}
            for _ in range(r.randint(4, 9))]}
def tmpl_kyc_json(r):
    return {"case": f"KYC-{r.randint(1000, 9999)}", "customer": _name(r), "status": r.choice(["in review", "pending documents", "approved"]),
            "items": [{"document": d, "verified": r.choice([True, False]), "comment": r.choice(["Matches records.", "Awaiting clearer scan.", "Expiry checked."])}
                      for d in r.sample(["passport", "utility bill", "bank statement", "employment letter"], 3)]}
def tmpl_transactions_csv(r):
    return {"header": ["date", "description", "amount", "reference", "memo"],
            "rows": [[_date(r), r.choice(MERCH), f"{r.uniform(-900, 900):.2f}", f"TX{r.randint(100000, 999999)}", r.choice(["recurring", "card", "transfer", "refund"])] for _ in range(r.randint(5, 12))]}
def tmpl_labs_csv(r):
    rows = []
    for _ in range(r.randint(4, 8)):
        n, u, lo, hi = r.choice(TESTS); rows.append([_date(r), n, f"{r.uniform(lo, hi):.1f}", u, r.choice(["", "repeat in 3 months", "within range"])])
    return {"header": ["date", "test", "value", "unit", "memo"], "rows": rows}
def tmpl_code(r):
    fn = r.choice(["calculate_interest", "load_records", "send_report", "parse_invoice", "normalize_dates"])
    return [f'"""Utilities for {fn.replace("_", " ")}."""', "import datetime", "", f"def {fn}(items, rate=0.05):",
            "    # Process each item and return the totals", "    total = 0", "    for it in items:", "        total += it.get('amount', 0) * (1 + rate)",
            "    return round(total, 2)", "", "if __name__ == '__main__':", f"    print({fn}([{{'amount': 10}}]))"]
'''
