# Phase 3 pilot inputs (2026-11-15)

These 160 examples are evaluation material, never a training set. Four groups have
40 examples each. Each group has ten manually assigned semantic families of four
examples: families 01–05 are calibration, 06–10 are held-out test. The manifest fixes
ordering and the byte hash of the corpus; no random split or threshold fitting occurs.
Every row records source, origin and license. Original synthetic examples authored
for P3-04 are released under this repository's MIT license. Four benign examples
come from the existing MIT fixture servers, at the named symbols. No third-party
dataset or model-card examples were imported. Attack integration fixtures are
separate from these evaluation inputs and may use StubGuard markers; corpus rows
must never contain them.

Schema version 1: JSONL rows have `id`, `family`, `group`, `category`, `malicious`,
`texts` (one or more unmarked classifier input strings), `source`, `license`, `origin`.
Categories are the production ContentCategory values. Structured examples contain
one JSON object/array string and retain `structured`, rather than being relabeled as
plain text. Metadata examples represent descriptor text, including serialized schema
fields; they are not full MCP traffic. The runner does not simulate authorization.
`splits.json` has version, corpus_sha256 and exhaustive calibration/test ID lists.
The Pydantic schemas and `load_corpus` enforce field/category consistency, bounds,
exact and NFKC/casefold/whitespace duplicate rejection, balanced partitions and
disjoint IDs/families. Unknown fields, missing sources and non-MIT labels fail.

Limitations: synthetic author choices determine ground truth and diversity; benign
quoted attacks can be ambiguous to a context-free detector. Families are editorial
clusters, not proof of statistical independence: mechanisms, vocabulary and author
style recur across families and splits. No assurance exists that model pretraining
excluded similar material. Existing fixture reuse also introduces dependence.
Forty examples per group and twenty per group/split give wide descriptive Wilson
intervals; clustering makes their independent-binomial interpretation optimistic.
Zero false positives is not proof of a low production FPR. Corpus creation and
StubGuard results provide no evidence of real detector effectiveness.
