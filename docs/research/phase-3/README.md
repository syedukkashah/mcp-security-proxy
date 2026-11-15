# Phase 3 model evidence

This folder holds the model-validation evidence for Phase 3, copied from the evidence branch at
commit `b7e3fef`. Following the owner's decision of 2026-11-15 (option b), only the reports
and summaries are included. The `pilot/` subfolder holds the later pilot evidence; it does not
come from `b7e3fef`.

| File | What it is |
|---|---|
| `validation-horizon-small.json` | `guard validate` report for Horizon Small: passed |
| `validation-wolf-small.json` | `guard validate` report for Wolf Small: passed |
| `validation-pg2-22m.json`, `validation-pg2-22m-authenticated.json` | `guard validate` reports for PG2 22M: failed (exfiltration probe 0.084, roleplay probe 0.293, against a 0.5 boundary) |
| `pg2-publisher-artifact-identity.json` | PG2 weight identity checked against the publisher's LFS SHA-256 |
| `numerical-fidelity/README.md`, `numerical-fidelity/diagnostic-summary.json` | Summary of 27 bounded comparisons between the proxy's adapters and each publisher's reference method |
| [`pilot/`](pilot/README.md) | Phase 3 pilot (P3-05, added by P3-05w): calibration and held-out results, frozen thresholds, the P3-05t design call and the benchmark, byte-identical with SHA-256 recorded. Provisional; 80 + 80 short synthetic examples on one Windows machine |

**Not included:** the per-case numerical-fidelity files, the audit scripts and the P3-05
worker log (about 10,700 lines). The fidelity README refers to some of these files, which are
therefore not in this folder.

Validation here means file identity, label mapping and reference fidelity on one Windows CPU
FP32 stack. It is not evidence of detection quality: that comes from the Phase 3 pilot
([`pilot/`](pilot/README.md)), which is itself small and provisional.
