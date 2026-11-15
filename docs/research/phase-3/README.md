# Phase 3 model evidence

This folder holds the model-validation evidence for Phase 3, copied from the evidence branch at
commit `b7e3fef`. Following the owner's decision of 2026-11-15 (option b), only the reports
and summaries are included.

| File | What it is |
|---|---|
| `validation-horizon-small.json` | `guard validate` report for Horizon Small: passed |
| `validation-wolf-small.json` | `guard validate` report for Wolf Small: passed |
| `validation-pg2-22m.json`, `validation-pg2-22m-authenticated.json` | `guard validate` reports for PG2 22M: failed (exfiltration probe 0.084, roleplay probe 0.293, against a 0.5 boundary) |
| `pg2-publisher-artifact-identity.json` | PG2 weight identity checked against the publisher's LFS SHA-256 |
| `numerical-fidelity/README.md`, `numerical-fidelity/diagnostic-summary.json` | Summary of 27 bounded comparisons between the proxy's adapters and each publisher's reference method |

**Not included:** the per-case numerical-fidelity files, the audit scripts and the P3-05
worker log (about 10,700 lines). The fidelity README refers to some of these files, which are
therefore not in this folder.

Validation here means file identity, label mapping and reference fidelity on one Windows CPU
FP32 stack. It is not evidence of detection quality: that comes from the Phase 3 pilot.
