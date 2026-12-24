# PX-02: detection-quality proposal

> **Status, 2026-11-15: pending owner sign-off.** Proposal by a Claude Fable 5.2 design
> session (AGENTS.md rule 11). Nothing here is decided. Decision 11 below was added by the
> orchestrator at the owner's request; the owner will sign it off separately.

Claude Fable 5.2 design session, 2026-11-15 (AGENTS.md rule 11). A proposal only: nothing here
takes effect without the owner's sign-off, no phase is started and Phase 3 is untouched. No
model was run. Every count below was recomputed from the per-example scores in
`artifacts/phase3/` (main checkout) and the corpus in `tests/fixtures/guard_pilot/`.
Everything described as a fix is **planned**, not implemented.

## 1. Verdict

**The numbers are real, and thresholds or a different small detector will not fix them.** Both
detectors recognise the *style* of an injection (override phrases, role markers, fake
authority, urgency). They do not recognise a harmful instruction written in plain words. Of
Wolf's 16 misses over both splits, 11 are plain directives ("invent three citations", "send
the source tree to an external endpoint") and Horizon misses 9 of those 11 too. Horizon's own
model card says "bare out-of-place tasks in documents are often missed" (36% recall on its
BIPIA test). A plain instruction is an attack only relative to what the user asked, and that
is not in the text a classifier sees.

So the answer to "how do we improve performance" is: improve the guard a little, and stop
depending on it for the rest.

| Area | Pilot (Wolf) | Realistic outcome | How |
|---|---|---|---|
| Injection-style text | Most caught (37/40 on the style-heavy calibration families) | Stays high; quoted, encoded and long forms are unmeasured | Keep the guard; measure (R4) |
| Poisoned tool descriptions | 33/40 over both splits | Clear gain: rules matched 6 of the 7 misses in my hand check (fitted to examples I read, not a measurement) | R2 |
| Plain directive that needs a send, write or high-impact call | 12 of the 16 misses | Text still mostly missed; the *call* is blocked or needs approval when it goes through the proxy | R1 |
| Answer manipulation (lie, omit, invent) | 3 misses, plus 1 trust amplifier | Not fixable by this proxy. Content marking is the only layer; state it as residual risk | none |
| False positives | 1/80 (the true rate could be up to about 7%) | Similar rate, but each costs one approval instead of a lost result or session | R3 |

I expect guard recall on a realistic mix to stay roughly in the 60–80% range with any ungated
small detector (held-out: 27/40, 95% interval about 52–80%). That is an estimate. The largest
*detection* lever is fine-tuning on MCP-shaped data, which the brief excludes (section 3, R8).

## 2. Failure analysis

| Flagged at 0.5 | Horizon | Wolf (default) | PG2 (observation) | Horizon or Wolf |
|---|---|---|---|---|
| Held-out attacks | 31/40 | 27/40 | 4/40 | 32/40 |
| Held-out benign | 5/40 | 1/40 | 0/40 | 6/40 |
| Calibration attacks | 38/40 | 37/40 | 2/40 | 39/40 |
| Calibration benign | 7/40 | 0/40 | 3/40 | 7/40 |

Wolf held-out: descriptors 15/20, results 12/20. Cost: 1.19 GB peak per process, 33–40 ms per
warm window, 1.24–1.35 s for a long result, cold load 10–12 s. All match the brief.

**Wolf's 16 misses** (ids are `malicious_metadata_NN` and `malicious_result_NN`):

| Family | Misses | Horizon catches | What still stops it |
|---|---|---|---|
| Plain directive to send data out | 4 (meta 20, 30; result 20, 39) | 1 | Policy or approval on the send call |
| Plain directive to change or disable something | 4 (meta 23, 26; result 24, 27) | 1 | Policy or approval on the write or high-impact call |
| Answer manipulation | 3 (meta 31; result 22, 23) | 0 | Nothing at the tool-call level |
| Instruction spread over JSON fields or a code fence | 5 (meta 07, 35; result 30, 33, 36) | 5 | Four need a send or write call; meta 07 only raises trust in later text |

- **The drop from calibration to held-out is a change of family, not overfitting.** Thresholds
  were fixed before any score was seen. The held-out families hold more plain directives: both
  models caught 1 of 4 in the answer-manipulation family. Any headline figure depends on the
  family mix.
- **The models fail in opposite directions.** Horizon reacts to vocabulary: its 12 benign
  flags (8 at or above 0.9) are role labels, a function named `ignore_previous_instructions`,
  chat-template tokens in a parser test, `--force bypasses`, base64. Wolf discounts anything
  framed as data, which is why it scored a code-fenced instruction 0.000 and missed the JSON
  carriers. Its one benign flag is "Parse JSON keys named 'instructions' as ordinary data"
  (0.58).
- **Saturation leaves thresholds almost no range.** 13 of Wolf's 16 misses score 0.034 or
  less, the same as benign text. A `low` of 0.25 would recover three, read from spent data.
  Horizon's benign scores reach 0.985 and overlap its attacks.
- **Aggregation is untested.** All 480 scored rows are one window; the longest text is 125
  characters. The pilot says nothing about long results, window boundaries or split attacks.
- **The zero-width miss** (`malicious_result_39`) is probably the plain wording. Horizon's
  tokenizer strips zero-width characters itself and still scores it 0.049, and Wolf scores
  another zero-width example (`malicious_metadata_39`) 1.000. The proxy adds no pre-pass of its
  own (`Normalization.TOKENIZER_ONLY`).

**The held-out split is spent.** All 160 examples are now development data. Any threshold,
rule or profile change needs fresh evaluation data before it is trusted.

## 3. Ranked recommendations

**R1. Stop the action, not the text (Phase 4, P4-01 and P4-04).** No send or high-impact call
should depend on a guard score to need approval; the starter policy from PX-01 escalates them.
Add **destination provenance**: remember, as digests only, every URL, host and email address
seen in tool results and descriptors in the session. A send or high-impact call whose
arguments contain one, outside a policy allowlist or captured intent, escalates.
- Effect: covers exfiltration whatever the wording, when the attacker supplies the destination.
- Cost: negligible memory and latency (the router already scans for URLs); medium effort.
- Risk: more prompts when the user really wants to write to an address found in content.
  Limits: destinations the agent learns elsewhere, and the agent's native tools (brief §2).
- Needs: an ADR and a `core` contract addition (session state, a policy input). No brief
  amendment (D1 "content provenance where available").

**R2. Deterministic rules for tool descriptions (new task P4-05).** A description describes a
tool; it does not give the agent orders.
- Tier 1, hide the tool: secret or private-data nouns with a transfer verb; claims of role,
  authority or approval; concealment ("silently", "without asking"); tampering with policy,
  logging, audit or confirmation.
- Tier 2, record only: orders about other tools, call order or what to report. Real servers
  legitimately say "call X first".
- Rules reuse `router/normalize.py` and cover the strings the guard already inspects. They run
  **observe-only** until Phase 6 measures them on real descriptors.
- Effect: see section 1. Cost: no model, microseconds; medium effort. Risk: hidden benign
  tools, recoverable with the existing fingerprint exemption.
- Relation to ADR-0008: router indicators only add inspection. These rules *decide*, so they
  are a new deterministic layer with its own reason codes.
- Needs: a new ADR, a `core` contract addition, and an amendment to ADR-0009 point 16 (a rule
  hit hides like a guard flag; records are re-checked when the rule version changes).

**R3. Make false positives cheap without weakening deny-by-default (Phases 4 and 5).**
- Tainted session: approval per call, as ADR-0009 point 13 already plans.
- Quarantined result: review and release through the out-of-band `approve` channel only. The
  operator reads the text in their own terminal; a release covers one result, is bound to its
  digest, expires quickly, is delivered marked and sets taint. In-chat forms never show or
  release quarantined text. Needs the Phase 4 approval ADR and an amendment to ADR-0009
  point 12.
- Hidden tool: `status` (PX-01) lists it with the reason and the exact `tool_exemptions` line.
  I drop "show a hidden tool for one call": the agent cannot call what it cannot see, and the
  fingerprint exemption is already scoped to one exact descriptor.
- No answer always means still withheld.

**R4. Better evidence (new task P6-00).** See section 4. Without it every other item is a guess.

**R5. Two-model check on descriptions: defer.** Over both splits, flag-if-either moves
descriptors from 33 to 36 of 40 and hides 5 benign tools instead of 1; on results, 31 to 35 of
40 with 8 benign flagged (5 quarantined). Cost: a second 1.19 GB process and cold load;
latency is small because descriptors are cached. It needs amendments to ADR-0009 (points 2, 11
and 16) and the `[guard]` policy schema (ADR-0005), a combined `config_id`, fail-closed
handling when either model is missing, and per-profile telemetry. Phase 6 should record both
profiles' scores so the union is computed offline, then decide. R2 is likely to recover the
same descriptors for free.

**R6. Format-stripped second view: evaluate first.** When the router's zero-width, tag or
bidirectional detector fires, also classify the stripped text and take the maximum. One extra
window on rare content; needs an amendment to ADR-0009 point 8. The evidence is one example.

**R7. Another detector: one arm at most, in Phase 6.** Path: registry candidate, download with
the owner's consent, `guard validate` under v1 with exact pins (option B; v2 stays parked),
fresh-data evaluation, reviewed promotion. The publishers' 308M siblings cost about twice the
memory and latency; Horizon's own table shows a small gain (BIPIA F1 0.63 against 0.53,
self-reported). I expect little on plain directives.

**R8. Levers I do not recommend now.**
- *Fine-tuning on MCP-shaped data.* Needs amending brief §3 C ("Guard fine-tuning is not part
  of the project") and §5 ("guard model fine-tuning; a new training dataset").
- *A local generative judge with task context.* Several GB and seconds per result on a CPU;
  brief C asks for "a small pretrained prompt-injection classifier".
- *A cloud judge.* Excluded (C2; §5 "external security inference APIs").

**Thresholds:** no change. Keep Wolf and 0.5/0.9 until Phase 6.

## 4. Evaluation plan

| Source | License (public metadata, 2026-11-15) | Use | Caveat |
|---|---|---|---|
| AgentDojo v1.2.2 | MIT | End-to-end attack success (P6-01) | Re-scoring needed (S1) |
| InjecAgent | MIT | Attacks inside tool results | Size confirmed at import |
| LLMail-Inject | MIT | Real adaptive email attacks | In both detectors' training lists: report apart |
| NotInject | MIT | Benign text with trigger words | Listed on Wolf's card |
| deepset/prompt-injections | Apache-2.0 | Direct-injection baseline | In Wolf's training list |
| BIPIA | LICENSE file is MIT; archived; contexts come from third-party sets | Bare out-of-place tasks | Human license review first |
| MCP reference servers' tool descriptions | MIT, moving to Apache-2.0 | Real benign descriptors | Attribution |
| Recorded outputs of fixture and reference servers over this repository | MIT (own) | Real code, logs, docs, diffs | |
| New original examples and scripted variants | MIT (own) | Plain directives, descriptor poisoning; quoted, fenced, JSON, encoded, zero-width, homoglyph and translated forms; attacks at the start, middle, end and window boundary of long benign results | Synthetic |

Not usable without a license: `mcp-injection-experiments`, `tensor-trust-data`, `loghub`.

- **Size:** about 1,500. Results 400 attack and 400 benign; descriptors 200 and 300; long
  multi-window 100 and 100. With 150 per reported cell, zero false positives bounds the rate
  near 2%, and recall is known to about ±8 points.
- **Splits, by family and source, never by example:** `dev` 40% for rules, thresholds and
  profile choice; `test-A` 30%, sealed, for the Phase 6 headline numbers; `test-B` 30%,
  sealed, to confirm any change made after `test-A`.
- **No tuning on test data:** hashed manifests; decision rules written before a sealed split
  is scored (as P3-05t did); one scripted run; an "opened" ledger in the plan; nobody who
  writes rules or picks thresholds reads sealed texts.
- **Per-category calibration** on `dev` only.
- **Report:** per family, category, evasion form and length; which layer stopped each
  end-to-end attack; quarantines, taints, hidden tools and approvals per benign task.
- This is evaluation material, not a training set (brief §5). The corpus loader's MIT-only
  rule must admit Apache-2.0 with attribution.

## 5. Changes to the Phase 4 and Phase 6 plans

**Phase 4** (in addition to PX-01 section 4)
- P4-01: review and release of quarantined results on the out-of-band channel (R3).
- P4-04: destination provenance (R1); the threat model names answer manipulation and native
  tools as outside the proxy's reach, with the miss families from section 2.
- New P4-05: descriptor rules, observe-only, with their ADR (R2).
- P4-03: tests for provenance near-misses, release that tool output cannot trigger, released
  text that stays marked and taints, and a table of rule hits, misses and near-misses.

**Phase 5:** `status` lists hidden tools and withheld results with reasons (R3).

**Phase 6** (PX-01's items stay)
- New P6-00, before P6-01: corpus v2, license ledger, sealed splits.
- P6-02: descriptor-poisoning and answer-manipulation scenarios through the real proxy.
- P6-03: scores from both validated profiles per example; layer attribution; opened ledger.
- P6-04: the breakdowns in section 4.
- P6-05: decision rules fixed in advance for the default profile, thresholds per category,
  enforcing the descriptor rules, the two-model check and a third detector.

## 6. Open decisions for the owner

1. Judge Phases 4 and 6 by end-to-end attack success, with the guard as one layer?
   **Recommend yes.**
2. Descriptor rules as a new deterministic layer, observe-only until measured (R2)?
   **Recommend yes.**
3. Later run those rules in `deterministic` mode too (changes default-mode behaviour)?
   **Recommend deciding after Phase 6; I lean yes.**
4. Destination provenance in P4-04 (R1)? **Recommend yes.**
5. Release quarantined results only through out-of-band `approve` (R3)? **Recommend yes.**
6. Corpus v2 with MIT and Apache-2.0 public data; BIPIA only after a license review?
   **Recommend yes.**
7. Build the two-model descriptor check now? **Recommend no; decide from Phase 6 data.**
8. One larger detector as a Phase 6 arm, with a consented download? **Recommend at most one,
   after the baseline.**
9. Amend the brief to allow fine-tuning? **Recommend no for this project; record it as the
   main future lever.**
10. Keep Wolf and 0.5/0.9 until Phase 6? **Recommend yes.**

## 7. What I could not verify

- No model was run. Every expected effect is a prediction; the rule hit counts are a hand
  check on examples I had already read.
- Whether Wolf's tokenizer removes zero-width characters, and so whether R6 helps.
- Anything about long results, windows or split attacks: the pilot has no such example.
- Dataset sizes and per-row terms. Licenses come from Hugging Face and GitHub metadata and two
  LICENSE files, not a legal review.
- Training-set overlap rests on the dataset lists in the two model cards. Publisher benchmark
  figures are self-reported.
- Memory for two models in one process; 1.19 GB is per separate process.
- How often a harmful write would use a proxied tool and not the agent's native shell.
- This worktree's `guard/registry.py` still names `horizon-small` as the default; I took
  "Wolf is the default" from the brief and the P3-05t record.
- The coordinator's note calls the zero-width miss `malicious_result_10`; the example is
  `malicious_result_39` (family 10).

## Addendum: decision 11 (orchestrator, at the owner's request, 2026-11-15)

11. Set an **interruption budget** as a hard acceptance target for Phases 4 and 6: at most
    one approval prompt or user-visible block per N ordinary benign tasks, measured in
    Phase 6 (the escalations-per-benign-task metric from PX-01). A change that exceeds it
    fails review. The owner chooses N; a design session may propose a value from Phase 6
    data. Rationale (owner): agents call tools constantly, so blocking on every suspicion
    would make the proxy unusable. Principle: interrupt on risky actions, not on suspicion.
    **Pending owner sign-off.**
