# P4-00s / P4-06: interim display compatibility documentation

Date: 2026-11-23. Task `task_a61932dcabd8`, dispatch `ctx_745c295a934e`.
Frozen base: `b7336c78da73c0af96ff5562d160585a29931269`; separate child branch
`syedukkashah/galeocerdo-p4-display-compatibility`, initially clean. This is documentation
recording of an owner-approved decision, not a source fix or final whole-phase review.

## Authorization and reasoning

The orchestrator released exactly seven documentation paths after the owner accepted option
(c), existing terminal-only settings. Architectural ownership remains with the orchestrator;
this worker records the accepted choice mechanically. The owner's exact dated approval and
UX reasoning are preserved in [ADR-0015](../../../decisions/0015-form-display-compatibility.md).
The decision is temporary: ease of use, convenience and security together should shape smooth
desktop-agent/LLM integration for programmers new to proxies. The extra terminal and exact-call
retry are acknowledged costs, not the intended final UX. No native-integration feasibility or
future UI implementation is inferred. Brief E2/E3 are unchanged.

## Evidence and limits

The owner/coordinator supplied these observations from the isolated Claude Code 2.1.330 smoke
on the frozen candidate; this worker did not launch a client, model, observer or approval UI:

- The code/server were visible and the instruction clipped. Tool, impact, reasons,
  fingerprint, arguments and the end marker were hidden behind `(+10 more lines)`.
  Ctrl+O exposed tool arguments only. Complete in-chat disclosure **FAILED** and stays failed.
- Correct-code actions executed; wrong-code and close/Esc denied. Those are outcome checks,
  not evidence of human presence or informed disclosure.
- One second-terminal approval with `in_chat = false` yielded exactly one upstream execution.
  This does not establish visibility of every subject field or provenance evidence.
- Downstream `approval_channel = input_required` identifies modern 2026-07-28 with the installed
  SDK registry. The fixture's independent upstream 2025-11-25 negotiation says nothing about
  Claude's downstream identity/protocol. Actual wire `clientInfo` name/version is unavailable
  in existing safe events/fixtures; the installed binary version is a separate observation.

Source inspection in the preceding proposal task (`task_31a9737978b2`) checked the complete
prompt template and bounds, channel selection, server dispatch, policy presets and installed
MCP/mcp-types 2.3.0 source. The SDK's optional self-reported identity cannot attest rendering or
support a reliable version guard; modern capabilities remain per request. The public
[open firsthand issue #102766](https://github.com/anthropics/claude-code/issues/102766), read
2026-11-23, corroborates multiline/long-line/field clipping and Ctrl+O limitations. It does not
prove the local defect's cause or a future fix boundary. These are source/reported facts;
the inference is that the existing terminal path is the supported interim accommodation,
subject to its complete-display contract and native evidence.

## Actual modified subset

- `docs/decisions/0015-form-display-compatibility.md`: accepted dated decision, scope, evidence,
  existing settings, alternatives, invariants and interim UX intent.
- `docs/decisions/0011-approval.md`: only the narrow status/supersession pointer; body preserved.
- `docs/plans/phase-4.md`: only section 7 manual acceptance/compatibility clarification; original
  failed form result retained and CI fixture/security criteria preserved.
- `docs/approval.md`: short terminal-only operator recipe and serialization/visibility limits.
- `docs/architecture/overview.md`: interim support boundary without changing architecture.
- `docs/traceability.md`: capability E's observed scope, remaining evidence and open gates.
- This worklog.

No source, tests, scripts, dependencies, workflow, project brief, example policy, active
acceptance reports or matrix report changed. No client configuration, credential, account,
model download, new setting, SDK guard, cloud service or Phase 5 work was accessed or added.

## Verification

Actual checks, using the existing locked environment without optional models:

| Command/check | Observed result |
|---|---|
| `git status --short`; `git rev-parse HEAD`; ADR filename discovery | Initially clean at the exact frozen base; ADR-0015 unused |
| `Get-Content` / `rg` for owned docs, ADR-0001, example policy and Windows addendum; configured native `orca skills get orchestration` | Read current content, supersession rule and runtime reporting guide; no managed-skill edits |
| Scratch `check_display_docs.py`, run with the venv Python | Exit 0: exactly seven released paths; ADR-0011 baseline unchanged except two status lines; plan unchanged outside section 7's manual paragraph; all 90 local Markdown targets/anchors valid; balanced fences |
| Same scratch check: resolve the exact operator-guide snippet against the existing example | Explicit `in_chat=false`, `terminal=true`, `runtime_downgrade=deny` retained across all three presets |
| `uv run mcp-security-proxy policy validate examples/policy.example.toml` | Exit 0: `policy is valid: version 1, 2 server(s), 3 rule(s)`; `approval: off (no [approval] section; every escalation is blocked)` |
| `uv run mcp-security-proxy policy validate SCRATCH_POLICY` (unchanged example plus exact guide snippet) | Exit 0: same version/server/rule counts; `mode=terminal-only`, `runtime_downgrade=deny`, `mode_lease_s=300`; in-chat false and terminal true explicit; other fields preset. Secure/in-chat alternatives retain in-chat false and report the same effective settings |
| `git diff --check` | Exit 0, no output |
| Diff against frozen base for source/tests/scripts/dependencies/workflows/examples/brief | Empty; exact scope check also confirms both active acceptance reports and matrix report untouched |

The first sandboxed venv invocation could not reach its host Python (`No Python at ...`);
the same interpreter completed the checks with permitted escalation. No installation, PATH
change, model/client launch or sandbox bypass was used. Scratch check/policy files are outside
the repository and are not committed; machine-specific paths are omitted here.

Tests, Ruff, mypy and build were not rerun: this is a pure documentation change with
implementation/test/dependency/workflow equality to the frozen candidate. This does not waive
the phase's existing CI and security criteria. Commit identity and final clean-tree result
are reported through `worker_done` after committing.

## Remaining gates and deviations

No deviation from the released scope. The complete native terminal subject, including every
fixed reason, descriptor fingerprint, arguments and applicable first-observation evidence
through the end of its bounded escaped pages, remains unobserved in the evidence supplied to
this task. Unavailable/incomplete/expired terminal denial and named/unnamed hook-reason behavior
need their actual acceptance record; do not infer them from source or the single execution.
The separate acceptance worker supplies remaining owner observations. There is no extra
physical Linux, resize or model-context gate. No other session/worktree was contacted.

Remaining native smoke must settle before the one final independent Astra whole-phase review.
Owner review/merge and G4 remain open. No push, merge, new review session or Phase 4 completion
is claimed. The resulting atomic documentation commit is reported through `worker_done`;
use `git log --oneline` on this branch for its identifier.
