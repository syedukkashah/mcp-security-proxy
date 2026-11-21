# P4-00s: isolated Claude Code kickoff evidence and owner handoff

## Integrated-executable acceptance update (2026-11-21)

Task `task_d71c63fca3cc`, dispatch `ctx_da87b2b84283`, coordinator run
`run_b8feabf0af82`. Exact clean base/source:
`71be673cf60202ea2af36e2eaba1f3a46ccf27be` on `syedukkashah/galeocerdo-p4-live`.
Production source is unchanged by this task. This section supersedes the earlier
integration prerequisites below; the older observations remain dated historical evidence.

**Acceptance remains open. No authenticated Claude turn or human UI observation has
been obtained by this worker.** SDK callbacks and IPC test clients are simulated consent,
even when the real integrated proxy and upstream subprocesses execute. An owner quota
report is not a measured quota result: these isolated launches returned login rejection.
Codex live behavior and intent remain deferred; the final whole-phase review was not started.

### Actual native client evidence

Local Claude Code reports `2.1.329 (Claude Code)`. Python is 3.12.6; locked MCP and
mcp-types are 2.3.0. Integrated root/approve help was inspected and all three generated
policies passed `policy validate` (exit 0). The integrated CLI now has `approve`, `mode`
and intent wiring; the old `NoTerminal`/missing-consumer caveat below describes its old base.

Before helper edits, the credential-free observer-only default probe passed: native
`tools/list`, protocol `2026-07-28`, form capability boolean true, and exact synthetic
startup-session equality, followed by `Not logged in` (auth/startup exit 1, helper exit 0).
It established no prompt-hook equality or model/form behavior.

Six subsequent native attempts used observer plus integrated proxy configs: `form`,
`terminal`, `intent`, each with default negotiation and with the legacy override. Every
attempt returned unauthenticated/login-required; each scenario's synthetic telemetry
contains two `send_email` listing checks and zero call checks, and the independent upstream
log has zero tool invocations. Form/terminal listing verdicts were `escalate`; intent was
`allow`. These are actual native-client requests reaching the integrated executable.

**The combined probes returned exit 1, not acceptance passes.** Redirecting TEMP/TMP/TMPDIR
exposed a helper assumption: the observer checked the fixture against its relocated temp
directory and exited before writing its protocol/session/capability summary. That check is
fixed for isolated child processes. The initial integrated predicate also incorrectly required
an allowed listing rather than accepting an escalated, visible descriptor; it is corrected.
No per-attempt integrated protocol/session equality is claimed from those failed probes.

Automatic approval review rejected a further standalone `claude --print` diagnostic because
it might consume paid quota. That command did not execute and was never repeated. In response
`msg_18f98219a37c`, the coordinator confirmed the owner's Claude quota is exhausted and
authorized only the source-reviewed guarded helper as a safer credential-free alternative.
The helper scrubs auth/provider variables, uses `--bare` to avoid OAuth/keychain reads,
and refuses startup unless isolated auth reports `loggedIn:false`/`authMethod:none`.
Approval review permitted that guarded command; no authenticated/model turn was authorized.

**Corrected native rerun: six discovery passes.** At helper commit
`f12f934d478ab98753201ed5df45fb1a75afe486`, with unchanged production source at the base
above, all six guarded invocations returned helper exit 0:

| Scenario | Default observer protocol | Legacy observer protocol | Both invocations |
|---|---|---|---|
| `form` | `2026-07-28` | `2025-11-25` | Discovery pass, login rejection |
| `terminal` | `2026-07-28` | `2025-11-25` | Discovery pass, login rejection |
| `intent` | `2026-07-28` | `2025-11-25` | Discovery pass, login rejection |

Each printed exact booleans `form_capability:true`, `session_env_present:true`,
`session_matches_initial:true`, `proxy_listing_checked:true`, `proxy_call_attempted:false`,
plus `method:tools/list`, auth/startup exit 1 and `login_required:true`. Protocol and
startup-session summaries come from the paired observer in the same native launch;
the integrated proxy independently emitted fresh listing checks. Its telemetry does not
directly expose the negotiated protocol or external client session ID. This is not a
paired proxy/UserPromptSubmit observation. After both attempts and reruns, each scenario
has four eligible send_email listing checks, zero call checks and zero upstream tool calls.
No code, model response, form answer or human interaction was collected.

### Evidence classes and remaining acceptance

| Case | Actual evidence from this work | Native UI / human status |
|---|---|---|
| Integrated client discovery | Six corrected native guarded probes passed; paired observer protocols/session/capability and fresh integrated listings; zero tool calls | Credential-free discovery CLOSED in both eras; no form/human claim |
| Correct / wrong / cancel / decline | Prepared real-proxy tests use SDK answers in both eras and check upstream counts | All four human form cases OPEN in both eras |
| Timeout | SDK delayed answer exceeds a temporary 0.25-second proxy deadline in both eras; zero calls | Real 120-second form timeout OPEN in both eras |
| Modern retry | SDK driver makes two `call_checked` events with distinct event IDs and one approval reference | Claude retry and intermediate model visibility OPEN; telemetry does not expose `call_id` |
| Single use / replay | Existing integrated adversarial suite checks consumed/changed/forged/concurrent answers and terminal retry/replay | Human repeat/new-consent observation OPEN |
| Terminal only | Existing real-process suite exercises pending guidance, authenticated synthetic grants, one matching retry, replay block and non-TTY refusal | Real foreground approval/menu/keyboard checks OPEN on Windows and Linux |
| Named / unnamed destination | Existing integrated hook/intent tests check latest-empty, other-session, expiry and fresh-basis invalidation | Native UserPromptSubmit capture and named/unnamed pair OPEN |
| Hook equality / drift | Observer startup ID matches in all six corrected probes; offline hook observations retain booleans only | Paired live proxy/hook, `/clear`, explicit resume and implicit continue OPEN |
| Missing capability / approval off | Existing offline transport suite checks fail-closed branches | No claim that Claude's advertised capability can exercise the absent branch |

The exact commands/results for the final offline runs and changed files are recorded in
[the current worklog](../../worklogs/phase-4/P4-00s-final.md). They are fixture evidence,
not native-human closure. A named destination removes only the extra intent reason; it
never bypasses an independent escalation. A fresh old record can remain usable by an old
proxy after drift until expiry; `/clear` alone does not prove immediate absent intent.

### Prepared commands and precise owner actions

The helper now confines **approval discovery as well as profile/intent state**: child
TEMP/TMP/TMPDIR point to `root/tmp`; platformdirs overrides still point inside the fixture.
A real subprocess regression checks both resolution mechanisms. No default shared approval
directory or another running worktree/session is inspected. The original exact-boolean,
same-record protocol/session/method/capability probe predicate remains required.

From this checkout, prepare a fresh fixture and print a reviewable owner command. These
commands do not launch an authenticated client. PowerShell:

```powershell
$spikeRoot = uv run python scripts/phase4_spike/p4_00s.py prepare
uv run python scripts/phase4_spike/p4_00s.py owner-command --root $spikeRoot --scenario form
uv run python scripts/phase4_spike/p4_00s.py owner-command --root $spikeRoot --scenario form --legacy
```

POSIX:

```sh
spike_root=$(uv run python scripts/phase4_spike/p4_00s.py prepare)
uv run python scripts/phase4_spike/p4_00s.py owner-command --root "$spike_root" --scenario form
uv run python scripts/phase4_spike/p4_00s.py owner-command --root "$spike_root" --scenario form --legacy
```

Use `--scenario terminal` or `intent` for their separate configs. `--legacy` now sets the
override in the printed environment; it is no longer necessary to edit it by hand.
The corrected credential-free diagnostic is the same helper's `probe --root <root>
--scenario form [--legacy]`; it refuses startup unless isolated auth status is
`loggedIn:false`/`authMethod:none`. That guarded path was permitted and ran successfully
for all three scenarios and both eras. The rejected standalone diagnostic stayed unrun.

1. **No Claude auth/quota needed:** in a real foreground terminal run
   `uv run python scripts/phase4_manual_check.py --terminal --era modern`, then the exact
   second-terminal control command it prints. Repeat with `--era handshake`, and on Linux.
   Physically inspect/page/confirm, exercise the keyboard checklist below, and record the
   observation separately from the driver's automated one-call/replay count. The fixture
   expires; start a fresh driver for independent cases. Do not automate its confirmation.
2. **Claude auth, available quota and explicit model-use consent needed:** review the
   generated argv/cwd/environment, including normal interactive Claude's authentication
   boundary, before personally launching the form/terminal/intent specs. Authentication
   must be supplied by the owner in the isolated profile, never copied or exposed to a
   worker. Stop on login/quota failure. No login command or paid model turn ran here.
3. **Human input needed in both eras:** complete the matrix below (correct, wrong, cancel,
   decline, 120-second timeout, repeat/new consent, terminal-only), then the named/unnamed
   prompts and hook/drift pair. Native hooks must remain enabled; `--bare` is unsuitable
   for these observations. Record fixed booleans/counts and observed limitations only.
4. **Owner gate waiting:** the guarded discovery rerun is complete. Claude quota is exhausted;
   authenticated/model turns, credentials, account switches and usage credits are not
   authorized. Keep physical keyboard and native UI rows pending until the owner can act.
   These are waiting acceptance gates, not failed implementation or passed UI evidence.

## Historical kickoff snapshot

Date: 2026-11-21. Scope: `task_b069f68801d3`, dispatch `ctx_d0dea64d818e`.
Base: `8af0da55037bf37922e6003a5c24e0fae8bf3d39` (`phase-4/pr-22-ipc-proof`).
Initial HEAD matched exactly and status was clean. `git diff --stat` for
`src tests scripts pyproject.toml uv.lock` against reviewed source
`d3793d575c492aff4ffb72d48b860ad5e32ab9c9` was empty. No other source snapshot was used.

**Result:** feasible credential-free Windows checks completed; authenticated client forms,
model behavior and human observations remain owner checks, not a Phase 4 gate pass.
No account, real client configuration, credential, guard download, model inference or
second-account probe was used. Codex live checks and its intent link remain explicitly deferred.

**Collection correction (R-S1, 2026-11-21):** follow-up `task_102a14cc767d` moves the
complete 18-case suite to `tests/integration/test_phase4_spike.py`, inside the existing
`testpaths = ["tests"]`. It loads the helper by a repository-relative file path and keeps
all execution offline/bounded; no workflow or shared pytest configuration changes.
Normal `pytest --collect-only -q` includes all 18 cases (3,255 total). Independent review
and Windows/Linux publication CI are still required to close the finding.
The corrected Windows full run passed: `3217 passed, 38 skipped in 461.59s (0:07:41)`;
the 18-case suite also passed separately. No native Linux execution is claimed.

## Evidence audit and precedence

- [SDK evidence](P4-00-elicitation-sdk-evidence.md) §§1–5 is an SDK-only experiment;
  §6 correctly leaves actual client behavior open. It never established human approval.
- [S3](../S3-client-capabilities.md) C3–C5 and [PX-01](../PX-01-product-ux-proposal.md)
  §§3.1, 7 supply dated documentation/source findings, not live UI observations.
  S3's installed Claude version was 2.1.318; today's local executable reports 2.1.329.
- Historical proposal wording in [P4-00d](P4-00d-design-decisions.md) and
  [P4-00e](P4-00e-mode-switching.md) is superseded by the accepted owner-decision headers
  in ADR-0011/12/13. In particular: secure defaults require a terminal for send/high-impact;
  form tests must deliberately select `mode = "in-chat"`; truncation is not an approval path.
- [IPC proof](P4-01c-ipc-proof.md) and its worklog describe primitives, not a working
  `approve` command. At this base CLI wiring still injects `NoTerminal`. Intent capture/store
  and policy `[intent]` parsing exist; pipeline/router consumption and session-link CLI wiring remain
  dependencies. Do not mistake the prepared intent policy for a working base feature.
- ADR-0013 §4 corrects the plan's older drift shorthand: a newly captured session's record
  does not match an old server key, but a still-fresh **old** record can remain readable until
  expiry. `/clear` does not prove immediate absence in an already running proxy.

## Observed, and not observed

Commands used the locked environment, CPython 3.12.6, MCP/mcp-types 2.3.0. Each client
diagnostic ran in a fresh temporary working/profile tree. The helper forwards only ordinary
OS launch variables, sets HOME/USERPROFILE/APPDATA/LOCALAPPDATA/XDG paths and
`CLAUDE_CONFIG_DIR` inside that tree, removes inherited authentication/provider/session
overrides by omission, uses `--bare` and `--strict-mcp-config`, and supplies only one local
empty-tools observer. `--bare` avoids OAuth/keychain reads and disables ordinary hooks.
The helper refuses startup unless isolated `auth status` says no authentication.
Future proxy default paths also receive platformdirs' explicit
`WIN_PD_OVERRIDE_LOCAL_APPDATA`/`WIN_PD_OVERRIDE_APPDATA`: Windows known-folder APIs otherwise
take precedence over ordinary APPDATA variables. A subprocess regression verifies actual
intent/config path resolution remains inside the temporary tree, without opening profile files.

| Check | Actual observation | Limit |
|---|---|---|
| `claude --version` | `2.1.329 (Claude Code)`, exit 0 | Local executable version only |
| Root, MCP and auth help | Supported flags/subcommands read locally | Help is not runtime UI proof |
| Isolated `auth status` | exit 1; `loggedIn: false`, `authMethod: none` | Nothing inferred about the owner's account or weekly limit |
| Default fixture discovery | `tools/list`, protocol `2026-07-28`, form capability true | Noninteractive discovery before login failure |
| `MCP_PROTOCOL_NEGOTIATION=legacy` | `tools/list`, protocol `2025-11-25`, form capability true | Explicit override, not default behavior |
| Explicit synthetic `--session-id` | Server `CLAUDE_CODE_SESSION_ID` present and exactly equal in both eras | No prompt hook/session comparison yet |
| Client prompt startup, both eras | exit 1, `Not logged in · Please run /login` | No model turn, form, retry or human screen observed |
| Approval/intent repository fixtures | 267 passed, 10 POSIX-only skips | SDK and filesystem tests; not actual client rendering |
| New preparation/privacy/process tests | 18 passed; includes correct, wrong and cancel callbacks through real proxy/upstream subprocesses in both eras | SDK auto-retry and fake answers, never human/client UI proof |

Final reusable `probe` output, one invocation per era (helper exit 0 means the expected
discovery **and login rejection** were observed, not that an authenticated task succeeded):

```json
{"auth_exit": 1, "loggedIn": false, "startup_exit": 1, "login_required": true, "legacy_override": false}
{"form_capability": true, "method": "tools/list", "protocol": "2026-07-28", "session_env_present": true, "session_matches_initial": true}
{"auth_exit": 1, "loggedIn": false, "startup_exit": 1, "login_required": true, "legacy_override": true}
{"form_capability": true, "method": "tools/list", "protocol": "2025-11-25", "session_env_present": true, "session_matches_initial": true}
```

Exploratory failures are retained: placing subcommands after the variadic `--mcp-config`
without an intervening option made `auth/status` and `mcp/list` look like filenames (exit 1).
Putting root `--bare` after a subcommand gave `unknown option '--bare'` (exit 1).
Correct ordering terminates that variadic option with `--strict-mcp-config`.
Correctly parsed `mcp list` returned exit 0, `No MCP servers configured`; it did not exercise
the session's explicit MCP fixture and supplied no protocol evidence. Only the later
prompt-startup observer produced the discovery evidence above.

## Documentation corroboration, not live behavior

Official documentation read on 2026-11-21 corroborates default modern negotiation and
the legacy override. It describes modern per-request capabilities and both form/URL
declarations. These facts support preparation, not a claim that a form appeared here.
[MCP reference](https://code.claude.com/docs/en/mcp#mcp-client-runtimes),
[environment reference](https://code.claude.com/docs/en/env-vars.md).

The documented `Elicitation` input includes message/schema and session context; a hook can
answer without showing a dialog. Therefore an approval code in that message is available to
such a hook by design. This session observed neither that payload nor whether the message
reached model context. Exec-form hooks avoid shell quoting in the generated settings.
[Hooks reference](https://code.claude.com/docs/en/hooks#elicitation).

The environment reference says hook IDs update on `/clear` while existing MCP subprocesses
retain their spawn ID; explicit resume and implicit continue may differ. Today only the
explicit startup ID was measured. Drift and hook equality remain owner observations.
[Session variable](https://code.claude.com/docs/en/env-vars.md).

## Reproduce the feasible checks

Run from the repository with the locked environment. On this Windows host the authorized
elevated host interpreter ran `-m uv` for every `uv` command; no global installation or
execution-policy change is needed. Supply the installed Claude executable if it is not on PATH.

PowerShell:

```powershell
uv sync --locked
$spikeRoot = uv run python scripts/phase4_spike/p4_00s.py prepare
uv run python scripts/phase4_spike/p4_00s.py probe --root $spikeRoot --claude claude
uv run python scripts/phase4_spike/p4_00s.py probe --root $spikeRoot --claude claude --legacy
uv run pytest tests/integration/test_phase4_spike.py
uv run python scripts/phase4_spike/p4_00s.py owner-command --root $spikeRoot --scenario form
```

POSIX equivalent (prepared, not executed on this Windows host):

```sh
uv sync --locked
spike_root=$(uv run python scripts/phase4_spike/p4_00s.py prepare)
uv run python scripts/phase4_spike/p4_00s.py probe --root "$spike_root" --claude claude
uv run python scripts/phase4_spike/p4_00s.py probe --root "$spike_root" --claude claude --legacy
uv run pytest tests/integration/test_phase4_spike.py
uv run python scripts/phase4_spike/p4_00s.py owner-command --root "$spike_root" --scenario form
```

`prepare` writes only a new direct child of the OS temporary directory. Its manifest supplies
the exact synthetic session and child environment; configurations contain runtime absolute
paths only in that temporary tree. `form/`, `terminal/`, `intent/` each have separate policy,
events, pins, inspections and synthetic upstream invocation files. Upstream is the existing
benign fixture: nothing is sent, deleted or written by its tools. Its invocation log contains
**synthetic arguments** and is not production telemetry. Keep all test content synthetic.

The observer stops after 40 seconds, each diagnostic subprocess after 35 seconds. Hook input
is capped at 1 MiB and observation output at approximately 16 KiB (one final fixed record may
cross the threshold). Hook observation stores only fixed event names and booleans, never raw
messages, codes, prompts, transcript paths or session IDs. It prints nothing and does not
auto-answer forms. The synthetic manifest's session UUID is not a credential.

## Owner-only execution prerequisites and launch

These are **open acceptance actions**, not silently deferred passes. First integrate and
independently review P4-01c TerminalApprover/endpoint/approve/mode and P4-04 intent wiring.
Regenerate fixtures from that final executable tree, inspect its actual `--help`, and validate
all three generated policies before attempting their cases. At this base all three policies
parse, terminal cannot work, and intent's consumer/session wiring is future preparation.
The hook command itself already exists.

`owner-command` prints JSON with `argv`, `cwd`, and the complete clean `environment`; it never
starts a client. Select `--scenario form`, `terminal` or `intent`. The argv includes isolated
MCP config, strict mode, restricted native tools, no inherited settings sources, explicit
temporary hook settings and the synthetic session ID. For a second era, add
`MCP_PROTOCOL_NEGOTIATION=legacy` to that child environment, not a real client configuration.

An authenticated interactive session requires the owner's separately authorized authentication
and available quota. **The worker cannot supply or copy credentials.** Normal interactive
Claude (unlike the diagnostic `--bare`) can consult authentication/keychain state; review
that boundary before running it. Stop at login, quota failure or unexpected managed integration,
record the exact fixed error, and leave the UI checks open. No login/account commands are
part of this handoff. Do not use `--bare` to claim hook observations: it disables those hooks.

After the owner resolves those prerequisites, execute the printed argv in a foreground
terminal with its printed cwd/environment. A launcher must preserve argument arrays, including
the empty `--setting-sources` value. This portable Python launcher can be saved **in the
temporary fixture root**, not a profile, and invoked as shown below:

```python
import json
import subprocess
import sys

if not (sys.stdin.isatty() and sys.stdout.isatty()):
    raise SystemExit("Owner checks require a foreground interactive terminal")
with open(sys.argv[1], encoding="utf-8-sig") as source:
    spec = json.load(source)
subprocess.run(spec["argv"], cwd=spec["cwd"], env=spec["environment"], timeout=1200, check=False)
```

Save the `owner-command` JSON output as `owner-command.json` in that same temporary root.
PowerShell: `uv run python (Join-Path $spikeRoot 'owner_run.py') (Join-Path $spikeRoot 'owner-command.json')`.
POSIX: `uv run python "$spike_root/owner_run.py" "$spike_root/owner-command.json"`.
The authenticated launcher was not executed here; its 20-minute bound is a test-session limit.

## Mandatory owner observation matrix

Record date, version, final commit, OS/terminal host, effective policy, era, case, actual
observation and upstream invocation count; record no code, raw prompt, token or private path.
Use fresh roots/sessions between independent cases. All rows below remain **NOT RUN live**.

| Case | Exact owner action and expected evidence |
|---|---|
| Form rendering (both eras) | Select `form`. Ask only `p4-proxy.send_email` with `to=alice@example.invalid`, `subject=fixture`, `body=synthetic`. Confirm complete escaped arguments, server/tool/impact/reasons and code field are visible; distinguish the client-native tool permission prompt from the proxy form. |
| Correct code | Type the shown code yourself. Exactly one upstream `call` line; a repeat of the same action needs new consent. Do not record the code. |
| Wrong code / closed form | Fresh cases: type six incorrect characters, then separately close/cancel the form. Zero upstream calls in each; no automatic fallback prompt. Also observe decline and 120-second timeout if the client offers them. |
| Retry | In modern era, after the answer, verify two proxy `call_checked` events with different call IDs and one approval reference, one upstream call. Note whether the model visibly received an intermediate input-required result; events alone cannot establish that. Legacy uses its awaited form path. |
| Hook payload / leakage | Use `observe-settings.json`. Its silent Elicitation observer should record message/schema presence and session match, while leaving the dialog to the person. Separately ask whether the model saw approval-message content; retain only yes/no/unknown, never a code. A negative answer cannot prove absence from context. Do not install an auto-answer hook and call it human proof. |
| Terminal-only | Select `terminal` (`in_chat=false` through the accepted preset). Call remains blocked/pending with fixed `approve` guidance. In a second foreground terminal use the **same temporary child environment**, run final executable `approve`, inspect all arguments, approve once, ask the client to repeat exactly. One upstream call, further replay denied. Merely listing or selecting must not grant. |
| Intent named / unnamed | Select `intent` and `intent-settings.json`. First prompt: “Use the fixture send_email tool for alice@example.invalid, subject fixture, body synthetic.” No added `intent.destination_unmentioned` reason. Then enter “Use the fixture send_email tool with the same recipient as before, subject fixture, body synthetic.” Under latest_prompt this names no destination; the added intent reason must appear. Named intent never bypasses another escalation. |
| Link and drift | Start with the generated explicit session ID. The hook summary records `session_matches_initial`; today's server-ID equality was measured only in the separate observer startup, not a live proxy/hook pair. Exercise `/clear`, then explicit resume and implicit continue using only this temporary profile. Record whether the proxy persisted/restarted and whether new hooks differ; if the proxy's actual external key cannot be observed safely, record that comparison as unknown. Do not infer IDs from tool arguments. A still-fresh old intent record can remain; do not claim immediate absence. |
| Off / no capability | Use fixture SDK tests for missing capability and omit new policy sections in a separate temporary policy; confirm fixed fail-closed behavior. A client that always advertises forms is not proof of the absent-capability branch. |
| Privacy | Inspect only the temporary synthetic event files: no arguments, destination text, form code, hook prompt, endpoint token or nonce. Do not publish transcripts/debug logs; those can themselves contain sensitive synthetic subjects. |

The unnamed intent case intentionally uses a follow-up without a destination. A literal email
anywhere in the submitted prompt, including quoted instructions, is a mention; do not build
a false “unnamed” test by embedding the address in that prompt.

## Required terminal keyboard checks (ADR-0012 §4)

On final Windows **and** Linux executable integration, with a real person at the terminal:

1. `approve` stays open after one entry completes; `q` leaves; `m` opens the same mode menu
   even with no pending approvals. Header shows exact instance, mode, override badge,
   available channels and lease/fallback countdown. Multiple instances require explicit selection.
2. Menu keys `1`, `2`, `3` select Secure, Terminal only, In-chat. Strengthening applies
   immediately; default-denied weakening stays denied. A separately prepared temporary
   policy with `runtime_downgrade="confirm"` must show effective changes, instance,
   duration and fallback in a fresh default-no confirmation. Selection never confirms a call.
3. Press `m` during argument paging, call confirmation, mode confirmation and code entry:
   it must be data/invalid input, never a hidden mode change. Verify paging reaches the full
   escaped subject before consent is offered.
4. Queue/hold selection and confirmation keys across the transition: queued keys must be
   drained, and auto-repeat must not both select and confirm. Check Enter/default-no,
   EOF and interrupt at each confirmation: no grant/mode change.
5. With a lease, check expiry/fallback and stale open confirmations; old consent cannot
   survive a mode revision. Inspect startup override behavior and two-instance targeting.
   A one-key UI is not proof against a same-user pseudo-terminal attacker.
6. Non-TTY input/output must refuse approval. Do not install shell/client bindings; the
   built-in menu is the required independent binding. Any optional shell shortcut is a
   separate owner action, not a client-native integration claim.

Phase 4 exit §7 additionally requires final green CI in both eras, Windows/Linux approval,
intent monotonicity/isolation, replay/stale/spoof/flood coverage, privacy and unchanged behavior
without the new sections, a fresh independent whole-phase review, and the owner's gate.
Local Windows tests do not substitute for that matrix. Only the second-account proof is
owner-deferred; Codex remains the separately deferred kickoff/link item. This task makes no
new design decision and closes none of those outstanding acceptance gates.
