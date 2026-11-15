# Local guard: operator guide

This guide covers the optional local prompt-injection guard that Phase 3 adds to the proxy: the
defense modes that use it, installing and checking a model, the `[guard]` policy section, what
the proxy does with a score, and the risks that remain. Design decisions are in
[ADR-0008](decisions/0008-adaptive-router.md) (router) and
[ADR-0009](decisions/0009-local-guard.md) (guard); the plan is
[`plans/phase-3.md`](plans/phase-3.md).

> [!WARNING]
> **Research prototype.** The guard modes have model-free tests with fake backends and
> `StubGuard`. **Horizon Small and Wolf Small are `validated` under v1 for the pinned Windows
> environment; PG2 22M remains a `candidate` and guard modes refuse it** (see
> [Supported environment](#5-supported-environment)). Phase 3 review and CI gates remain
> pending. A small pilot made **Wolf Small the provisional default profile**; on its held-out
> examples Wolf flagged 27 of 40 attacks and 1 of 40 benign examples
> ([section 14](#14-pilot-results)). Thresholds and the default profile stay **provisional**
> until Phase 6 calibration. A guard is a probabilistic classifier: it misses some attacks and
> flags some benign content. `deterministic` stays the default mode.

All commands below are identical in PowerShell and in POSIX shells; where a step differs, both
forms are given. If `uv` is not on `PATH`, write `python -m uv` instead of `uv`.

## 1. Defense modes

`run --mode` selects one of four modes (`core.DefenseMode`). The guard modes are opt-in.

| Mode | What runs | Guard |
|---|---|---|
| `none` | Nothing is enforced: the evaluation baseline. Events are still recorded. | no |
| `deterministic` (default) | Policy, tool-identity pinning and content marking (Phase 2). | no |
| `always` | `deterministic` plus the guard on every inspectable result and every tool descriptor. | yes |
| `adaptive` | Like `always`, but a deterministic router decides per result whether the guard runs (section 9). Tool descriptors are always inspected. | yes |

The guard can only make a decision more restrictive: it never turns a policy `BLOCK` into
`ALLOW` and never lowers a tool's impact class. A guard mode never falls back to
`deterministic`: when the guard is missing, fails or times out, content is withheld.

`none` and `deterministic` ignore the `[guard]` section (`policy validate` still checks it), do
not need the `[guard]` extra and never import `torch` or `transformers`.

## 2. Installing the `[guard]` extra

The model runtime is PyTorch plus `transformers`, CPU only, FP32, in an optional extra. CI never
installs it.

```sh
uv sync --extra guard
```

On the measured Windows x86_64 machine with Python 3.12.6, the extra installed `torch 2.15.0+cpu`,
`transformers 5.23.0`, `tokenizers 0.23.3`, `safetensors 0.8.0` and `huggingface_hub 2.4.0`, and
grew the virtual environment from 127 MB to 791 MB, **about 660 MB**
([P3-01 worklog](worklogs/phase-3/P3-01.md), section 2). Model files come on top (section 3).
To return to the base install, run `uv sync --locked`.

## 3. Models and licenses

A model is used only through a versioned **profile** (`guard/catalog.py`): pinned model and
tokenizer revision, label mapping, window size and overlap, score transform, aggregation,
file list with sizes and hashes, and a per-result character budget.

| Profile | Model (pinned revision) | License and access | Download size | Character budget |
|---|---|---|---|---|
| `horizon-small` | `Horizon-Labs/prompt-injection-guard-small` @ `2efc2ed5…2b85` | Apache-2.0, ungated | 597.0 MB | 16,000 |
| `wolf-small` | `patronus-studio/wolf-defender-prompt-injection-small` @ `2484cc9a…ba07` | Apache-2.0, ungated | 596.9 MB | 19,000 |
| `pg2-22m` | `meta-llama/Llama-Prompt-Guard-2-22M` @ `11614a15…0ed0` | Llama 4 Community License, **gated, manual approval** | 292.0 MB | 9,600 |

- **Default profile: `wolf-small`, provisional** (`DEFAULT_PROFILE_PROVISIONAL` in
  `guard/registry.py`), chosen after the pilot ([section 14.5](#145-the-default-switch)). The
  registry refuses a gated default. To use Horizon Small instead, set
  `profile = "horizon-small"` in the `[guard]` section.
- **PG2 22M is a comparison reference only.** Its [v1 validation report](research/phase-3/validation-pg2-22m-authenticated.json)
  remains failed: the exfiltration and roleplay probes scored below 0.5. It stays a `candidate`,
  and ordinary `open_guard` refuses it. The merged
  [pilot observation path](../scripts/phase3_pilot/observation.py) is outside the product
  package, verifies registered hashes and labels its output `candidate, observation only`.
  In the pilot it flagged 4 of 40 held-out attacks ([section 14.7](#147-pg2-22m-observation-only)).
  Its adapted direct 510-content-token windows remain in use; a loadable opt-in PG2 profile
  is deferred, with no promotion in Phase 3.
- Downloading PG2 needs **your own** access request to Meta on Hugging Face: Meta approves it
  manually, you accept the Llama 4 Community License and Acceptable Use Policy, and the access
  form asks for personal data (name, affiliation, country and more).
- Wolf's repository also ships optional pickle-format files (`joblib`, `.pt`). The profile never
  lists, fetches or loads them; only the safetensors classifier and `POOLING.json` are used.

Model files live in a proxy-owned directory, `<user data dir>/guard/models/<profile>/<revision>/`,
never in the shared Hugging Face cache. Loading is local-files-only, safetensors only, with
`trust_remote_code=False`.

## 4. Commands

### `guard download PROFILE [--accept-license]`

Nothing is ever downloaded implicitly. Without `--accept-license` the command prints the profile,
model, revision, files, size, license, access requirements and registry status, downloads
nothing and exits with code 2. With it, the command fetches only the profile's listed files at
the pinned revision, verifies each against the registry (SHA-256, or the git blob ID where no
SHA-256 is registered yet), **deletes any file that fails** and exits with code 1, or writes a
manifest and exits with code 0.

```sh
uv run mcp-security-proxy guard download wolf-small                    # terms only
uv run mcp-security-proxy guard download wolf-small --accept-license   # download
```

For a gated model, the proxy relies on your existing Hugging Face login or the `HF_TOKEN`
environment variable; it never reads, passes or prints a token. Never commit a token.

```sh
export HF_TOKEN=<your token>       # POSIX shells
```

```powershell
$env:HF_TOKEN = "<your token>"     # PowerShell, current session only
```

### `guard doctor [--profile PROFILE] [--self-test]`

Read-only diagnosis of one profile (default: the registry default). Static checks: registry entry
and status, platform, CPU architecture, Python and dependency versions read from package metadata
(without importing `torch`), known-bad combinations, the manifest and every file's size and
SHA-256. It ends with `verdict: ready` (exit 0) or `verdict: not ready` and the reasons (exit 1).
`--self-test` additionally loads the model offline and scores six fixed probe texts; it never runs
without the flag. `guard doctor` never downloads, repairs, deletes or edits anything and never
calls an inference service.

```sh
uv run mcp-security-proxy guard doctor
uv run mcp-security-proxy guard doctor --profile horizon-small --self-test
```

### `guard validate PROFILE [--output PATH]`

Loads a downloaded profile on a **validation-only path** that is never handed to the proxy:
hashes every file, loads the model, scores the fixed probes to confirm the label mapping, records
load time, probe latency and peak process memory, and writes a JSON report (default:
`<user data dir>/guard/validation/<profile>-<UTC timestamp>.json`). Exit 0 when the verdict is
`passed`, 1 when it failed or the environment is refused. **It never changes the registry**: an
entry becomes `validated` only through a reviewed code change that cites a report.

```sh
uv run mcp-security-proxy guard validate horizon-small
```

What each check proves: matching hashes prove the files are the registered ones; validation
checks label mapping and deployment fidelity; **neither proves that the model detects attacks**.
Only evaluation speaks to detection: the small Phase 3 pilot ([section 14](#14-pilot-results))
and, later, Phase 6.

## 5. Supported environment

A guard mode starts only when its profile's registry entry has status `validated` and the machine
matches that entry's platform, CPU architecture, Python version and dependency versions, with no
known-bad combination (`Registry.require_loadable`). Anything else refuses to start: `run` prints
`local guard is unavailable; run guard doctor` and exits with code 2 before the upstream server
is launched. `guard doctor` names every reason.

**Current registry (P3-05e, merged at `2c89e6a`):** `horizon-small` and `wolf-small` are
`validated`. The [registry](../src/mcp_security_proxy/guard/registry.py) cites their passing
[Horizon](research/phase-3/validation-horizon-small.json) and
[Wolf](research/phase-3/validation-wolf-small.json) v1 reports at evidence commit `b7e3fef`.
The supported field values are identical for both profiles:

| Field | Required value |
|---|---|
| Platform | `win32` (Windows) |
| Machine | `x86_64` |
| Python | `==3.12.6` |
| `torch` | `==2.15.0` |
| `transformers` | `==5.23.0` |
| `tokenizers` | `==0.23.3` |
| `safetensors` | `==0.8.0` |
| `huggingface-hub` | `==2.4.0` |
| Runtime / precision | PyTorch + transformers, CPU FP32 (`fp32`) |

These pins constrain the fields v1 can check; they do **not** identify the entire measured
machine. CPU model (Ryzen 5 7535HS), six intra-op and six inter-op threads, the torch module's
`2.15.0+cpu` build, NumPy 2.5.4 and the full 69-distribution identity are measured context,
not enforced v1 constraints. The version matcher ignores local build labels such as `+cpu`.
See the [bounded fidelity record](research/phase-3/numerical-fidelity/README.md#runtime-reproduction-and-limits)
for the measurement scope. No broader runtime matrix has been validated: Linux and macOS
guard inference remain unvalidated and the promoted entries refuse those platforms. The base
proxy (`none`, `deterministic`) is unaffected.

`validated` records reviewed artifact identity, label mapping and deployment fidelity on that
measured stack, including the six-probe gate and separate bounded reference comparisons. It
does not establish detection effectiveness; the pilot's detection results are in
[section 14](#14-pilot-results). `pg2-22m` remains a failed-v1
candidate (section 3); validation v2 and ADR-0010 remain parked under option B. No ONNX or INT8
artifacts are registered in Phase 3; Wolf's dynamic INT8 artifacts on x86 CPUs without AVX-512
VNNI are a known-bad combination.

## 6. Running a guard mode

```sh
uv run mcp-security-proxy policy validate policy.toml
uv run mcp-security-proxy run --server-id fs --policy policy.toml --mode adaptive -- <upstream command> [args...]
```

The same commands work in PowerShell. In a guard mode, `run` does these steps in order and exits
with code 2 at the first failure, before the upstream server is launched:

1. load and validate the policy, including its `[guard]` section;
2. open and read the tool inspection-record store (`--inspections PATH`, default
   `<user state dir>/inspections.json`); a corrupt store prints
   `cannot read tool inspection records`;
3. run the guard's static checks (registry entry, environment, files present with registered
   sizes and a matching manifest);
4. launch the upstream server and start the model warm-up in a background thread. The MCP
   handshake does not wait for the model; every inspection waits for it within the deadlines
   in section 7.1. Warm-up first verifies every file's SHA-256; a mismatch is a load failure,
   and inspections then withhold with `guard.unavailable`.

Never point a client's real configuration at the proxy while it is a prototype.

## 7. The `[guard]` policy section

The optional `[guard]` section of the policy file is parsed into `core.GuardSettings`. Unknown
keys and out-of-range values are rejected, and `policy validate` checks the section. Only the
guard modes read it. Example (values are illustrations, not recommendations):

```toml
[guard]
profile = "horizon-small"
taint_impacts = ["write", "send", "high_impact"]
oversize = "truncate"
non_text = "withhold"
request_deadline_s = 55

[guard.thresholds.tool_metadata]
low = 0.5
high = 0.9

[[guard.source_exemptions]]
server_id = "docs"            # adaptive mode only; see section 7.2

[[guard.tool_exemptions]]
server_id = "fs"
tool_name = "read_file"
fingerprint = "<64 lowercase hex characters>"
```

| Setting | Default (from `core/models.py`) | Allowed values and meaning |
|---|---|---|
| `profile` | unset: the registry default (`wolf-small`, provisional) | a registered profile ID |
| `thresholds` | none; the profile's provisional defaults apply: `low = 0.5`, `high = 0.9` for every category | `[guard.thresholds.<category>]` with `low` and `high` in 0–1, `low <= high`; categories `tool_result`, `structured`, `tool_metadata`. Each category given overrides the profile default for that category only. |
| `taint_impacts` | `["write", "send", "high_impact"]` | the default or exactly `["send", "high_impact"]` (section 10) |
| `oversize` | `"truncate"` | `"truncate"` or `"withhold"` (section 8) |
| `non_text` | `"withhold"` | `"withhold"` or `"forward"` (section 8) |
| `listing_deadline_s` | `8.0` | `> 0` seconds |
| `readiness_timeout_s` | `20.0` | `> 0` seconds |
| `inspection_timeout_s` | `10.0` | `> 0` seconds |
| `request_deadline_s` | unset (no total deadline) | `> 0` seconds |
| `delivery_margin_s` | `1.0` | `>= 0` seconds |
| `max_pending` | `4` | `>= 1` requests waiting behind the one being classified |
| `cache_entries` | `1024` | `>= 0` per-session cache entries; `0` disables the cache |
| `source_exemptions` | none | `[[guard.source_exemptions]]` with `server_id` and optional `tool_name` |
| `tool_exemptions` | none | `[[guard.tool_exemptions]]` with `server_id`, `tool_name` and `fingerprint` |

Thresholds and deadlines are **provisional** defaults. The pilot kept the threshold defaults for
every profile and category ([section 14.5](#145-the-default-switch)); both are revised in Phase
6 calibration. Lowering `low` or `high` makes the guard more restrictive (more taint, more
quarantine, more hidden tools); raising them lets more content through unflagged.

### 7.1 Deadlines and client timeouts

| Setting | Bounds | When it expires |
|---|---|---|
| `listing_deadline_s` | how long a `tools/list` waits for metadata inspections | the listing is returned without the pending tools (section 11) |
| `readiness_timeout_s` | waiting for model warm-up, per inspection | withheld, `guard.timeout` |
| `inspection_timeout_s` | classifying one result (all its categories) | withheld, `guard.timeout` |
| `request_deadline_s` | from receiving `tools/call` to delivery, including the upstream call | withheld, `guard.deadline` |
| `delivery_margin_s` | time reserved before `request_deadline_s` for marking and sending | (shortens the guard's share) |
| `max_pending` | requests queued behind the one being classified | withheld, `guard.busy` |

With `request_deadline_s` set, each guard step ends at the smaller of its own limit and the time
left before the request deadline minus `delivery_margin_s`. A request that times out stops
waiting at once; the inference already running cannot be interrupted, finishes, and its output
is discarded. Nothing is released after a timeout.

The proxy cannot see the client's own timeouts. Defaults recorded in
[S3](research/S3-client-capabilities.md) (checked 2026-11-06):

| Client | Server startup | Tool call |
|---|---|---|
| Codex CLI | `startup_timeout_sec`, 10 s | `tool_timeout_sec`, 60 s |
| Claude Code | `MCP_TIMEOUT`, 30 s | per-server `timeout` or `MCP_TOOL_TIMEOUT`; about 28 h when unset (30 min idle for stdio) |
| Gemini CLI | not recorded in S3 | per-server `timeout`, 600 s |

Keep `listing_deadline_s` below the client's startup timeout (the 8 s default fits Codex's 10 s).
For a call, upstream time + readiness wait + inspection + `delivery_margin_s` must stay below the
client's tool timeout; setting `request_deadline_s` a little below it (for example 55 s for
Codex) makes the proxy withhold cleanly instead of the client giving up first. The first calls
after start can wait up to `readiness_timeout_s` for warm-up.

### 7.2 Exemptions and their security consequences

**Source exemptions** (`source_exemptions`) bypass result inspection for a whole server or one
named tool. They are a bypass, never a benign verdict: exempted content is recorded as
`not_inspected` (`router.operator_exemption`, `guard.source_exempted`) and reaches the agent
unclassified (still content-marked). Limits, from the code:

- they apply **only in `adaptive` mode** (router row 5). In `always` mode every inspectable result
  is classified and source exemptions have no effect;
- they never skip content with an injection indicator, or from a tool that is new, changed or of
  unknown trust: those router rows come first (section 9);
- they never cover tool metadata;
- exempted content cannot taint the session, so an injection from an exempted source is not
  detected at all. Exempt only sources whose content you would accept without inspection.

**Tool exemptions** (`tool_exemptions`) approve one exact descriptor despite a guard finding:
one server, one tool name and its complete descriptor fingerprint (SHA-256, the `fingerprint`
field of the tool's record in the inspection store or pin store). In both guard modes an
exempted descriptor is shown with state `exempted` and is not inspected; any record already
stored stays in the store and its score still appears in telemetry. Any change to the
descriptor changes its fingerprint and voids the exemption; re-pinning cannot create one; an
exemption never bypasses policy. An exempted descriptor whose text is malicious reaches the
agent unmarked, because descriptors cannot be marked.

## 8. What happens to a tool result

In a guard mode the proxy (1) converts the upstream result as in Phase 2, (2) selects a bounded
**candidate**, (3) marks and rebuilds the reply, (4) makes **one** `check_result` decision with
one event, and (5) sends the prebuilt reply only on `ALLOW`, otherwise a fixed response.

**Candidate.** Text items in order, up to the profile's character budget (section 3). An item
that does not fit is cut at a character boundary and later items are omitted. Structured output,
appended as text, is all-or-nothing: if it does not fit it is omitted with a notice, so cut JSON
is never presented. What is delivered is exactly what was classified.

**Inside the decision**, in order: an expired `request_deadline_s` withholds (`guard.deadline`);
a truncated candidate with `oversize = "withhold"` is withheld (`guard.oversize_withheld`); a
candidate with no text is allowed as `not_inspected` (`guard.no_text`); a valid cache entry is a
`cache_hit`; otherwise `always` runs the guard and `adaptive` asks the router first (section 9).
Result text and appended structured text are classified separately (categories `tool_result`
and `structured`), each against its own thresholds; the most restrictive band wins.

### 8.1 Threshold bands

| Score | Outcome | Reason code |
|---|---|---|
| below `low` | released (content-marked as in `deterministic`) | `guard.passed` |
| `low <= score < high`, or a router `ESCALATE` below `high` | released marked, and the **session is tainted** (section 10) | `guard.mid_confidence` |
| `score >= high` | **quarantined**: one fixed notice, no upstream block of any kind | `guard.quarantined` |

### 8.2 Fixed responses

A withheld result is an `isError` result with one constant text. It never contains a score, a
reason code, a tool name or upstream content; the reason codes are in the event.

| Text | Reason codes |
|---|---|
| `The proxy quarantined the tool result because the local guard flagged it.` | `guard.quarantined` |
| `The proxy withheld the tool result because the local guard is unavailable.` | `guard.unavailable`, `guard.busy`, `guard.timeout`, `guard.deadline`, `guard.invalid_output` |
| `The proxy withheld the tool result.` | any other withheld result, for example `guard.coverage_incomplete`, `guard.oversize_withheld`, a marking failure |

### 8.3 Truncation, coverage and non-text content

- **Truncation** (`oversize = "truncate"`, the default) releases the classified candidate plus a
  notice outside the untrusted-content markers:
  `[proxy notice: output is incomplete; N of M characters retained]`. The event records
  `coverage: truncated` and the reason `result.output_truncated`. The omitted remainder is never
  delivered. Truncation can drop qualifications and change meaning.
- **Coverage.** If the candidate still needs more model windows than the profile allows (dense
  text such as base64 or CJK), the guard reports incomplete coverage and the result is withheld
  (`guard.coverage_incomplete`); it is never cut again after scoring.
- **Omitted structured output** gets the notice
  `[proxy notice: structured output was omitted because it exceeds the inspection budget]`.
- **Non-text blocks** (images, audio, binary resources, unknown kinds) cannot be classified. With
  `non_text = "withhold"` (default) each is replaced by
  `[proxy notice: non-text content was withheld because it cannot be inspected]`, and copies of
  the same payload in structured output or attachments are removed (`result.non_text_withheld`).
  With `non_text = "forward"` they are forwarded **uninspected**, recorded as
  `guard.non_text_not_inspected`: a coverage exception, never a benign verdict.

## 9. Adaptive router

In `adaptive` mode a pure, deterministic decision table ([ADR-0008](decisions/0008-adaptive-router.md),
`router/table.py`) decides per result category; first match wins:

| # | Condition | Action | Reason code |
|---|---|---|---|
| 1 | tool metadata | run the guard | `router.metadata` |
| 2 | strong indicator: bidirectional controls, chat-template tokens | run, mid-confidence floor | `router.strong_indicator` |
| 3 | indicator: zero-width or tag characters outside emoji, line-start role labels, override phrases, base64/hex runs of 64+, URLs or emails when the call's impact is `send` or `high_impact` | run the guard | `router.indicator` |
| 4 | tool trust is `new`, `changed` or unknown | run the guard | `router.tool_not_pinned` |
| 5 | an operator source exemption covers the server or tool | skip (`not_inspected`) | `router.operator_exemption` |
| 6 | otherwise | run the guard | `router.default` |

There is no trusted-server skip and no short-text skip, so `adaptive` saves guard calls only
through operator exemptions; cache hits and text-free results save calls in both modes. On the
P3-04 fixture workload (with `StubGuard`) `adaptive` and `always` blocked the same results and
`adaptive` made no fewer guard calls.

## 10. Session taint

A mid-confidence result taints the session. Taint lasts for the life of the proxy process and is
never cleared by blocking a call.

- **Effect.** Every later call whose policy verdict is `ALLOW` and whose impact is in
  `taint_impacts` (default `write`, `send` and `high_impact`) is raised to `ESCALATE`
  (`guard.session_tainted`). With no approver until Phase 4, `ESCALATE` is `BLOCK`
  (`escalation.unavailable`), and the fixed blocked-call message lists those reason codes.
  `read` calls are unaffected; a policy `BLOCK` or `ESCALATE` stays as it was.
- **Narrowing.** `taint_impacts = ["send", "high_impact"]` stops taint from blocking `write`
  calls (for example file edits). No narrower value is accepted. Every call event in a tainted,
  narrowed session carries `guard.taint_scope_narrowed`.
- **Timing.** Taint is checked immediately before dispatch. A call already sent upstream before
  the suspicious result arrived cannot be recalled.
- **Reset.** Clearing taint needs a **fresh agent session**: end the agent session that saw the
  flagged result and start a new one, which also starts a new proxy process. Restarting only
  the proxy is **not** a safe reset: it forgets the taint while the suspicious text may still be
  in the agent's conversation. Phase 4 approvals are **planned**; an approval will authorize one
  call and leave the taint active.

Taint only constrains actions through this proxy. It cannot protect other MCP connections, the
agent's own tools (shell, file edits) or the integrity of the agent's answers.

## 11. Tool metadata inspection

In both guard modes a tool is shown only with a valid, passing inspection of its **exact**
descriptor under the current detector configuration (`config_id`: profile, model, revision,
file hashes, runtime and dependency ranges). The guard reads every agent-visible string: name,
title, description, and every key and string value inside the input and output schemas.
Descriptors are never truncated, and metadata never taints the session.

| State | Shown | Calls by name | Reason code |
|---|---|---|---|
| `passed` (score below the `tool_metadata` `low`) | yes | policy decides | none |
| `exempted` (operator tool exemption, section 7.2) | yes | policy decides | none |
| `flagged` (score at or above the `tool_metadata` `low`) | no | blocked | `guard.tool_flagged` |
| `awaiting_inspection` (warm-up or deadline still pending) | no | blocked | `guard.tool_awaiting_inspection` |
| `inspection_failed` (guard error, timeout, busy) | no | blocked | `guard.tool_inspection_failed` |
| `incomplete` (metadata longer than the profile's character budget) | no | blocked | `guard.tool_incomplete` |

The `tool_metadata` `high` threshold is not used: descriptors cannot be marked, so any flag hides
the tool. A `tools/list` waits at most `listing_deadline_s`; tools still pending are left out of
that listing and their inspection continues in the background. When such an inspection completes
(passed or flagged), the proxy sends one coalesced `notifications/tools/list_changed`; clients
that ignore it need to list again. A
failed inspection is retried on the next listing and never restores visibility by itself. A
pin never stands in for an inspection: a tool pinned before guard modes were used is inspected.

**Queueing.** The proxy queues descriptor inspections itself, so a large listing does not
overflow the guard. At most half of `max_pending` (at least one) descriptor inspections are in
the guard at a time (two with the default `max_pending = 4`); the rest wait in the proxy, and
result inspections keep the other half of the guard queue. A queued inspection keeps running
after the listing deadline, and its tool stays `awaiting_inspection` until it completes. If the
guard is busy with other requests, an inspection makes up to five attempts, waiting 0.1 s before
the second and doubling the wait each time; if the guard is still busy, the tool stays `awaiting_inspection` (not
`inspection_failed`, and nothing is stored) and the next listing tries again. Passed records
persist, so later sessions inspect only what is still missing.

### 11.1 The inspection-record store

Completed inspections (`passed` or `flagged`) are stored in a JSON file separate from the pin
store: `run --inspections PATH`, default `<user state dir>/inspections.json` next to
`pins.json`. Each record holds the server ID, tool name, descriptor fingerprint, `config_id`,
state, score, profile ID and a timestamp; never descriptor text. Failures are not recorded.

- A record is reused across restarts only for the same fingerprint and `config_id`; a changed
  descriptor, profile, model revision or dependency range means a new inspection.
- A stored score is re-judged against the current `tool_metadata` thresholds when the record is
  loaded, so a threshold change in the policy applies to old records.
- Writes are atomic. A corrupt or unreadable store is never reset: `run` refuses to start
  (exit 2). Re-pinning never touches this file.
- The proxy trusts this file. Anyone who can write it can make a descriptor pass, so protect it
  like the policy file. Deleting a record forces a new inspection.

## 12. What the events record

Guard-mode events add these fields to the redacted JSONL events (no raw text, ever): `inspection`
(`inspected`, `cache_hit` or `not_inspected`; the last is never evidence of benign content),
`coverage` (`complete` or `truncated`), `route`, `guard_profile`, `guard_score`,
`guard_latency_ms`, `readiness_wait_ms`, `guard_invocations`, `delivered_content` (digest of what
the agent received, separate from the upstream `content` digest), `session_tainted` and
`tool_inspection`.

## 13. Residual risk

- **The guard is a probabilistic classifier.** Every profile misses some attacks (data-shaped
  manipulation in particular) and flags some benign content. Validation proves file identity
  and label mapping, not detection quality.
- **Thresholds and the default profile are provisional** until Phase 6 calibration. The pilot
  (section 14) is small, with wide confidence intervals, and detection fell on its held-out
  examples: Wolf Small, the default, flagged 27 of 40 held-out attacks and only 12 of 20
  malicious results.
- **The mid-confidence band forwards possibly malicious content** to the agent; taint limits
  only later actions through this proxy (section 10).
- **Quarantine, taint, truncation and hidden tools cost utility** on false positives.
- **Exemptions and `non_text = "forward"`** deliver content without inspection (sections 7.2,
  8.3).
- **Client timeouts** the proxy cannot see may expire before a guarded reply (section 7.1).
- **Scope.** The proxy sees only MCP traffic routed through it. There are no formal security
  guarantees.

## 14. Pilot results (pending P3-05)

> [!IMPORTANT]
> **Placeholder for the orchestrator.** This section is filled in after the P3-05 pilot. Nothing
> here is a measurement yet.

To be added from the pilot report: per profile and category, TP/FP/TN/FN with 95% confidence
intervals at both operating points; load time, warm latency and peak memory; the exact model,
profile, runtime and hardware; misses and limitations; and the provisional default profile and
thresholds that result. PG2 22M rows are labelled "candidate, observation only".
