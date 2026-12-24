# P4-00s: isolated client acceptance and owner evidence

## Revised required owner smoke complete (2026-11-23)

Task `task_d71c63fca3cc`, dispatch `ctx_98153c467401`: the required smoke is complete under
the owner-approved [ADR-0015](../../../decisions/0015-form-display-compatibility.md) and revised
[Phase 4 section 7](../../plans/phase-4.md#7-exit-criteria), read from accepted Git object
`78a42b603e26258ce58eb2722d2a5f137eade601`. **Complete in-chat display remains FAILED and
temporarily unsupported on this tested deployment.** Terminal-only is the approved interim
compatibility path, not the intended final UX. No phase PASS, final review, push or merge
is performed or inferred by this worker's acceptance completion.

The owner has now supplied the final unnamed follow-up's client result: blocked with
`policy.rule_allow`, `intent.destination_unmentioned`, `escalation.denied`, no execution.
Safe native fixture events independently confirm intent unmentioned, pending then denied
on `input_required`, and **zero** unnamed upstream calls. The paired named case is intent
present, only `policy.rule_allow`, no added intent reason and **one** upstream execution.
Actual native hook observer totals are 11 UserPromptSubmit and 6 Elicitation events, all
matching the initial isolated session. The owner reported the final blocked result; no
separate screenshot or independent physical-key trace of this final form is claimed.
Callbacks alone are not counted as human UI proof: owner-provided results/screenshots and
actual execution logs are identified separately throughout this record.

| Revised acceptance item | Final evidence |
| --- | --- |
| Preserve correct-code / wrong-code / closed-form outcomes | Two separate accepted initial-subject rounds, one execution each; wrong and closed subjects zero. Owner explicitly confirmed deliberate wrong-code input; original screenshots/interruption reports remain dated evidence. These outcomes do not establish complete in-chat consent disclosure. |
| Second-terminal execution with in_chat=false | Native Claude owner terminal case: pending then approved on terminal channel, exactly one upstream execution, effective terminal-only/in_chat=false settings. |
| Complete terminal subject and applicable first-observation evidence | Two owner-rendered screenshots for fresh `p4-manual-b8i1e601`, directly inspected and matched to fixture; all labels, fixed reasons, reference, fingerprint, every escaped argument, end marker and page acknowledgement visible. One read, zero sends, blocked retry, driver exit 0. |
| Unavailable/incomplete/expired denial and exact single use | Accurately scoped preserved both-era native TTY/non-TTY evidence and exact already-green CI tests mapped below; no added physical gate or repeat paid turn. |
| Named / unnamed native hook behavior | Actual paired native decisions/counts above; named present/allow/one versus unnamed unmentioned/denied/zero. |

All acceptance inputs are synthetic and task-local. Claude Code 2.1.330 ran in one isolated
profile/session with strict fixture-only MCP config, clean environment, no built-in tools
or slash commands, generated observer/intent hooks and owner-operated normal authentication.
The worker entered no model prompt, approval code, consent or authentication answer and
read/copied no real profile/config/credential store. No new agent, install or model download.
Fresh provenance was quota-free; the owner-operated Claude smoke used the explicit quota-reset
release. Historical SDK tests and scripted native keys retain their distinct evidence classes.

Frozen production/test/script/build/workflow inputs remain exactly candidate
`b7336c78da73c0af96ff5562d160585a29931269`. Live client launch HEAD was `dde1eb4`; its
later evidence-only commits through pre-closeout `75c9091a517e1fd01424882c8be7095301d834cc`
did not alter those inputs. Exact comparisons exited 0; final diff whitespace checks passed.
No full suite was rerun for these documentation-only changes; hosted matrix results are
coordinator-reported, not claimed as newly executed local tests.

Remaining owner actions for **this revised smoke: none**. The coordinator assembles the
accepted compatibility documents/evidence before the separately required one final Astra
review; owner merge and G4 remain separate. Physical Linux keyboard, extra physical resize/
autorepeat, detailed live session drift/resume and additional live-era coverage remain
unmeasured supplemental limits, not invented exit gates. Actual wire clientInfo remains
unobserved; modern downstream is established by input_required plus the installed registry,
not inferred from the independently negotiated 2025-11-25 upstream or a self-reported name.
The original failed display, old expired/incomplete fixtures and uncertainty are preserved
below. No further model turn or client interruption was needed for completion.

## Complete terminal/provenance display correlated; unnamed intent pending (2026-11-23)

The owner supplied two actual rendered screenshots through coordinator
`msg_e3a5190e8cbe`; this worker inspected both local images directly. The driver screenshot
identifies fresh fixture `p4-manual-b8i1e601`, shows subject pending with read 1/send 0,
then blocked retry with read 1/send 0 and a shell prompt. The control screenshot shows
terminal-only, in_chat=false, the complete server/tool/impact, both fixed reasons
(`policy.rule_allow`, `provenance.destination_observed`), a first-local-observation reference,
descriptor fingerprint, every escaped argument and `End of arguments.` The full-page
acknowledgement precedes `[y/N]`; the screen returns to a still-pending menu, then `q`.
No positive grant is visible. This closes **complete native terminal disclosure, including
applicable provenance evidence**, rather than inferring visibility from snapshot assertions.

The displayed reference and exact control instance match the task-local fixture snapshot
and target; only those equality results are retained. Its reference labels identify
server `benign`, surface `result`, tool `read_file`. A genuine fixture read precedes the
observed provenance escalation. The reference is a random local ledger identifier created
by `LocalProvenance.observe_result`, not the telemetry `event_id`; no false join between
those identifiers is claimed. An initial manual transcription had an extra character;
direct image/file comparison corrected it and the exact match was verified.

Independent invocation-log inspection confirms exactly **one read and zero sends**.
Both send checks remain pending/block with provenance observed and terminal channel;
there is no approved dispatch. Actual shell previous-command status confirms driver exit
**0**, both panes are back at shell prompts, and no fixture endpoint record remains. The
screenshots are consistent with the requested blank-Enter decline, but do not independently
trace every physical key. Previously passed scripted native default-no checks provide that
behavioral evidence without another manual gate. No external operation or model call was
used in this provenance fixture, and no image/identifier/code/raw prompt was committed.

Fixture manifest and owner-gated launch preparation record HEAD
`f113c35751ca1d98cc685320fb83310c84dcb734`; correlation checkout HEAD is
`b614ca608b264adfa2eea1694a42836def183ce7`. Their difference is evidence documentation;
the checked source/test/script/build/workflow inputs remain exactly green
`b7336c78da73c0af96ff5562d160585a29931269`. The synthetic driver uses modern downstream;
its independent proxy-to-fixture protocol is `2025-11-25`. Old interrupted/expired
`p4-manual-s2fx7l2y` remains separately incomplete, not relabeled as this pass.

Only the unnamed real-Claude follow-up remains pending in this worker's revised smoke
mapping: latest safe intent events still contain only the named allow/present case,
with no unnamed call event. Zero unnamed invocations alone does not prove a performed
negative case. The owner must enter the already-issued destination-free follow-up, observe
the form, cancel without approval and report its result; logs must show
`intent.destination_unmentioned` and zero unapproved execution. Original in-chat complete
display remains FAILED/unsupported under accepted ADR-0015; no whole-smoke or phase PASS,
review, push or merge is claimed here.

## Owner-requested provenance reset; fresh gates waiting (2026-11-23)

Coordinator `msg_22f32d629ee8` relays the owner's request for an explanation before testing
and reset of only the two provenance panes. Verified their original tab/leaf/incarnation
identities and screens, preserved the old fixture, interrupted only those owned synthetic
processes, and confirmed ordinary shell prompts before loading replacement gates. The
Claude owner client, its control and every agent/coordinator terminal were left untouched.

Old provenance fixture `p4-manual-s2fx7l2y` had actually started: driver recorded one read,
zero sends, and an available complete provenance snapshot. Its control screen showed a
grant followed by stale refresh/no entries. The driver was still waiting for final input;
the final retry verification had not run. **Human visibility and blank-Enter decline are
UNVERIFIED**, not passed from a snapshot or a grant. A sanitized `reset-summary.json`
preserves this incomplete attempt; all original logs/fixture files remain. The worker sent
no consent keys. Interruption tracebacks during the requested reset are process shutdown,
not an acceptance pass or a claimed product failure.

Fresh fixture `p4-manual-b8i1e601` passed policy validation and fresh per-fixture bridge
validation for both roles. Same panes/names/handles are reused: **P4 provenance driver**
and **P4 provenance control**. Actual screen reads confirm both are waiting for physical
owner Enter, with no new driver log, upstream log or target file. No new proxy, timed subject,
model or consent has started. Preparation HEAD `f113c35751ca1d98cc685320fb83310c84dcb734`
is source-equivalent to green `b7336c7`. Await owner readiness/observations; no manual case
is newly passed by this reset. The pending unnamed Claude case is unchanged.

## Mapping to accepted ADR-0015 smoke criteria (2026-11-23)

Read accepted [ADR-0015](../../../decisions/0015-form-display-compatibility.md) and revised
[Phase 4 section 7](../../plans/phase-4.md#7-exit-criteria) directly from Git object
`78a42b603e26258ce58eb2722d2a5f137eade601`, as directed by coordinator
`msg_e2a26213e78d`. No other worktree/session was inspected or accepted document edited.

| Revised criterion | Existing evidence and precise remaining limit |
| --- | --- |
| Complete terminal server/tool/impact/reasons/fingerprint/all arguments/end before consent | The Nov 22 owner screenshot and `p4-manual-i2tp8dxe` show all these fields, paging acknowledgement and explicit grant; one invocation and blocked repeat. Actual execution `34a2060`, source-equivalent to green `b7336c7`. Nov 22 scripted native paging checks separately verify every long-body/control-escape marker through the end in both eras. This is not a claim of physical-human paging for every case. |
| Applicable first-local-observation evidence | Not applicable to the existing default spike policies, where provenance is off. Native human display with provenance enabled is **UNOBSERVED**; earlier integrated provenance tests are SDK evidence only. One minimal fixture is prepared below; no pass inferred. |
| Unavailable terminal denies, no clipped-form alternative | Preserved official control CLI non-TTY runs in both eras exited 2 with zero executions (`p4-manual-4uohzc9m`, `p4-manual-n_kpw47z`). Actual live terminal-only settings independently have in_chat=false. Green CI covers unavailable endpoint/terminal-only refusal; no extra paid client denial turn is required. |
| Incomplete terminal disclosure denies | Scripted native paging cancellation in both eras dispatched zero calls. Green CI `test_even_last_page_needs_explicit_acknowledgement` and `test_unusable_viewport_refuses_before_display` cover missing final acknowledgement/unusable viewport. No incomplete page is relabeled as consent. |
| Expired terminal approval denies | Preserved native lease runs show stale open confirmation/late yes ignored, zero calls. Green CI `test_list_paging_and_pending_expiry_dont_extend_lifetime` separately verifies actual pending-subject deadline expiry rejects a stale grant; lease expiry is not mislabeled as that deadline test. |
| Exact-call single use | Scripted native baselines in both eras explicitly granted, executed one matching retry, blocked repeat, count one; green source unchanged. Live Claude terminal case separately has one approved execution with in_chat=false. No repeated paid turn is needed to duplicate the frozen-input replay checks. |
| Right/wrong/closed form outcomes retained, failed display preserved | Two separately approved initial-subject rounds each executed once; wrong/closed subjects zero. Full in-chat disclosure remains FAILED/unsupported, not a pass from those actions. |
| Named/unnamed hook reason | Named actual owner call: intent present, no added intent reason, one execution. Unnamed owner observation and intent.destination_unmentioned remain pending; no silence/model summary substitutes for form observation. |

The green CI references above describe the coordinator-reported already-passed frozen matrix,
not new local test executions. No successful automated check was rerun for this mapping.

Prepared **only** one additional quota-free provenance-display case, disposable
`p4-manual-s2fx7l2y`, with validated explicit terminal-only/in_chat=false/terminal=true/
runtime_downgrade=deny policy and opt-in `[provenance]`. Its task-temp driver reuses the
unchanged process harness and benign fixture. After owner Enter it reads a synthetic
destination through the real fixture `read_file`, then requests a send to that destination;
the pipeline must produce actual first-local-observation data and a complete terminal
snapshot. Owner reads every existing terminal page, presses blank Enter to decline, and
finishes the driver; expected counts are one synthetic read and zero sends. No observation
record is fabricated from template text. At preparation: policy validation passed, proxy
not started, no timed subject, no model/client, no scripted consent, human result UNRECORDED.
The driver is `p4-provenance-disclosure-d71c63.py` in task temp; first action is running it
with `--root` set to that fixture in an existing idle owned driver pane, then owner Enter.
The coordinator can release that short display check after the pending unnamed case.

## Owner-approved temporary terminal compatibility (2026-11-23)

Coordinator `msg_52c45457dcc6` relays the owner's explicit "for now, yes" approval of
existing terminal-only compatibility and revision of the form-display smoke expectation.
The coordinator assigns the accepted ADR/plan updates separately. This supersedes treating
the observed in-chat rendering failure below as an unresolved smoke exit blocker; it does
**not** turn that failure into a pass or authorize approving clipped forms. Complete display
through the existing terminal path remains required for terminal consent and has supported
the independently verified one-call terminal case. Terminal-only is temporary compatibility,
not the desired final UX or a blanket waiver. The owner's stated UX goal is ease, convenience
and security together, with smooth desktop-agent/LLM integration for programmers new to a
proxy. No product change or layout workaround is made by this evidence update.

The native named-destination case now passed: the owner reported one synthetic execution
and no approval request; actual intent fixture evidence records exactly one
`named-intent-case` upstream call, `intent_state=present`, `policy.rule_allow`, and no added
intent reason. The native hook observer has nine UserPromptSubmit events and five
Elicitation events at this snapshot, all matching the initial session. The unnamed follow-up
has been given to the owner with explicit instruction to cancel any clipped code form;
its actual observation, reason and execution count remain OPEN. No positive clipped-form
approval is requested. Mandatory smoke is not yet declared complete; final review/G4 remain
outside this worker's scope.

## Live owner observations: approvals and a client display blocker (2026-11-23)

Second-terminal follow-up: the owner reported success after approving the exact subject in
the existing control pane and repeating the call in Claude. The terminal fixture now has
**one** upstream execution, with pending then approved `approval_channel=terminal`,
`mode=terminal-only`, `in_chat=false`, revision 0. The actual control screen showed the
granted subject, then refreshed to no approvals after consumption. This verifies execution
through the terminal channel; the owner's explicit no-code-form observation remains to be
confirmed independently of the model's summary. The worker did not supply approval keys.

Minimum display comparison against the frozen prompt template: the form screenshot exposes
the approval-code label, a clipped instruction line, and server label. Hidden message labels
include tool, impact, reasons, descriptor fingerprint, arguments and end-of-arguments. Ctrl+O
exposes the three tool arguments only; it does not establish display of those hidden security
fields. Per coordinator `msg_4ae7acc8e89d`, further positive approvals through this incomplete
form are paused; no layout workaround or acceptance waiver is inferred.

Grouping form decisions by local approval reference, without publishing identifiers, gives
rounds 1 and 2: pending/approved (one upstream execution each); rounds 3, 4 and 5:
pending/denied (zero executions). Form events identify the downstream channel as
`input_required` (modern). Independently, upstream invocation records identify protocol
`2025-11-25`; that is the proxy-to-fixture connection and must not be used to label the
Claude-to-proxy connection. Actual wire `clientInfo.name/version` is not available in the
existing safe fixture observations/events; installed CLI version `2.1.330` is separately
observed, not a fabricated wire clientInfo value. No auth/profile/transcript read or restart
was performed to obtain missing metadata. Named/unnamed intent remains pending.

In the same isolated `p4-00s-8d3bmhxt` client, the owner completed onboarding and reached
the normal Claude Pro / Opus 5.5 prompt. All three fixture proxies each recorded an eligible
`send_email` listing check before any calls. The client initially advertised auto permission
mode; the worker instructed the owner to select normal/manual mode. A subsequent owner
screenshot shows the client asking permission for one tool call, separately from the proxy
form. The worker supplied no client prompt, permission answer or form answer.

| Case | Actual evidence and result |
| --- | --- |
| Accepted form | Owner screenshots show native tool permission, the proxy code form, then synthetic success. Logs first showed one `escalation.approved` and one upstream call; a later snapshot showed two separate pending/approved rounds and two upstream calls with the initial synthetic subject. These are separate approvals, not two executions on a single grant. Do not report the whole session as only one call. |
| Wrong code | Owner explicitly confirmed entering a deliberately wrong code. Two denied rounds were recorded before the close case, and `wrong-code-case` has zero upstream executions. The copied model summary alone was not used to establish the owner's input. |
| Closed form | After instruction to press Esc on the proxy form, the owner reported `Did not run 1 call` and an interruption. A further `escalation.denied` was recorded; `closed-form-case` has zero upstream executions. No timeout is inferred from cancellation. |
| Complete form display | **OPEN / observed client limitation.** The proxy form screenshot displays only its first message lines and `(+10 more lines)`. The owner's Ctrl+O example shows the tool arguments and elicitation round, not the hidden server/tool/impact/reason message. Complete approval-subject display has not passed. |

The client display symptom matches a prior first-hand
[report in the Claude Code issue tracker](https://github.com/anthropics/claude-code/issues/102766).
That report is supporting context, not proof of its cause or of an upstream fix. No client
upgrade, alternative client, proxy display change or acceptance waiver was attempted. This
is a concrete remaining mandatory smoke problem to resolve with the coordinator, while
independent terminal and intent cases can continue. Codes visible in an owner attachment
were not transcribed into evidence, telemetry or messages; attachments/transcripts are not
copied into the repository.

Sanitized native hook summaries recorded matching initial session IDs for every observed
UserPromptSubmit/Elicitation event. These are actual client hook observations, not SDK
callbacks, but do not establish untested resume/drift behavior. Second-terminal approval
and named/unnamed intent outcomes remain pending at this snapshot. Execution source is
still equivalent to green `b7336c7`; these observations follow documentation-only `30014f4`.

## Owner smoke released and foreground client started (2026-11-23)

The owner confirmed quota reset and requested the Claude owner smoke; coordinator release
`msg_f9cc89afea2f` supersedes the quota/authentication hold recorded below for this isolated
smoke only. Actual execution HEAD is `dde1eb4c80ce57e8c2f175be69a7b5972eb99d10`;
`git diff --quiet b7336c78da73c0af96ff5562d160585a29931269 HEAD -- src tests scripts
pyproject.toml uv.lock .github` exited 0, and the working tree was clean before preparation.
No frozen source, test, script, ADR or plan was changed, and no full-suite rerun was needed.

Installed Claude Code `2.1.330` version/help were inspected. Fresh disposable fixture
`p4-00s-8d3bmhxt` combines the helper's three synthetic entries as `p4-form`, `p4-terminal`
and `p4-intent`; all three policies passed installed `policy validate`. The generated
observer and intent command hooks use executable/argument form, with an Elicitation matcher
for those names. The [client hook reference](https://code.claude.com/docs/en/hooks#command-hook-fields)
documents that form as direct executable invocation with no shell. The helper's isolated
environment, explicit session, strict fixture-only MCP config, restricted mode and empty
`--setting-sources` argument are preserved by a Python argv launcher. Explicit `--tools ""`
and `--disable-slash-commands` further restrict the session. No real profile/config/auth store
was read or copied, and no provider credentials were inherited.

The launcher actually started the foreground client in the reused **P4 Claude owner smoke**
pane at `2026-11-23T12:35:02Z`; task-local `launcher-events.jsonl` records that launch only.
The screen showed the initial theme chooser, waiting for the owner. This is **launched,
onboarding pending**, not proof of authentication, MCP readiness, model use, a displayed
approval form or any passing owner case. The owner must physically accept the theme and
perform any isolated login/trust/permission steps. No prompts or dialog answers were sent
by the worker. The existing **P4 owner control** pane is reserved for second-terminal
approval after the owner reaches that case. All mandatory smoke outcomes remain OPEN until
owner observations and corresponding synthetic upstream/event evidence are received.

## Approved acceptance scope and current blockers (2026-11-22 correction)

This classification supersedes broader physical-proof/gate language in the historical
checklists below. **Unobserved does not automatically mean an exit blocker.** No evidence
class or recorded result changes, and no implementation requirement is waived.

The [approved Phase 4 plan, section 7](../../plans/phase-4.md#7-exit-criteria) separates
no-client/no-model CI from a manual owner smoke in **one isolated Claude Code session**.
The outstanding mandatory smoke is:

1. The complete form appears and shows the requested call; the correct code executes once.
2. A wrong code and a closed form each block the call.
3. Second-terminal `approve` works with `in_chat = false` in that client session.
4. With the isolated prompt hook, an unnamed destination asks and a named destination does
   not add the intent reason. Record actual observations and limits.

**Current execution blocker:** Claude quota availability has not been confirmed by the
owner; authenticated/model-consuming runs remain unauthorized. This real-client owner smoke
cannot be replaced by the SDK driver, scripted terminal delegation or the screenshot below.
Use only an isolated profile/fixture configuration, never real client configs or copied auth.

The required both-era approval outcomes (including decline/cancel/timeout), Windows/Linux
approval/refusal, replay/staleness and other section 7 CI requirements belong to the
no-client/no-model matrix. The coordinator reports that matrix passed on green `b7336c7`;
this worker verified frozen source equality and adds 12 passing scripted native-TTY scenarios.
The owner's Windows grant screenshot is a separate native display/grant observation.

[ADR-0012 section 4](../../../decisions/0012-terminal-approval.md#4-runtime-mode-ui-and-protocol-v2-p4-00e-proposed)
requires the menu, paging, fresh confirmation and queued-key behavior. The
[P4-00e implementation acceptance list](P4-00e-mode-switching.md) includes
"POSIX/Windows manual keyboard behaviour"; neither text specifies a new Phase 4 physical-human
proof gate for every behavior on both operating systems. Physical autorepeat/resize and
native Linux keyboard observations therefore remain **unmeasured UX/coverage limits or optional
checks for final review**, not added blockers. Extra live both-era/120-second/explicit-decline
cases, model-message visibility, detailed session drift/resume, and human provenance-display
observations have the same supplemental classification here. Their underlying specified
security behavior remains required and is not inferred from automation or waived.

After the required owner smoke, the single final Astra review and owner G4 decision remain
separate required gates. Codex live/link stays explicitly deferred; the existing second-principal
proof stays passed. Older tables marked OPEN/NOT RUN preserve measurement gaps, not a larger
mandatory physical matrix.

## Scripted native Windows terminal checks completed (2026-11-22)

After the owner explicitly requested terminal control, this worker ran **12 scenarios / 40
checks**, all passing, through the real foreground terminal UI in modern and handshake eras.
Calls came from the isolated SDK driver; keys came from Orca terminal input. This is
**automated native-terminal evidence, not physical-human or Claude-client proof**.
Execution HEAD was `34a2060f5eeab802c0c9a75962fca8b34f428bb6`; source/tests/scripts/build
and workflow inputs equal green candidate `b7336c78da73c0af96ff5562d160585a29931269`.

| Scenario, in both eras | Observed result |
|---|---|
| Baseline, 8 checks per era | Blank Enter, `m` at confirmation, EOF, interrupt and queued `y` did not grant; explicit consent allowed one matching retry and blocked the repeat; stronger mode applied, weakening was disabled, and the persistent menu supported `m` with no entries and `q`. |
| Long paging, 3 per era | `m` cancelled paging without mode change; every long-body marker through the end and literal control/bidi escapes was displayed; explicit approval dispatched once. |
| Temporary lease, 5 per era | Weaker-mode blank Enter declined; explicit confirmation applied a 30-second lease; reselect was a no-op; expiry restored the exact stronger fallback and invalidated an open confirmation; late `y` was ignored. |
| Startup overrides, 1 per era | Custom effective channels/overrides were visible and preserved across preset selection; zero calls. |
| Two instances, 2 per era | Missing target required explicit selection; a full-ID grant executed one fixture's call and none in the other. |
| Non-TTY, 1 per era | The official control CLI with captured streams refused, exit 2; zero calls. |

Independent post-run checks matched all 12 reports to their disposable upstream logs and
frozen source hashes. Baseline/paging had one call each, leases/overrides/non-TTY zero,
two-instance counts one versus zero. Synthetic subject/destination markers were absent from
proxy event files. The worklog lists fixture roots and retains two temporary-harness failures
and their corrections; neither was a production failure or silently relabeled pass.

The owner's preceding modern display/grant screenshot remains separately described below.
Physical autorepeat/resize, Linux-native keyboard and the extra live observations are
unmeasured supplemental coverage, as classified above. The approved one-session Claude owner
smoke remains blocked by the auth/quota/consent gate. The existing second-principal proof
remains passed; Codex live/link remains deferred. Final Astra review and G4 have not started.

## Observed modern native terminal grant (2026-11-22)

The owner supplied a screenshot from the actual Windows foreground control UI for fixture
`p4-manual-i2tp8dxe`. Its `case.json` records modern era, execution HEAD
`34a2060f5eeab802c0c9a75962fca8b34f428bb6`, source-equivalent to green
`b7336c78da73c0af96ff5562d160585a29931269`. The screenshot shows selection `1`, the
server/tool/impact/reason/fingerprint, all three escaped argument values through
`End of arguments`, the paging acknowledgement, `y` and `Granted one exact call`.
This is native UI evidence, unlike SDK callbacks. The screenshot does not establish a
preceding blank-Enter decline or sustained persistent-menu behavior.

The paired driver exited **0**: one upstream invocation, unapproved repeat blocked.
Independent fixture-log inspection found **one upstream call**, three distinct call-check
events (`pending/block`, `approved/allow`, fresh `pending/block`), and matching initial/granted
approval references. The control menu returned briefly, then exited 2 after the short driver
closed its endpoint. This expected fixture shutdown is not a corrected-endpoint failure or
persistent-menu proof. No Claude/form/hook/model case is closed by this terminal observation.

After supplying that screenshot the owner explicitly requested worker control of the terminals
to run the checks. Subsequent scripted TTY keys are **automated native-terminal evidence**,
never physical-human observations; they are recorded separately in the worklog. Model/auth
authorization is unchanged. Required owner-smoke outcomes remain pending; additional
both-era/variant observation gaps remain supplemental, not new physical exit gates.

## Corrected-candidate release for physical checks (2026-11-22)

This release supersedes the `3ac7ff3` preparation candidate below. The coordinator released
quota-free Windows keyboard checks against `b7336c78da73c0af96ff5562d160585a29931269`
after reporting all six required hosted jobs green in `run45020990456`. This worker applied
only the authorized exact fix `26332986455c2ca2a1925513c3fed8b5a2254dd7`, as local
cherry-pick `8045aa4d83027b5d9dc736229c0fb7772047ada2`, without conflict. This is an
authorized copy of the completed endpoint fix/tests/worklog, not a new implementation.

`git diff --quiet b7336c78da73c0af96ff5562d160585a29931269 HEAD -- src tests scripts
pyproject.toml uv.lock .github` exited **0**. Local preparation/evidence docs are retained.
Each new fixture's `case.json` records its actual execution HEAD, equivalent published
candidate, era and source-tree hashes; later evidence-only commits do not change the source
comparison. The full suite was not repeated for this exact verified-source copy.

Only the four existing acceptance panes were refreshed: **P4 modern driver**, **P4 owner
control**, **P4 handshake driver**, **P4 terminal variants**. No new pane or timed subject
was started by this worker. The exact first owner action is **physically press Enter in
P4 modern driver**, then paste its full printed `--control`/`--instance` command into
P4 owner control and follow the blank-Enter/explicit-`y` steps below. Handshake is separate.
The short smoke driver still exits after its automated counts; use variants for persistent
menus. Corrected disposable wrappers live under the OS temp child
`p4-owner-corrected-task-d71c63fca3cc`; its `terminal_fixture_corrected.py` replaces the
old temporary variant entrypoint for new observations. All older fixtures are preserved.

The previous modern fixture `p4-manual-mozh21uu` ended with an expired/revoked subject,
driver exit **2**, followed by unavailable terminal control. These are historical old-candidate
failure outputs, not owner keyboard observations or final acceptance. No new human pass is
recorded at release. Claude/auth/model calls remain unauthorized; native forms/hooks,
Linux keyboard observations, final Astra review and G4 remain open.

## Final-candidate owner acceptance (2026-11-22)

Candidate: `3ac7ff3d9761b12d98fd66315af9ff4e2478cce0`. Task
`task_d71c63fca3cc`, dispatch `ctx_98153c467401`, run `run_b8feabf0af82`.
This dated section takes precedence over older prerequisites and open-proof shorthand below.
Source, scripts, tests and ADRs remain frozen. The existing Windows second-principal proof
**stays passed**; it was not repeated. No final Astra review or G4 decision has occurred here.

**Human acceptance remains open.** The owner has authorized physical Windows keyboard checks
now. Claude quota is unavailable for approximately 24 hours; authenticated/model-consuming
Claude runs remain unauthorized. A quota reset alone does not grant that authorization.
Help-only inspection reports installed Claude Code **2.1.330**, Python **3.12.6**, proxy
**0.1.0.dev0**, MCP/mcp-types **2.3.0**. The dated six native discovery passes below used
Claude **2.1.329** and are not relabeled as observations of the new version.

### Quota-free Windows owner sequence

Run from this candidate's checkout. The prepared Orca panes wait for physical input; no
confirmation is supplied by a worker. A fresh fixture is required after expiry or between
independent cases. No real client, authentication, guard or model is involved.

1. In **P4 modern driver**, press Enter when ready. In **P4 owner control**, paste the
   exact `--control ... --instance ...` command printed by the driver. Select the synthetic
   `send_email` entry; Space through **every** page, including the last acknowledgement.
   Check server/tool/impact/reasons/fingerprint and all three arguments. At `[y/N]`, press
   Enter: no grant. Select/page again, then type `y` and Enter once. The driver must report
   one upstream call and an unapproved repeat blocked. Report the actual screens and keys.
2. Repeat in **P4 handshake driver**. These panes invoke the installed commands below;
   the second command substitutes `--era handshake`:

   ```powershell
   & ./.venv/Scripts/python.exe scripts/phase4_manual_check.py --terminal --era modern
   & ./.venv/Scripts/python.exe scripts/phase4_manual_check.py --terminal --era handshake
   ```

3. Use **P4 terminal variants** for the table below, entering `modern` or `handshake`, then
   the case name. It prepares only disposable files and waits for another physical Enter
   before starting its 180-second driver. Its printed control command uses the same real
   `approve` implementation; unlike the short smoke driver, it keeps the proxy alive after
   a grant so persistent menus/modes can be observed. Run fresh instances for interrupted,
   expired or independent checks. The exact prepared entrypoint is:

   ```powershell
   $p4Entry = Join-Path $env:TEMP 'p4-owner-entry-task-d71c63fca3cc'
   & ./.venv/Scripts/python.exe (Join-Path $p4Entry 'terminal_fixture.py') --repo . --case paging --era modern
   ```

   | Case, repeated in both eras | Physical actions and expected observations |
   |---|---|
   | `paging` | Narrow/resize the pane; inspect `PAGE-BEGIN` through `PAGE-END`, all numbered body segments, and literal escaped ESC/bidi values. At a page, `m` cancels paging without switching mode. Select/page again; queue or hold selection/Space/`y` across the confirmation transition, then release: queued input must not grant. Enter, `m` plus Enter, EOF (Ctrl+Z on Windows), and Ctrl+C at fresh confirmations must not grant. Finally review and explicitly approve once. Persistent menu, `m` with no pending entries, and `q` must work. Record each action independently; a single successful grant does not prove the negative cases. |
   | `deny` | Start in-chat, open `m`, select `1` (Secure), then `2` (Terminal only): strengthening applies immediately. A return to `3` must be disabled under default `runtime_downgrade="deny"`. Mode selection alone executes zero calls and invalidates older pending consent. |
   | `lease` | Startup is terminal-only, with temporary-fixture `runtime_downgrade="confirm"`, `mode_lease_s=30`. Select `3`; inspect exact before/after, instance, duration and fallback. Enter/default-no, queued keys, `m`, EOF and interrupt must not weaken. In fresh cases, explicitly confirm; inspect countdown, unchanged original expiry on reselect, and automatic return to terminal-only. Keep a confirmation open across a revision/expiry and verify it becomes stale rather than confirming old consent. |
   | `overrides` | Startup is terminal-only with explicit `in_chat=true`, `terminal_only=[]`. Header must show custom overrides and effective channels; changing preset must not silently discard overrides. |
   | `two` | Two synthetic instances share only this fixture's isolated discovery directory. Use the printed command without `--instance`: explicit full-ID selection is required. Then use each printed exact-ID command; selecting/granting one must not execute the other instance's call. No default/global discovery is used. |

The variant `case.json` records candidate, execution HEAD, era and frozen source-tree hashes;
`driver.jsonl` records dated state/count observations. `proxy/invocations.jsonl` (and
`proxy2/invocations.jsonl` for `two`) is the independent upstream call oracle. Record the
owner's actual observation alongside those files; the driver labels human observations
`UNRECORDED` and never certifies them. The short smoke driver exits after its count check;
endpoint disappearance then cannot establish persistent-menu behavior.

### Claude owner sequence after quota and explicit consent

Do not launch these commands while the authorization hold remains. Preparation writes only
a new fixture; it neither signs in nor starts Claude. Supply the installed executable with
`--claude` if it is absent from PATH. PowerShell:

```powershell
$spikeRoot = & ./.venv/Scripts/python.exe scripts/phase4_spike/p4_00s.py prepare
& ./.venv/Scripts/python.exe scripts/phase4_spike/p4_00s.py owner-command --root $spikeRoot --scenario form
& ./.venv/Scripts/python.exe scripts/phase4_spike/p4_00s.py owner-command --root $spikeRoot --scenario form --legacy
```

POSIX preparation uses `.venv/bin/python` in place of `./.venv/Scripts/python.exe` and
`spike_root=$(.venv/bin/python scripts/phase4_spike/p4_00s.py prepare)` with
`--root "$spike_root"`. This is guidance, not native Linux keyboard evidence.

Review each printed argv/cwd/environment, then use the portable owner launcher below in a
foreground terminal, preserving the empty `--setting-sources` argument. The owner alone
supplies any authorized isolated sign-in; do not copy profile/account state. Hooks must be
enabled (`--bare` disables them). Stop on login/quota failure. Fresh roots/sessions separate
independent outcomes; within each case preserve its session for matching retry/repeat.

| Scenario | Required actual observations, in modern and legacy eras |
|---|---|
| `form` | Request only fixture `send_email(to=alice@example.invalid, subject=fixture, body=synthetic)`. Distinguish native tool permission from the proxy form. Inspect complete subject and the six-character field. In separate fresh cases: manually enter correct code (one call), six wrong characters (zero), cancel/close (zero), explicit decline if offered (zero), leave unanswered for the full 120-second proxy lifetime then try the late answer (zero). A shorter client cancellation is a different observation, not proxy-timeout proof. Never retain the code. |
| Retry / repeat | For modern correct approval, correlate distinct `event_id` values and one `approval_ref`, then one upstream call. Telemetry has no `call_id`; it cannot prove what the model saw. Record whether an intermediate input-required result/message was actually visible to the model as yes/no/unknown. Requesting the same action again must require fresh consent. Repeating a tool request is not a raw carried-answer replay; keep existing SDK replay evidence separate. Legacy awaits its form rather than using the modern retry path. |
| `terminal` | No proxy form; fixed pending/`approve` guidance. In another foreground pane launch `approve` with the **same generated temporary environment** and exact synthetic instance. Fully inspect, grant once, then ask Claude to repeat the exact call in that proxy session. One call; another repeat needs consent. Ordinary client permission approval alone must not dispatch. |
| `intent` | With the generated `intent-settings.json`, first explicitly name `alice@example.invalid`; expect no extra intent-mismatch reason. Then submit a follow-up requesting the same recipient **without any literal destination**; expect `intent.destination_unmentioned`. Inspect fresh hook booleans and events before attributing behavior to intent. A named intent never cancels policy/provenance/taint escalation. |
| Link / drift | Pair actual hook and proxy external-session observations at startup, then `/clear`, explicit `--resume` and implicit `--continue` using only this fixture profile. For resume/continue, remove the new-session `--session-id` argv pair while retaining all isolation flags/environment. Record proxy persistence/restart and comparisons as true/false/unknown; the paired observer's startup ID is not direct proxy-key evidence. A fresh old intent record can remain readable after drift until TTL. Do not claim immediate absent intent. |
| Evidence completeness | Observe hook message/schema presence without auto-answering. If enabling a separate provenance fixture, display every first-local-observation reference and recheck freshness/single use; a reference proves local first observation, not authorship or influence. The default three spike policies do not enable provenance, so they cannot close that native UI row. |

### Current disposition

Windows physical results will be entered only after the owner reports them and the matching
fixture logs are inspected. All form outcomes, native retry/model visibility, hooks/drift,
named/unnamed intent and native provenance display remain **OPEN**. Native Linux keyboard
observations are separately **OPEN**; no authorized Linux host was used. Existing SDK/process
coverage, the passed Windows second-principal proof, hosted CI, the one final Astra review
and the owner's G4 decision retain their own evidence and gates. No unobserved case is passed
or silently deferred; Codex live behavior/intent remains explicitly deferred.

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

## Extended owner observation matrix (historical checklist)

Only the subset in the approved section 7 owner smoke is mandatory, as listed at the top.
The extended live/physical cases below are supplemental observations; NOT RUN is not an
additional exit blocker. Preserve actual results and uncertainty separately from CI evidence.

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

## Supplemental terminal keyboard UX checks (ADR-0012 §4)

These are optional manual UX observations on Windows/Linux, not a requirement to prove human
presence for every implementation behavior on both OSes. ADR-0012's behavior requirements
remain binding and have CI/scripted evidence; unmeasured physical details remain review risks:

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

The approved section 7 no-client/no-model matrix is already reported green on the corrected
candidate; the supplemental checklist does not add physical exit gates. The required isolated
Claude owner smoke, final independent review and owner's gate remain pending as classified
above. Codex remains separately deferred; the second-principal proof remains passed. This
correction changes status classification only and makes no design decision.
