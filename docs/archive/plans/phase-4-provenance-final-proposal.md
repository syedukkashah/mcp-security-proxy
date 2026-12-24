# P4-07: destination provenance final proposal

**Status: owner-approved design, implementation in progress (2026-11-21).**
The owner said: "let's go with astra's recommendation for the implementation".
The coordinator conveyed approval and released section 5 ownership on 2026-11-21.
The owner reaffirmed the implementation authorization on 2026-11-22: "I explicitly approve
Astra’s recommendation and authorize P4-07 implementation."
The approved source-attribution replacement is recorded in
[ADR-0014](../../decisions/0014-destination-provenance.md); that ADR takes precedence
over the historical flat-digest proposal below wherever they differ. In particular:
each digest retains one immutable first-observation reference; displayed evidence
is bound into approval; capacity is configurable within 1..16,384, default 4,096.
No further owner approval is needed for routine implementation of this design.
Baseline: `71be673cf60202ea2af36e2eaba1f3a46ccf27be`.

Sections 1–6 below preserve the earlier proposal as historical context. Their flat-digest-only
statements, fixed capacity, evidence-free display, and unchanged approval basis are superseded
by ADR-0014. The result observation interface also receives the originating call so the local
reference identifies server/tool. The implementation release additionally includes the exact
escalation and transport paths enumerated in the coordinator's 2026-11-22 release.

## Authority and evidence

Requirements remain in the [brief](../../project-brief.md). The approved
[Phase 4 plan, section 10 and approval record](phase-4.md) includes P4-07 but leaves
its detailed design to a separate ADR. [ADR-0013, section 5](../../decisions/0013-intent.md)
explicitly prohibits intent matches from disabling provenance. Approval, policy
authority and guard behavior remain governed by [ADR-0011](../../decisions/0011-approval.md),
[ADR-0012](../../decisions/0012-terminal-approval.md), [ADR-0008](../../decisions/0008-adaptive-router.md)
and [ADR-0009](../../decisions/0009-local-guard.md).

Historical proposal evidence: commit
`c5cfd8652e17d4516b948fec3762f029c1a71a70`, reachable from the local Git ref
`syedukkashah/P4-closeout`, contains proposed `docs/decisions/0014-destination-provenance.md`.
It was read using Git objects, without accessing another worktree or session.
It remains unapproved. [PX-02 R1](../research/PX-02-detection-quality-proposal.md)
is proposal data; its captured-intent switch-off was rejected by the approved plan.

At the baseline, source inspection establishes:

- `intent/destinations.py` already returns exact email/HTTP(S) host digests, with
  argument scanning of keys, values and mailto recipient headers. Bounds are depth 32,
  10,000 nodes and 2,000,000 text characters; these are not provenance state yet.
- `pipeline.py` receives original core descriptors/results, reassesses authorization
  after approval, and retains admitted-call state for result routing. It imports only
  `core`, so it cannot import the extractor or a concrete observer directly.
- `core` represents descriptor name/title/description/schemas and result text/URI/
  structured values. Binary contents and arbitrary SDK metadata are not represented fully.
- `router/table.py` has the accepted intent row before operator exemption;
  `telemetry/sinks.py` serializes core events. Neither currently knows provenance.

The implementable claim is "previously observed by this proxy in lower-trust content."
The proxy cannot prove where an agent first learned a destination. Do not use weak
intent, an earlier outgoing argument or absence of an observation as proof of user origin.

## 1. Minimal configuration and defaults

Add optional `[provenance]` to policy version 1. Absence constructs no observer and
preserves current behavior. Presence enables it in `deterministic`, `always` and
`adaptive`, independently of `[intent]` and the guard. Evaluation mode `none` bypasses
it consistently with existing defenses. No runtime enable/disable or policy reload.

```toml
[provenance]
raise_on = ["send", "high_impact"]

# Optional exact exemption; the default exemption list is empty.
[[provenance.exemptions]]
server_id = "example"
tool_name = "send_message"
kind = "email"
value = "reports@example.com"
```

`raise_on` must include `send` and `high_impact`; `read` and `write` may be added.
Unknown impact is always eligible. Provenance risk assessment itself is independent
of impact. Without usable approval an eligible escalation blocks, including when
`[approval]` is absent. Fail closed, single use and raise-only behavior have no switch.

Exemptions suppress only the extra provenance reason, for an exact configured
server/tool/kind/canonical destination. No wildcard, regex, omitted tool, ancestor
or subdomain inheritance. Ordinary policy ALLOW, domain constraints, source exemptions,
intent scope/matches and approval modes never imply a provenance exemption.
An exemption cannot lower policy/intent/taint/guard protection or approve a call.

Bounds: at most 256 exemptions, each value at most 320 characters; valid exact
server/tool identifiers; kind `host` or `email`. Host values are supported bare DNS
hosts, email values whole supported addresses; URLs/mailto/IPs are invalid settings.
Normalize with the existing extractor rules and compile exact kind-tagged digests;
deduplicate normalized entries. Unknown keys/types, invalid grammar or bounds fail
startup with sanitized configuration errors before upstream launch.

`policy/` parses the closed core settings shape. A pure compiler in
`intent/provenance.py`, invoked by both `run` and `policy validate`, performs grammar
validation without adding a `policy -> intent` dependency. Programmatic observer
construction validates too. The CLI reports only fixed labels/counts, never values.

## 2. Observation, bounds, TTL and session isolation

Use one in-memory observer per proxy instance, bound at construction to the proxy's
generated `DecisionContext.session_id`. The CLI creates it after generating that ID.
It never uses the external Claude Code link or accepts a session selector from MCP
arguments/results. A different context is an internal failure; never switch state
or expose one session's observations to another. No persistent/shared store, file,
hook, external service, network lookup, wall-clock timestamp or cross-process merge.

Observe synchronously, before guard/routing work can yield:

- The complete `check_tools` batch: descriptor name, title, description, and all
  string keys/values in input/output schemas, before any metadata guard await.
- Each original `ToolResult`: every represented text and URI plus all structured
  string keys/values, including error results, before cache/guard handling. Observe
  originals even when delivered content is truncated, rebuilt, marked or withheld.

Include subsequently hidden descriptors and quarantined results. This avoids tying
the new state to asynchronous delivery/cache outcomes; it may ask about content the
agent never received. Observe before policy/guard filtering, with source exemptions
having no effect. Transport-rejected values that never become core content and are
never delivered are outside this observation surface.

Use the existing **argument** extraction semantics on these fields, including
mailto to/cc/bcc headers. Store `Found.digests`, never host-ancestor chains. Matching
is exact canonical HTTP(S) authority host or whole email, with kind separation,
case/IDNA/trailing-dot rules from ADR-0013. URL path/query/port do not distinguish
hosts. A parent, child, sibling host or another mailbox does not match by suffix.
Bare prose hosts, IP literals, unsupported schemes, encoded/split destinations,
binary payloads, omitted SDK fields and native/unproxied tools remain coverage gaps.
No generic bare-host recognizer or grammar expansion is proposed.

Retain at most **4,096 distinct exact digests** and a sticky source-incomplete bit.
No eviction or time decay: the TTL is the **whole proxy session**, until close/exit.
Intent's 12-hour TTL and seven-day history are unrelated. Relisting, tool removal,
cache eviction, mode changes, prompt changes or approval never clear observations.
Close clears memory and marks the observer unusable; restart creates an empty one.
Process exit is not a guarantee of erasure from OS dumps/swap.

Apply the extractor's depth/node/text bounds to a whole descriptor batch, whole
result or whole call, counting keys too. Check traversal budgets before constructing
composite source data; do not serialize/dump an unbounded source first. Stage one
bounded batch, then publish its complete exact digest union only if it fits.
Duplicate observations do not consume capacity. Temporary extractor allocations
are bounded by those input limits; 4,096 is a retained-state limit, not a claim that
all temporary host-ancestor allocations fit that count. No unbounded retained queue.

Excess depth/nodes/text, rejected destination-like tokens or a union exceeding
4,096 sets the source-incomplete bit until exit. Keep the old set; publish no partial
new batch and never evict an older observation. Subsequent source observation may
short-circuit once incomplete. Unsupported tokens the extractor does not recognize
remain the declared grammar gap; the latch does not imply universal parsing.

## 3. Assessment, failures and single-use approval

Assess synchronously against the complete call, subtracting only its exact scoped
exemptions. Use three closed states, none of which means authorized:

| State | Definition |
|---|---|
| `clear` | Complete call parsing, no rejected token, and either no nonexempt destination remains or source coverage is complete with no observed intersection |
| `observed` | Complete call/source coverage and at least one nonexempt destination intersects the retained set |
| `incomplete` | Call parsing exceeds a bound/has rejected tokens, or source-incomplete is set and a nonexempt recognized call destination remains |

`incomplete` takes precedence over `observed`. An incompletely parsed call cannot
claim all destinations exempt. A completely parsed destination-free or fully exempt
call is `clear` even with source overflow. Call-only extraction failure does not
poison source history: it affects that call and its admitted-result routing state.

Pipeline order: policy/pinning/tool guard state -> intent -> provenance -> taint ->
one merged approval. For eligible impact, `observed`/`incomplete` adds `ESCALATE`
without replacing earlier reasons or lowering BLOCK. Fixed layer `provenance` and reasons:

- `provenance.destination_observed`: "A destination in this call was previously observed in lower-trust tool content."
- `provenance.coverage_incomplete`: "Destination provenance could not be completely checked within the supported input limits."

Add those texts to the existing canonical approval reason map. Show no source label,
digest or extra matching-destination field. All arguments remain in the existing
escaped complete subject; `approval-basis/1` already binds them and the fixed reason
set. Preserve existing timeout, question budget, capability, channel and mode-revision
rules. No new credential, consent protocol, blanket grant or basis version is needed.

Reassess provenance after approval with all source observations made during the wait.
A changed reason-code set makes the old basis stale; an unchanged subject/basis can
still use exactly one explicit approval. Never refund a consumed grant or ask twice
in the same request. Keep reassessment/final gate/audit/upstream handoff synchronous
on the existing event loop, with no new await in that interval. A result arriving
after upstream handoff cannot retract an already dispatched call.

Unexpected observer exceptions, invalid returned enums, missing configured dependency,
closed-observer use or session mismatch block the affected operation and latch
defended dispatch closed in the pipeline until restart. Such failures never become
`clear` or an optional absent record. A listing failure hides that batch; a result
failure withholds that result; both latch later calls closed. Catch only to produce
fixed errors; never log exception input. Expected bounds use `incomplete`, not this
fatal latch. Disabled/`none` paths never invoke the observer. Audit failure continues
to block using existing behavior; no error or cap creates an allow fallback.

## 4. Router, telemetry and privacy

Save the **final admitted call's** provenance state in `_PendingCall`, including
deterministic mode when configured. Correlate by that call's ID. Its result uses that
snapshot, not a reassessment against its own output or a later prompt. Observe the
new result separately for future calls. Missing admitted state in guard mode with
configured provenance blocks the result, matching the accepted intent failure pattern;
bounded pending-state eviction must never enable a source-exemption skip.

Add `RouteRequest.provenance_risk: bool = False`. In adaptive routing, after the
intent row and before operator exemption, true requires `RUN_GUARD`, fixed reason
`router.destination_provenance`. Earlier ESCALATE wins. Preserve no-text and valid
exact cache-hit precedence. This does not start a guard in deterministic/none mode,
create a skip, clear taint or weaken another inspection requirement.

Add only optional `SecurityEvent.provenance_state`, default `None`: assessed state
on call events, admitted state on result events, absent on other/unconfigured events.
Keep schema version 1 and existing one-event-per-operation behavior. Sinks need no
new code or arbitrary payload. Never emit raw prompt/source/argument/destination,
destination digest, exemption value, basis, credential or source transcript.

Only exact digests and two booleans (incomplete/closed) survive an observation in
the observer, plus the bound proxy ID and compiled exemption digests/settings needed
for assessment. Existing digest format `intent-destination/1` remains a guessable
pseudonym, not encryption; sharing its algorithm does not share its state. Raw
destination settings exist transiently in parsed trusted configuration; do not copy
them into events or retain source prose. Existing approval memory and terminal
scrollback still contain displayed call arguments under ADR-0011/0012.

## 5. Exact proposed contract and file ownership after sign-off

`core` additions: frozen `ProvenanceSettings(raise_on, exemptions=())`, frozen
`ProvenanceExemption(server_id, tool_name, kind, value)`, `ProvenanceState` with the
three values above, `DecisionLayer.PROVENANCE`, event field and router flag above.
Export them from `core/__init__.py`. Observer protocol, all synchronous:

```python
class DestinationProvenance(Protocol):
    def observe_tools(self, tools: Sequence[ToolDescriptor], ctx: DecisionContext) -> None: ...
    def observe_result(self, result: ToolResult, ctx: DecisionContext) -> None: ...
    def assess(self, call: ToolCall, ctx: DecisionContext) -> ProvenanceState: ...
    def close(self) -> None: ...
```

`DefensePipeline` gets paired optional constructor arguments `provenance` and
`provenance_settings`; exactly one supplied is invalid. `PolicyConfig.provenance`
defaults to `None`. Concrete observer/compiler lives in `intent/provenance.py`
for extractor reuse, independent of enabling intent. CLI wires/cleans it up.
`observe_tools` is batched rather than the historical proposal's `observe_tool`,
so the complete listing has one extraction budget and no await during publication.
Missing admitted state blocks rather than adding a separate forced-inspection fallback.

These are proposed ownership transfers to this task, requiring the coordinator to
release prior ownership before implementation. No wildcard permission to fix nearby files:

| Exact path(s), relative to repository root | Planned change |
|---|---|
| `src/mcp_security_proxy/core/models.py`, `src/mcp_security_proxy/core/protocols.py`, `src/mcp_security_proxy/core/__init__.py` | Approved settings, enum, layer, event field, observer protocol and router flag |
| `src/mcp_security_proxy/intent/provenance.py` (new) | Bounded session observer and pure compiler; reuse extractor unchanged |
| `src/mcp_security_proxy/policy/model.py`, `src/mcp_security_proxy/policy/loader.py` | Optional closed settings section; fixed provenance validation errors that do not echo arbitrary unknown field names or values |
| `src/mcp_security_proxy/cli.py` | Both validation paths, wiring and cleanup |
| `src/mcp_security_proxy/pipeline.py` | Observation, latch, merged escalation, recheck, pending state and event field |
| `src/mcp_security_proxy/router/table.py`, `src/mcp_security_proxy/escalation/prompt.py` | Fixed router row and reason display |
| `tests/unit/test_core_provenance_types.py`, `tests/unit/intent/test_provenance.py`, `tests/unit/policy/test_provenance_section.py`, `tests/unit/test_cli_provenance.py`, `tests/unit/test_pipeline_provenance.py` (new) | Contract, parsing, state machine, isolation, failure, property and wiring coverage |
| `tests/unit/router/test_router_table.py`, `tests/unit/escalation/test_escalation_prompt.py` | Row order and canonical reason display regression coverage |
| `tests/integration/transport/test_proxy_provenance.py`, `tests/fixtures/servers/provenance.py` (new) | Disposable-process adversarial coverage in both protocol eras |
| `docs/decisions/0014-destination-provenance.md` (new), `docs/decisions/0008-adaptive-router.md`, `docs/decisions/0011-approval.md` | New ADR and status pointers for the narrowly superseded portions |
| `docs/plans/phase-4.md`, `docs/architecture/overview.md`, `docs/traceability.md`, `docs/intent.md`, `docs/approval.md`, `examples/policy.example.toml` | Approved scope/status, boundaries, configuration and limitations |
| `docs/plans/phase-4-provenance-final-proposal.md`, `docs/worklogs/phase-4/P4-07-final.md` | Approval record, implementation evidence and final task status |

Any additional fixture helper, transport, extractor, architecture rule or shared test change
returns to the coordinator for explicit ownership. No telemetry sink or MCP SDK
interface change is proposed. Existing architecture tests should pass unchanged.

Under CONTRIBUTING and ADR-0001, publish new ADR-0014 (number confirmed unused at
baseline; coordinate reservation) after sign-off. It narrowly supersedes ADR-0008's
table for the new row and ADR-0011's composition order for the new layer, updating
their status pointers without rewriting accepted decisions. ADR-0013's prohibition
on intent suppression and ADR-0012's protocol remain unchanged. Policy v1's existing
optional-section extensibility remains; no brief amendment is proposed. The
orchestrator owns these design/contract changes and must explicitly delegate edits.

## 6. Adversarial acceptance matrix (planned, not run)

| Scenario | Required observable evidence |
|---|---|
| Benign-looking URL/email first in a result, then policy-allowed send | Provenance reason appears, no upstream send before approval, exactly one after approval in both protocol eras |
| Fresh exact intent match, forged matching record, intent absent/expired/drifted | Same provenance reason and approval requirement; no hook is required |
| Name/title/description/schema key/value; error text/resource URI/structured key/value | Every represented source surface independently triggers later matching send protection |
| Hidden/quarantined/truncated/cache-hit/exempt-source content | Observations survive filtering and cache decisions; no delivery-based bypass |
| Case/IDNA/trailing dot/userinfo/port/path; mailto to/cc/bcc; email vs host | Exact canonical matches trigger; parent/child/sibling and mailbox near misses do not alias; unsupported grammar is labeled explicitly |
| Earlier outgoing argument or unrelated prompt names destination | Never creates a trusted-origin exemption; later observed destination still asks |
| Policy BLOCK, tool rejection, intent mismatch and taint combined | BLOCK never prompts/dispatches; other reasons survive one merged question; approval never clears taint |
| Default read/write, expanded raise_on, unknown impact | Default/additive impact behavior exactly matches settings; unknown always eligible; risk still reaches result router |
| Exact exemption vs different tool/server/kind/destination; mixed exempt/nonexempt | Only precise provenance contribution is removed; mixed calls and other layers remain protected |
| 4,096 unique values, duplicate-heavy batch, 4,097th value, node/text/depth boundary | Bounded retained state; complete-or-incomplete publication; old history survives flooding; partial parsing never establishes exemption |
| Overflow latch followed by destination-free, fully exempt and nonexempt calls | First two clear only after complete parsing; last incomplete; latch never expires during session |
| Concurrent result during form wait adds observed/incomplete reason | Fresh basis rejects stale consent; consumed grant is never refunded or replayed |
| Simultaneous matching retries, changed arguments, wrong instance, expiry, mode revision | Upstream count never exceeds explicit single-use grants; existing consent rules hold |
| Same external client ID across two processes, different proxy context, close/restart | No cross-session data; mismatch/closed use fail and latch closed; restart starts empty |
| Pending-state eviction and interleaved calls/results | Result never borrows another call's flag or skips required inspection; missing state blocks |
| Router exemption, earlier strong indicator, exact cache hit, no text, none/deterministic | New risk only raises routing; accepted precedence and modes preserved |
| Exception/invalid dependency during listing/result/assessment; failed event sink | Fixed failure and zero affected/later defended dispatch after fatal latch; no fallback to clear/ALLOW |
| Canary prompt/source/address/digest/credentials, injected exception text | Absent from events/logs/error messages; existing complete escaped approval UI is the explicit display exception |
| No section and invalid section | Disabled path constructs/invokes nothing; invalid settings fail before upstream; existing behavior regresses neither |

Use fixture servers and deterministic fake guards only. Assertions must count actual
upstream calls and inspect reasons/state, not merely search source text. Include
Hypothesis sequences for no forgetting, session isolation, and verdict/routing
monotonicity relative to the same configuration with provenance disabled. Planned
checks: locked sync, Ruff format/check, mypy, full pytest and build per CONTRIBUTING;
report Windows results and CI platform gaps honestly. No new review session here:
the owner requested one whole-phase GPT-6 Astra review after remaining deliverables,
with findings presented before any merge.

## Owner sign-off requested

Approve this exact proposal and file ownership, including (1) independent opt-in
and mandatory send/high-impact/unknown coverage, (2) conservative represented-source
observation and session-lifetime retention, (3) 4,096-digest complete-or-incomplete
publication and fatal failure latch, (4) empty-by-default exact scoped exemptions,
and (5) the core/router/event contracts and narrowly superseding ADR described above.

Tradeoffs: a TTL/evicting cache is cheaper to forget but permits delayed/flooding
bypass; the session-lifetime latch can increase approval fatigue. Observing only
delivered content avoids some false questions but complicates delivery races;
conservative observation is the recommended default. Omitting exemptions simplifies
implementation but repeatedly asks for operator-trusted recurring destinations;
exact explicit exemptions offer convenience with a secure empty default. No switch
weakens failure handling, consent freshness or single use. Restart and deliberate
startup configuration remain operator controls, with the existing same-user trust limit.

**Approval record, 2026-11-21:** owner sign-off and coordinator ownership release
received, including the additional escalation/transport files listed in the dispatch.
The historical sign-off request above is resolved by the approved source-attribution
replacement in ADR-0014. Implementation checks and final phase review remain pending.
