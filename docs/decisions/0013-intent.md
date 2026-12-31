# ADR-0013: Optional intent capture (destinations only, raise-only)

- **Status:** Accepted (2026-11-20), by the owner (see Owner decisions). Proposed 2026-11-19. Based on the approved
  [Phase 4 plan](../archive/plans/phase-4.md#47-intent-capture-destinations-only-nothing-printed-never-blocking).
- **Revised:** Revised 2026-11-20 by the P4-00d design session.
  Options, rationale and worker changes: [P4-00d](../archive/research/phase-4/P4-00d-design-decisions.md).
- **Owner decisions (2026-11-20):** accepted the defaults (`scope = "latest_prompt"`,
  `host_match = "exact"`, `raise_on = ["send", "high_impact"]`, `ttl_s = 43200`) and the
  opt-in switches (`scope = "session"`, `host_match = "subdomains"`, adding `read`/`write`).
- **Deciders:** project owner; orchestrator
- **Related:** [project brief](../project-brief.md) §3 D, G, §7;
  [ADR-0008](0008-adaptive-router.md); [ADR-0011](0011-approval.md);
  [S3](../archive/research/S3-client-capabilities.md); [PX-02](../archive/research/PX-02-detection-quality-proposal.md)

## Context

S3 and PX-01 report that Claude Code's prompt hook receives prompt text and a session ID,
including some prompts the user did not type; stdout can enter model context and a failing
hook can block prompt submission. They report a matching server environment variable, with
drift after session changes. These are dated repository findings, not observations made by
this design session. Codex's link remains undocumented and owner verification is pending;
Gemini has no verified link. No client configuration was read or changed here.

The unused Phase 1 `DecisionContext.intent` field suggested raw prompt text. The P4-00c
`IntentSource.assess` contract instead keeps extraction and stored data inside `intent/`.
An intent match cannot establish authorization: a hook may receive attacker-influenced text.

## Decision

### 1. Capture and storage

`mcp-security-proxy hook user-prompt --client claude-code` reads bounded JSON from stdin and
extracts destinations (§3). It retains only versioned snapshots of destination digests and
capture timestamps associated with that client/session. No prose, raw destination, URL path,
query, prompt ID or transcript path is persisted.

- No prompt text in files, stdout, stderr, events, logs or exception messages.
  The hook prints nothing and exits 0 for malformed, oversized, hostile or inaccessible input.
  This keeps optional capture from blocking the user's prompt; it never permits a tool call.
- No SDK, guard, network, model or transcript-file access.
- Store under the proxy's state directory, named by a versioned digest of client plus session
  ID, never a raw session ID path. POSIX files are `0600` inside `0700`; ignore foreign,
  non-private, symlink or non-regular records. Windows retains the documented per-user profile
  ACL assumption for these non-authorizing digest records; it is weaker than the explicit
  credential protection required by ADR-0012, and not a confidentiality guarantee.
- Atomic replacement and bounded concurrent-update serialization preserve whole snapshots.
  Fixed initial bounds: 1 MiB hook input and serialized record, 128 snapshots and 4,096 digest
  entries per record. Evict oldest complete snapshots, never silently truncate a new snapshot.
  A valid empty snapshot is stored, so a new prompt naming no destination does not inherit an
  older prompt's destinations under `latest_prompt`.
- The writer retains at most seven days of history (the maximum supported TTL); the reader
  filters each snapshot using its configured `ttl_s`. Expired snapshots are ignored even if
  cleanup cannot remove them; remove only records/snapshots owned by this store. Active reads
  or writes do not refresh the age of an older mention.
- If a new capture cannot be represented completely, do not publish a partial snapshot.
  Invalidate the prior record for a safely validated session when possible; otherwise it can
  remain usable only until TTL. Malformed input with no trustworthy session key changes no
  record. Capture failure can return protection to the no-intent baseline, never authorize.
- Corrupt, future-dated, expired, unknown-version, unreadable or foreign records are `absent`.
  Wall-clock timestamps must be finite and validated; the seven-day writer retention does not
  override a reader's shorter TTL. Resource limits are implementation bounds, not user knobs.

### 2. Contract and configuration

Without `[intent]`, no record is read. The optional section parses as `IntentSettings`:

| Field | Default | Allowed values and meaning |
|---|---|---|
| `ttl_s` | `43200` | finite seconds, `0 < value <= 604800`; freshness of each snapshot |
| `scope` | `"latest_prompt"` | `"latest_prompt"` or `"session"`; latest unexpired snapshot, or union of unexpired snapshots of this exact session |
| `host_match` | `"exact"` | `"exact"` or `"subdomains"`; applies only to URL hosts |
| `raise_on` | `["send", "high_impact"]` | set of impact values; must include both defaults, may additionally include `write` and/or `read` |

The new scope field resolves the old ambiguity about "the user's prompts"; it does not replace
TTL. The other two fields replace hard-coded exact matching and the fixed impact selector.
They never change deterministic authorization, taint or provenance requirements. Unknown
fields/values and settings outside these bounds are configuration errors. Hook capture is
policy-independent: storing bounded digest snapshots supports different proxies' scope and
TTL settings without forwarding policy or raw prompts through the hook.

- `IntentSource.assess(call, ctx) -> IntentState` stays synchronous, local and bounded, with
  `absent`, `present`, `unmentioned`. Expected record failures return `absent`; an unexpected
  implementation exception still causes the pipeline's ordinary internal-error block.
  No digests or destination text cross this interface.
- `absent`: no usable record/link. `present`: a usable record and all recognized call
  destinations match, including a call with no recognized destinations. `unmentioned`:
  at least one recognized call destination is unmatched. `present` means neither "safe" nor
  "user authorized"; bounded extraction is not a complete semantic interpretation.
- If a usable record exists but call extraction exceeds its bounds, return `unmentioned`
  conservatively rather than reporting a successful partial match; fixed reason text must
  cover inability to confirm the complete destination set.
- Keep `DecisionLayer.INTENT`, `intent.destination_unmentioned`, event `intent_state`,
  and `RouteRequest.intent_unmentioned: bool = False`. Derive `intent_present` from state.
  P4-04 removes unused `DecisionContext.intent: str | None`; no replacement text field.
- Assessment reports mismatch regardless of impact. The pipeline applies `raise_on`;
  the router uses the mismatch flag independently, so lower-impact calls may still require
  result inspection.

### 3. Destinations, canonicalization and matching

- Recognize whole email addresses and the authority host of `http`/`https` URLs in prompt
  strings and recursively in call argument string values. `mailto:` names **email
  recipients**, not a URL host: use its address component; never treat its domain alone as
  authorization for another mailbox. Multiple supported recipients are separate emails.
  Do not interpret mailto query/body text as proof of an additional recipient.
- Bare hosts, single-label intranet names, IP literals, all-numeric hosts and unsupported URL
  schemes remain outside this grammar. Bare `example.com` in a tool argument is therefore
  a known coverage gap, not a positive match. File names and prose abbreviations make a
  global bare-host detector too ambiguous; schema-aware coverage needs a separate reviewed
  extraction change, not a permissive flag with unspecified parsing.
- Follow the policy destination canonicalization rules: lowercase DNS, remove one trailing
  dot, IDNA encode, reject IP/all-numeric hosts. Email comparison uses the whole lowercased
  address (including local part, deliberately matching the existing grammar; potentially
  case-sensitive mailboxes are a limitation). No DNS or public-suffix network lookup.
  `intent/` cannot import `policy/`; retain one parity table in tests for both implementations.
- Use unsalted SHA-256 of UTF-8 `intent-destination/1\0<kind>\0<canonical-value>`, where
  `kind` is `email` or `host` and `\0` denotes a NUL byte. Store versioned kind-tagged
  digests, not plaintext or reversible encodings. Email and host namespaces never match.
  These digests are guessable pseudonyms, not encryption; file protection and retention
  limits matter. No salt/key option that would fragment the hook-reader format.
- `host_match = "exact"`: canonical hosts must be equal. A mention of `example.com`
  does not cover `upload.example.com`, and mentioning a URL does not cover an email there.
- `"subdomains"`: an explicitly recorded host also covers descendants on DNS label
  boundaries, never the reverse and never a string suffix such as `badexample.com`.
  Compare digests of the call host and its ancestors with at least two labels against the
  recorded host digests; do not pre-expand the prompt's hosts. Emails still match exactly.
  No registrable-domain inference is made: a deliberately mentioned broad host such as
  `co.uk` would cover its descendants under this opt-in. Prefer exact matching unless the
  operator accepts that reduced mismatch sensitivity.
- `"latest_prompt"` selects the newest valid snapshot, even if its set is empty. The
  `"session"` option includes older unexpired mentions, improving multi-step task continuity
  but allowing unrelated earlier destinations to suppress an extra intent question.
  Each digest retains its original snapshot age; an unrelated prompt cannot rejuvenate it.

### 4. Session link

- **Claude Code:** read `CLAUDE_CODE_SESSION_ID` once from the proxy's environment.
  Match only that exact client/session key. Never pick the newest file or another session.
  After `/clear` or a drifted resume, new hook records do not match the old proxy key.
  A still-fresh old record may remain readable by that old proxy until expiry; environment-only
  linking cannot detect that drift. Do not claim immediate absence without a live signal.
- **Codex:** separate task only after owner verification of the undocumented link on the
  relevant release. **Gemini CLI:** unsupported.
- The proxy's own session ID (for approvals/events) and the hook's external client session
  link are distinct. Neither tool arguments nor upstream results may choose the latter.

### 5. Pipeline and router: raise only

- For a non-blocked call with impact in `raise_on`, `unmentioned` merges `ESCALATE` with
  fixed reason `intent.destination_unmentioned`. Unknown impact is treated conservatively as
  eligible too. Existing `ESCALATE` reasons remain; an existing `BLOCK` stays blocked.
  Approval displays the intent reason with every other reason. With no usable approval,
  escalation blocks. Intent never lowers a verdict, clears taint or excuses a policy rule.
- The pre-dispatch approval re-check reassesses intent. A changed resulting reason-code set
  changes the basis and makes the old grant stale. Carry the admitted call's mismatch flag to
  its result; do not reassess from a later prompt to decide whether that result needs inspection.
- **Router amendment:** after ADR-0008 rows 1-4 and before operator exemption, add
  `intent_unmentioned -> RUN_GUARD`, reason `router.intent_unmentioned`. A stronger earlier
  `ESCALATE` still wins. `present` and `absent` never cause a skip.
  Preserve ADR-0008's pre-router no-text and valid exact-cache-hit handling: a matching cached
  inspection satisfies forced inspection. This row does not enable the guard in deterministic
  or evaluation-`none` mode or bypass guard failures.
- The invariant compares against the **same configuration without an intent record**: for
  every possible record, intent cannot reduce deterministic verdict or routing severity.
  An explicit single-use approval remains ADR-0011's only authorized downgrade.
  A forged or drifted record can remove intent's extra protection relative to a genuine record,
  but cannot make the underlying no-intent policy more permissive.
- Intent matches must never switch off the separately planned P4-07 destination-provenance
  escalation. PX-02's earlier suggested switch-off was rejected by the approved phase plan.

### 6. Not in scope

Prompt retention, a model judging intent, auto-installing hooks, client configuration access,
Codex without its separately verified link, Gemini, arbitrary native-tool interception and
a generic prose hostname recognizer. None can be enabled by these settings.

## Consequences

Intent can add questions, not permission. Exact/latest-prompt defaults reduce the chance that
an old or broader mention hides a mismatch; the opt-ins trade some added protection for
multi-step convenience. No stored prompt text is required. Unsalted digests remain sensitive
to guessing, and TTL limits use rather than guaranteeing erasure from backups or terminal
history. The extractor may be reused by P4-07 without turning intent matches into exemptions.
Revisit after measured false positives, verified client links or a separately approved
destination grammar extension.
