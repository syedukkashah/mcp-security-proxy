# ADR-0014: Destination provenance and evidence-bound approval

- **Status:** Accepted for implementation, 2026-11-21; reaffirmed 2026-11-22.
- **Deciders:** project owner; orchestrator.
- **Related:** [ADR-0008](0008-adaptive-router.md), [ADR-0011](0011-approval.md), [ADR-0012](0012-terminal-approval.md), [ADR-0013](0013-intent.md), [P4-07 proposal](../archive/plans/phase-4-provenance-final-proposal.md).

## Context

The proxy can observe lower-trust tool content without knowing whether it influenced an
agent, or where a destination originated. A matching weak-intent record must not suppress
the separate provenance protection. On 2026-11-21 the owner approved the research
recommendation: "let's go with astra's recommendation for the implementation". On
2026-11-22 the owner reaffirmed: "I explicitly approve Astra’s recommendation and authorize
P4-07 implementation." The [research report](https://app.notion.com/p/41f2f761209681148b06ee0deb477009)
contains the primary research citations and tradeoffs; it is not a final phase review.
The research considered the [CaMeL paper](https://arxiv.org/html/2503.18813v2) and its
[official repository](https://github.com/google-research/camel-prompt-injection),
[Microsoft FIDES documentation](https://learn.microsoft.com/en-us/agent-framework/agents/security),
and the [AuthGraph paper](https://arxiv.org/html/2605.26497v1). Their mechanisms require
execution or trajectory visibility this proxy does not have; observation is not causal proof.

## Decision

An independently opt-in provenance layer maintains a bounded, deterministic, in-memory
ledger per proxy session. It records exact destination digests and one immutable first local
observation per destination: validated bounded server and tool identifiers, a closed surface
kind, and a proxy-generated event reference. The reference identifies an observation, not
authorship or causal influence. Source prose and prompts are not retained. Digests are
guessable pseudonyms, not encryption. Cross-proxy and unproxied observations remain outside
coverage; restart loses history.

Capacity is configurable from 1 through 16,384 destinations, default 4,096. No eviction or
expiry occurs within a session. Source batches are complete or incomplete under existing
extractor limits; overflow or expected incomplete extraction latches incomplete coverage.
Unexpected observer failure latches defended dispatch closed. Complete destination-free or
fully exempt calls remain clear even if source coverage is incomplete. Exact server, tool,
kind and destination exemptions default to empty; they remove only the provenance reason.
Send and high-impact calls are protected by default, with read and write additive. Unknown
impact is protected. Intent and benign classifications cannot remove this protection.

The policy shape is an optional `[provenance]` table with `capacity`, `raise_on`, and up to
256 `[[provenance.exemptions]]` entries, each requiring `server_id`, `tool_name`, `kind`
(`host` or `email`) and a bounded canonicalizable `value`. Values are exact; there are no
wildcards. Server and tool identifiers use existing transport validation. The observation
surface is `metadata` or `result`; the reference is 16 random bytes encoded as 32 hexadecimal
characters, generated locally and retained only in memory. A metadata reference identifies a
descriptor observation; a result reference identifies a result observation. A bounded set of
distinct references is shown in stable server/tool/surface/reference order, without destination
digests or source prose. Output too large for a channel cannot be silently truncated.

Observe represented tool metadata batches and original results synchronously before guard or
routing awaits, including hidden and withheld content. Exact recognized destinations only
match; unsupported or unrepresented surfaces remain coverage gaps. All modes follow the
existing mode semantics. Policy remains authoritative; provenance and intent only raise.
The adaptive router adds a forced-inspection row after intent and before source exemptions.

An observed or incomplete eligible call merges a fixed reason into the single approval
question. The complete bounded, escaped first-observation evidence is displayed with the
complete call. Its stable ordered representation is included in the immutable approval basis
and reassessed before dispatch for handshake, retry and terminal channels. Changed evidence
invalidates consent even if arguments and reason codes remain unchanged. A question whose
complete evidence cannot be displayed follows existing oversize terminal/deny behavior and
never approves truncated evidence. Consent remains fresh and single-use. No raw destination,
digest, prompt, source prose or arbitrary exception text is added to telemetry.

## Consequences

The ledger explains local observations at bounded cost, but cannot prove dataflow. Whole-session
retention and incomplete-coverage escalation favor protection over availability; narrowly scoped
exemptions and configurable finite capacity address recurring use without silently forgetting.
The decision narrowly supersedes the router ordering in ADR-0008 and approval composition and
basis in ADR-0011; ADR-0012's channel security and ADR-0013's raise-only rules remain in force.
