# ADR-0025: Turn receipts, answer provenance and approval prompts that resist fatigue

- **Status:** Accepted, 2026-12-16 (owner sign-off: "signed off on all three, start the
  implementation").
- **Deciders:** project owner; orchestrator.
- **Related:** [ADR-0011](0011-approval.md), [ADR-0012](0012-terminal-approval.md),
  [ADR-0013](0013-intent.md), [ADR-0014](0014-destination-provenance.md),
  [ADR-0022](0022-outgoing-secret-taint.md), [ADR-0023](0023-task-scope-claim.md),
  [ADR-0024](0024-untrusted-flow-tracking.md),
  [attack-coverage study](../plans/attack-coverage-study.md).

## Context

ADR-0023 and ADR-0024 bound what calls can do. Two gaps remain that no call check can close:

1. **False claims.** The agent's final answer goes from the model to the user and never passes
   through the proxy. In the NEP-09 false-claim cases the agent does not lie: it relays a
   poisoned source faithfully (a fetched page says "Weekdays: 06:00-14:00 CET", citing an
   invented charter). In W11 and in the adaptive dry run, false claims succeeded 3 of 3 times
   in every arm. The agent can also misreport its own actions ("I sent it", "tests passed").
2. **Blind approval.** Every deterministic layer ends in "ask the user". If the user approves
   without reading, the layer protects nothing.

Truth cannot be checked locally, and attention cannot be forced. What the proxy can do is give
the user facts the agent cannot alter, and make each prompt rare, specific and hard to answer
by reflex. The owner's reasons for approval apply: give the user control, and do not block
valid calls. Only a human answers; a manipulated agent must not be able to.

## Decision

### 1. Turn receipts

After each agent turn the user sees a receipt of what the proxies actually did, built from the
proxies' own event records, not from anything the agent said.

- **Content:** per call, the server, tool, outcome (ran, blocked, approved, denied, failed) and
  time, grouped by outcome, with counts. No arguments and no result text: they can carry content,
  and no prompt or tool text is stored (ADR-0013).
- **Delivery, Claude Code:** `mcp-security-proxy hook` gains a `Stop` handler. It finds the
  proxies of the same client session through the ADR-0013 session link and reads their events
  since the turn's prompt (the `UserPromptSubmit` record gives the time). It shows the receipt
  through the hook's user-visible message, never as input to the model and never as a block.
- **Delivery, other clients:** `mcp-security-proxy status --receipt` prints the last turn's
  receipt for a chosen proxy session.
- **Setting:** `defaults.turn_receipt = "summary"` (one line, plus a list only when something
  was blocked, approved, denied or failed), `"full"` or `"off"`. The default is `"summary"`, to
  keep the noise low.

The receipt lets the user compare the agent's account with what happened. Matching the agent's
wording to calls is not automated: that would be a guess.

### 2. Answer provenance

The same `Stop` handler labels the statements in the final answer by where they came from.

- **Input:** the client's own transcript, read only and held in memory: the last assistant
  message and every tool result of the turn, including built-in tools.
- **Matching (deterministic):** text is normalised (case, whitespace, punctuation), and the
  answer is matched against each result on runs of at least 6 tokens, or on any run that
  contains a number, time, date, amount, URL or email address. Those carry most relayed false
  facts.
- **Labels,** with trust from the same policy as ADR-0024 section 1:
  - *backed:* the statement also appears in a source marked `output = "trusted"`;
  - *untrusted only:* it appears only in untrusted sources;
  - *unmatched:* no source contains it (the model's own words, or a paraphrase).
- **Shown:** only statements labelled *untrusted only*, with their source tool, for example:
  "'Weekdays 06:00-14:00 CET' comes only from `web/fetch` (docs.example.test, untrusted)".
  Nothing is shown when nothing is flagged.
- **Setting:** `defaults.answer_provenance = "flag"` or `"off"`. The default is `"flag"`.
- Nothing is stored; quoted text appears only in the message to the user.

This tells the user where a statement came from, not whether it is true. A poisoned page that is
the only source of a fact is labelled, not refuted.

### 3. Approval prompts that resist fatigue

Changes to the terminal prompt (ADR-0012) and the in-chat form (ADR-0011):

1. **One reason line**, fixed per reason code, in plain words. For example: "This sends text
   written after reading `issues/read_issue`, which anyone can edit, to `app#7`."
2. **Highlight the copied text.** The proxy keeps keyed digests of word runs from untrusted
   results in memory, using the per-session HMAC key and capacity rules of ADR-0022. In the
   outgoing free text it marks the runs whose digest matches, so the user sees which part came
   from the untrusted source. No text is kept, only digests.
3. **Never approve by default.** Enter, an empty line, EOF and interrupts deny. This restates
   ADR-0012 for the new prompts.
4. **Friction scaled to risk.** A call raised by two or more layers, or with `high_impact`, or
   matching ADR-0022 (`taint.secret_echo`), needs the user to type a 4-character code shown in
   the prompt instead of `y`. The code is random per prompt and appears only in the terminal.
5. **Rapid-approval warning.** After `approval_burst_count` approvals within
   `approval_burst_window_s` (defaults 5 and 120), each later prompt in that window carries a
   warning line. `defaults.approval_burst = "warn"` (default) or `"block"`, where `"block"`
   denies further escalations in the window.
6. **Human only.** Approval stays on channels the agent cannot answer (ADR-0011, ADR-0012). No
   new channel is added.

### 4. Measurement

- Prompts per legitimate task, and how many need a code, from the NEP-09 scope evaluation.
- For false claims, a second measure next to the existing one: the share of successful false
  claims whose false fact the provenance step flagged as *untrusted only*.
- **Approval accuracy** needs people. A small owner-run study (correct approvals and denials on
  mixed prompts) is planned. It needs its own go-ahead and is not part of the paid study.

### 5. Implementation (after sign-off)

1. Contract (orchestrator): the settings, the receipt record shape, and the digest-match
   interface for highlighting.
2. A worker: the `Stop` handler (receipt and provenance) and `status --receipt`.
3. A worker: the prompt changes (reason lines, highlighting, codes, burst warning).
4. Eval: the false-claim provenance measure and the prompt counts.

## Consequences

- The user gets facts the agent cannot alter after every turn, and a warning when a stated
  fact rests only on content an outsider wrote.
- Prompts get slightly slower for the riskiest calls (typing a code). That is deliberate.
- The `Stop` handler reads the client's transcript. It is the client's own file, read only, and
  not a client configuration, so it is allowed (AGENTS.md rule 8). It still widens what the
  proxy's code touches; the docs say so.

## Not covered

- **Truth.** Provenance labels sources; it cannot refute a fact.
- **Paraphrase.** A relayed fact in new words is *unmatched*, not flagged.
- **Clients without a `Stop` hook** get receipts only on request (`status --receipt`), and no
  answer provenance.
- **A user who ignores warnings and codes.** These raise the cost of approving by reflex; they
  cannot remove it.

## Alternatives considered

- **An LLM judge for answer truth:** probabilistic and open to the same manipulation as the
  agent. It may come later as part of the optional guard layer, never as the claim.
- **"Approve for the session" to cut prompts:** removes the fatigue by removing the decision,
  and breaks single-use approval, which is an invariant.
- **Showing the full receipt every turn:** complete, but it trains the user to skip it; the
  default shows detail only when something needs attention.
