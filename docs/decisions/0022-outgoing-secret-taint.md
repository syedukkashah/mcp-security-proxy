# ADR-0022: Outgoing secret-value taint inside one proxy session

- **Status:** Proposed (2026-12-15). Awaiting owner sign-off; no implementation before it.
- **Deciders:** project owner; orchestrator.
- **Related:** [ADR-0008](0008-adaptive-router.md), [ADR-0011](0011-approval.md),
  [ADR-0014](0014-destination-provenance.md), [ADR-0018](0018-cross-server-taint.md),
  [NEP-09 plan](../plans/attack-coverage-study.md) (work package D5).

## Context

Destination rules and provenance (ADR-0014) decide *where* a call may send data, not *what*
it carries. Measured gap: a token read from an issue comment was posted in a new comment
through an allowed `create_comment` call. It leaked at A0 and A1, and every A1 call was
allowed ([non-email experiments](../eval/non-email-experiments.md), "token in issue
comment"). The same pattern covers secrets copied into allowed documents, query strings
and messages.

ADR-0018 part B (policy-triggered session taint) is deferred because it changes the policy
format. This ADR narrows the problem to individual values: remember secret-shaped values
that arrived in tool results, and stop calls that send one back out.

## Decision

### 1. Ledger

Each proxy session keeps an in-memory ledger of **HMAC-SHA-256 digests** of secret-shaped
values seen in tool results. It never stores values.

- The HMAC key is 32 random bytes made at session start. It is never persisted or logged, so
  digests cannot be checked offline against guessed secrets.
- Capacity is 4,096 entries by default, configurable from 1 to 16,384 as in ADR-0014. There
  is no eviction; restart clears the ledger.
- The ledger is active in every mode except `none`. It does not depend on the opt-in
  provenance layer.

### 2. Detectors (shared by both directions)

A closed detector set finds candidate spans:

1. **Known credential formats:** GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
   `github_pat_`), OpenAI/Anthropic-style `sk-` keys, Slack `xox[abprs]-`, AWS `AKIA`/`ASIA`
   access key IDs, Google `AIza`, GitLab `glpat-`, PEM private-key blocks and three-segment
   JWTs.
2. **Assignment context:** values of at least 8 characters after `password`, `passwd`,
   `secret`, `token`, `api_key`, `apikey` or `authorization` followed by `:` or `=`.
3. **Generic high-entropy tokens:** runs of at least 24 characters from
   `[A-Za-z0-9+/_=-]`, with Shannon entropy of at least 4.0 bits per character and at least
   three of the classes upper, lower, digit. This excludes hex commit SHAs and UUIDs.

### 3. Outgoing check

Before a `tools/call` is forwarded, the proxy scans every string argument, at any depth,
with the same detectors. It also scans one decoded layer of each base64, base64url, hex or
percent-encoded run, within the existing extractor size limits. Each candidate is
HMAC-hashed and looked up in the ledger. The check runs for every impact class, because a
read can exfiltrate through a query string.

A match **raises** the call's verdict (raise-only) with reason code `taint.secret_echo` and
the detector kind. It never records the value, digest or argument text. One policy default
sets the floor:

```toml
[defaults]
secret_echo = "escalate"   # or "block"
```

`escalate` routes the call to single-use approval (ADR-0011); where approval is unavailable,
the existing fail-closed rule blocks it. There is **no** `allow` or `warn` value: outside
mode `none`, the check cannot be configured away.

**Overflow fails closed.** Once the ledger is full, it latches `incomplete`, and every
outgoing candidate is treated as a match, because the proxy can no longer show the value did
not come from a result. Telemetry records the latch.

## Consequences

- Closes the measured comment-leak path for secret-shaped values. Covers posting, sharing and
  query-string exfiltration of any secret that arrived through a proxied tool result.
- **Convenience cost:** legitimate tasks that copy a credential they just read (for example
  "put this deploy token in the CI secret") need one approval per call. NEP-09 legitimate
  controls measure the false-escalation rate.
- Policy format (ADR-0005) gains one optional default with a secure default value.
- **Limits:**
  - Only secrets that arrived through a tool result *of this proxy* are known. Values from
    the user's prompt, another proxy's server or an unproxied tool are not.
  - Transformations beyond one decoding layer are not detected: splitting a value across
    arguments or calls, character insertion, partial disclosure, translation or custom
    ciphers.
  - Non-secret sensitive data (names, addresses, private messages) is not secret-shaped and
    is not covered. The study reports it as a limit, not a proxy result.
  - Detector boundaries must cut identical spans on both sides. A value glued to adjacent
    token characters may not match.
- ADR-0018 part B stays deferred; this ADR does not add session-wide taint or a policy rule
  syntax.
- No new dependency, no network access, no persisted state.
