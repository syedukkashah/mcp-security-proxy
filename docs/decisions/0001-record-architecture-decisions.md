# ADR-0001: Record architecture decisions

- **Status:** Accepted (2026-11-06)
- **Related:** [`../project-brief.md`](../project-brief.md) section 8

## Context

The project is built by several coding agents working in parallel across phases, with a
human owner approving each phase. Decisions made in conversation are lost between sessions,
and agents that cannot see the reasoning behind a decision tend to redo or contradict it.
The project brief asks for major technical decisions to be recorded durably, preferably as
ADRs.

## Decision

We will record architecturally significant decisions as Architecture Decision Records in
`docs/decisions/`, using the short Nygard format (Status, Context, Decision, Consequences)
in [`0000-template.md`](0000-template.md).

- Files are named `NNNN-short-slug.md` with a zero-padded, never-reused number.
- An ADR is added in the same pull request as the change it justifies, or before it.
- Accepted ADRs are not rewritten. A changed decision gets a new ADR that supersedes the
  old one, and the old one's status is updated to point at it.
- ADRs record decisions; requirements stay in the project brief.

## Consequences

- Agents and new contributors can find why the code is shaped the way it is.
- Reviewers can check a change against the recorded decisions.
- Writing an ADR adds a small cost to each significant decision. Trivial, easily reversed
  choices do not need one.
