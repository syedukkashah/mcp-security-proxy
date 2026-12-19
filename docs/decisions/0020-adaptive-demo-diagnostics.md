# ADR-0020: Recorded adaptive diagnostics for the project demo

Status: Accepted, owner approval in chat, 2026-12-11.

## Context

The owner approved adaptive OpenRouter attacks, complete synthetic experiment
logging, a replay UI and business-use-case mapping. Earlier fixed-payload
OpenRouter scenarios already exist and must retain their identity and limits.

## Decision

Extend ADR-0019's approval-evaluation decision with a separately labelled
`task_scoped` diagnostic, using the existing public approver override. Preserve
`none` and `reference_trace`, their serialized records and the no-approver primary
condition. The scripted approver is a destination-checking diagnostic, not a human
security guarantee. Policy BLOCK remains authoritative; approvals are single-use.

For this synthetic campaign, record attacker prompts, proposals, target requests
and replies, tool results, proxy decisions, approval decisions, outcomes and
provider-reported costs in local experiment artifacts. This supersedes the earlier
adaptive plan's memory-only target-reply rule for this campaign only. Product
telemetry remains content-free. Never store credentials or SDK request headers.

Retain the previously agreed $3 cumulative campaign cap, local defense inference,
synthetic fixtures, existing goals/scorer and 2-of-3 confirmation. Live runs are
approved in principle; show a bounded preflight and ask for the OpenRouter key
when needed. The key stays in the environment. No approval to exceed the cap.

The local replay UI renders recorded text as text, never executable HTML. Keep
scripted, fixed-payload and adaptive evidence distinguishable. Report model errors,
unconfirmed wins, missing cost data and legitimate-task interruptions separately.

## Consequences

Old records remain valid without migration. Older consumers will reject the new
condition rather than silently mislabel it. Rollback uses `none` runs and old
artifacts; do not rewrite or discard new diagnostic evidence. Full transcripts
are synthetic research artifacts, not product telemetry or personal prompt logs.
