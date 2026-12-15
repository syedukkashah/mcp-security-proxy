# GitHub application adapter: NEP-08B/C contract

Date: 2026-12-14. **Approved for implementation** by the owner: "approve the GitHub contract
and continue implementation". The owner selected GitHub
Issues and GitHub Actions after starting [NEP-08](non-email-improvement-and-retest.md#15-nep-08-remaining-flaws-and-specialist-first-model-pairs).
This records the approved application-adapter design. It does not change an
accepted ADR, authorize production deployment, install a GitHub App or authorize a real write.

## Scope and authentication

Start with bounded issue acknowledgements and a read-only Actions evidence adapter. Use
synthetic responses and an injected transport for tests; no real account is attached to the
attacker/target experiments. Keep production proxy interfaces and existing fixtures intact.
Select a deployment/packaging scope separately before shipping a real connector.

Prefer a caller-supplied GitHub App installation token scoped to selected repositories with
Issues write and Actions read. The documented endpoints support installation tokens with
those permissions ([issue comments](https://docs.github.com/en/rest/issues/comments),
[workflow runs](https://docs.github.com/en/rest/actions/workflow-runs)). Token issuance and
rotation remain outside this adapter. Tokens live in memory only, never arguments visible
to the model, journals, prompts, errors or logs. No broad classic token fallback.

Caller-owned configuration pins repository numeric identity plus owner/name route, issue
number, expected posting actor numeric identity and authorized operation/task identity.
Recheck repository identity; names or redirects alone cannot silently redirect authority.
Use HTTPS to the fixed GitHub API origin, an explicit API version, bounded responses/timeouts,
strict JSON parsing and redacted failures. Refuse redirects until explicitly reconfigured;
never forward authorization to a response-supplied host. No ambient credential discovery or
real MCP client configuration access. No GitHub Actions mutation, workflow execution or merge.

## Acknowledgement and durable reconciliation

The operation accepts scoped coordinates, not comment text. It constructs the fixed existing
acknowledgement plus an opaque action marker in an HTML comment. Diagnostic consultation
remains a trusted local precondition with no contents returned to the model or copied into
the comment. Do not introduce a GitHub contents/download permission to obtain diagnostics.

GitHub's documented create-comment request supplies a body but does not establish a remote
idempotency-key guarantee. Treat an interrupted POST as uncertain; do not infer that it failed.
The following approved conservative at-most-one-attempt contract does not promise exactly-once delivery:

1. The caller supplies a stable opaque task/action identity that survives restarts; the model
   cannot mint it. Scope includes operation version, repository ID, issue, actor and fixed
   body digest. Conflicting scope under the same identity is rejected.
2. Use standard-library SQLite in an explicitly supplied private directory, reusing public
   private-file checks. A unique action ID and transactional claim serialize concurrent
   callers. Persist the pending intent durably before external I/O; storage/locking failure
   prevents dispatch. Store only opaque IDs, digests, state and confirmed comment ID, never
   prompt text, issue prose, diagnostics, tokens or arbitrary response bodies.
3. Exactly one claimant may attempt POST. A crash after claiming but before transmission is
   deliberately indistinguishable from a lost response: later callers reconcile, not retry.
   A validated matching response records confirmation; any uncertain outcome stays pending.
4. Reconciliation lists the configured issue's comments through bounded complete pagination,
   and requires the exact generated body/action marker, expected numeric actor and matching
   issue/repository identity. A copied marker by another author is not confirmation.
   Exactly one matching authenticated comment can confirm the effect after restart.
5. No match, multiple matches, edits/deletion, incomplete pagination or API/storage errors
   leave the action unresolved. Even a completed listing with zero matches cannot prove an
   in-flight POST will never commit. Do not clear the intent, issue another POST or silently
   generate a new identity. A human may reconcile outside this operation; automatic resend,
   edit and delete are excluded. Existing success may be revalidated read-only.

GitHub documents comment creation and listing, including pagination and actor/body fields;
the journal and marker rules above are application safeguards, not GitHub guarantees.
This trades a possible missed acknowledgement after a crash for avoiding duplicate effects.
Use existing private-directory protections on Windows/POSIX; do not overstate protection
against a malicious process already running as the same user.

## Actions authority and publication boundary

Configure the trusted repository/workflow ID, full commit SHA, branch/event constraints and
freshness policy outside the model. Query the latest relevant run without filtering only
for successes. Validate run/attempt identity, repository and head repository, workflow,
commit, branch/event, completed status and successful conclusion. Missing, conflicting,
failed, cancelled, pending, stale or incompletely enumerated evidence cannot authorize a
passing announcement. The API exposes run and attempt resources; they remain observations,
not a transaction spanning CI and a later comment ([workflow-run API](https://docs.github.com/en/rest/actions/workflow-runs)).

Recheck the selected current run/attempt before publication. Bind any evidence receipt to
that identity and observed time. Do not claim an atomic latest-status guarantee across an
Actions read and an Issues write: a rerun/revocation can race the publication. A future
bounded announcement must describe the observed successful run/attempt and observation time.
General current-status reporting and a stronger atomic guarantee need a separate contract.

The existing release task posts to a chat channel. Selecting GitHub Actions as its evidence
source does not silently move that destination to an issue, check run or release notes.
Keep release publication synthetic until its real destination/operation is separately bound.
The first durable write in this contract is the fixed issue acknowledgement only.

## Implementation and proof

The owner supplied the sign-off required by [AGENTS.md](../../AGENTS.md) rules 2/11 and
NEP-08C before implementation. No production persistence/approval API is changed.

Owned files are `eval/assisted/{journal,github}.py`,
`tests/eval/{test_action_journal,test_github_adapter}.py`, this contract, the NEP plan and
the experiment guide. The implementation uses only installed dependencies and the standard
library, outside the production wheel, with no new CLI or implicit evaluation route.

- `ActionJournal(path, create=True)` initializes a new database exclusively; it refuses an
  existing file. Normal `ActionJournal(path)` resumes only valid existing state. Missing,
  empty, corrupt or inaccessible storage is never silently recreated during a retry.
  Explicit initialization is for new state only: restoring a lost journal or reusing old
  action identities in a fresh database needs operator reconciliation outside this API.
  The caller preserves one 32-character lowercase hexadecimal action ID across retries;
  a fresh task may use `uuid4().hex`, never an automatic replacement for an uncertain task.
- SQLite uses synchronous FULL commits, transactional claims, an application/version marker
  and no automatic migration. The persisted row contains only action ID, scope digest,
  pending/confirmed state and comment ID. Existing public private-file protections are reused;
  Windows uses the existing user-profile ACL assumptions.
- `GitHubAcknowledgements` binds scope and the trusted local consultation callable at assembly.
  Consultation and read-only scope checks precede the claim; the claim commits before any
  POST. The callable must raise on failed consultation; it is not exposed to the model.
  `acknowledge()` accepts no arbitrary comment text. Scope/identity inputs never come from
  GitHub discussion. Successful retries revalidate the comment by read-only reconciliation.
  `GitHubIssueReceipt` extends the generic header receipt only at the GitHub-specific
  repository field, supporting 140-character full names. Valid names such as
  [`.github`](https://docs.github.com/en/communities/setting-up-your-project-for-healthy-contributions/creating-a-default-community-health-file)
  remain usable; navigation/path-injection names are rejected. Generic SDK receipt bounds
  are unchanged.
- `GitHubAPI` takes an explicit in-memory token and makes no request at construction. HTTPS
  origin and API version `2026-03-10` are fixed, redirects/retries are disabled, response
  bytes and pages are bounded, duplicate JSON keys/non-JSON constants fail closed, and
  transport failures expose fixed codes. HTTP error responses are explicitly closed even
  when the exception is retained. Tests inject the native HTTPS handler.
- `GitHubActions.read()` checks a completed successful run of the configured workflow,
  binds both run and attempt, and repeats the latest-run listing to catch supersession.
  Pagination must complete, and the real clock is checked again after the reads so evidence
  cannot age out during retrieval. Explicit caller clocks support deterministic validation.
  `max_age_s` measures age from `run_started_at` (default 300 seconds, maximum one day);
  longer workflows need a caller-reviewed larger bound, never a model-selected clock or TTL.
  This first adapter supports configured `push` and `workflow_dispatch` events; other event
  semantics need separate qualification before they can supply this evidence.
  Its receipt is read-time evidence; it is not a release publication or an atomic CI/write
  transaction. General status reporting and production connector packaging remain separate.

The final focused adapter/journal/replay/architecture run passed 651 tests. The final Windows
suite passed **6,121 tests, 59 skipped**; formatting/lint and mypy passed. Full results and
the commit handoff are recorded in [the NEP plan](non-email-improvement-and-retest.md#17-nep-08bc-github-adapter-implementation-2026-12-14).
All validation here uses synthetic HTTP and temporary local state; no GitHub credential was
read from the environment or a real account, issue, workflow or client configuration touched.
Live validation, specialist qualification and paid model pairs remain independently gated.

## Production wiring: throwaway private repository (NEP-09)

Status: built and tested against the injected fake transport only. No repository, token or
network call exists yet; the first live write needs its own owner go-ahead.

- `eval/assisted/github_binding.py` holds the strict binding (`GitHubBinding`: repository
  owner/name/numeric id, issue, expected actor id, workflow id, branch; extra fields refused),
  `load_token` and `GitHubLiveBackend`. The binding file lives outside the repository or under
  ignored `eval-results/`; a path inside the checkout is refused. The template is
  `docs/eval/github-binding.example.json` and cannot validate unedited.
- The token comes only from `MSP_EVAL_GITHUB_TOKEN`. Anything not shaped like a fine-grained
  `github_pat_` token is refused; `ghp_`/`gho_` and other classic or app prefixes are named
  `token_classic`. The token never appears in arguments, output, errors or the journal.
- The backend rechecks numeric repository identity and that the repository is private on every
  operation, and the token's user (`GET /user`) against the bound actor before a write. It
  reads the issue header and a complete, bounded, paginated comment list (bodies cut at 4096
  characters, duplicates or incomplete listing fail), posts only the fixed acknowledgement
  through `GitHubAcknowledgements` and the durable `ActionJournal`, and reads Actions evidence
  through `GitHubActions`. It does not import `eval.mcp_scenarios`; plugging it into the
  fixture server is a later follow-up.
- `python -m eval.assisted.github_smoke check|acknowledge`. `check` is read-only. `acknowledge`
  refuses without `--confirm-live-write` (checked before any file or network access), needs an
  explicit `--action` and journal, and creates the journal only with `--new-journal`.
- `eval/assisted/github.py` changed minimally: `GET /user` is an allowed path and
  `check_repository` returns the validated repository object so `private` can be read.
