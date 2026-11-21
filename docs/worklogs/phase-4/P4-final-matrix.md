# P4-01c: assembled Windows and native POSIX verification

> Historical snapshot: the 2026-11-21 results below cover `71be673c` only.
> See the dated **2026-11-22 combined-candidate verification** addendum for the
> provenance-plus-live-helper candidate and its remaining platform/human gates.

Date: 2026-11-21. Task `task_664c462ba662`, dispatch `ctx_23da47232ee1`,
coordinator run `run_b8feabf0af82`.
Branch: `syedukkashah/galeocerdo-p4-matrix`.

This is verification evidence, not the final independent Phase 4 review or gate G4.
The source snapshot below must not be represented as validation of later executable changes.

## Source and evidence provenance

The child worktree began clean at exactly
`71be673cf60202ea2af36e2eaba1f3a46ccf27be` (assembled candidate).
Its complete Git tree is `50d333d5e3e1c44c8a977e3f8d7ad97f4b67c781`.
The locked dependency file's SHA-256 is
`95e27c4430cb8ea2c72bef20e1cdd721e396bff436097839b6ee1860e4e8156c`.
No source, test, helper, dependency or workflow file was changed by this task.
This report is the only owned change.

Read AGENTS.md, the canonical brief, CONTRIBUTING, architecture overview, Phase 4 plan,
development setup/testing instructions, ADR-0012, P4-01c IPC proof and both implementation
worklogs, and the P4-03 worklog. Historical statements about unfinished implementation or
unrun POSIX tests describe their dated snapshots; this report supplies new candidate-specific
evidence without editing those other owners' records. Enabled Notion skills and the approved
Agent Operating Guide were fetched once with `instructions_version = 0.0.6`; no
repository-recoverable state was written to Notion. The coordinator explicitly confirmed the
owner's Codex replacement authorization. No helpers or reviews were started.

Existing [CI run 44903694179, attempt 1](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179)
belongs to PR #82, event `pull_request`, head branch `phase-4/gates-followup`, and head SHA
`71be673cf60202ea2af36e2eaba1f3a46ccf27be`. It ran from 12:23:53 to 12:30:13 UTC on
2026-11-21. All six check-runs are completed/success and identify that exact head SHA.

Every job's checkout log actually names the generated merge commit
`8c561eeb76e72035b4058fe355a83bd1ca4c2ffd`, whose parents are
`bba928f8de2da06f0136563e946a6f516a677c9e` and the assigned candidate SHA.
Read-only GitHub Git-commit API responses show that BOTH commits have the complete tree
`50d333d5e3e1c44c8a977e3f8d7ad97f4b67c781`, also independently returned by local
`git rev-parse 'HEAD^{tree}'`. Thus the hosted matrix executed an identical repository
snapshot, including tests, lockfile and workflow. It did not literally check out the head
commit object; that distinction is retained here. These are existing observed runs, not new
CI runs requested or executed by this worker. Earlier worklog results on other trees were
not substituted for this candidate.

## Required matrix and native behavior

| Cell | Observed result | Environment / evidence |
|---|---|---|
| Local Windows, Python 3.12 | 3559 passed, 39 skipped in 632.99s | Windows 11, build 26300, AMD64, CPython 3.12.6; literal candidate checkout |
| Ubuntu, Python 3.11 | 3553 passed, 45 skipped in 211.02s | CPython 3.11.18; [job 136844710597](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179/job/136844710597) |
| Ubuntu, Python 3.12 | 3553 passed, 45 skipped in 263.31s | CPython 3.12.16; [job 136844710537](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179/job/136844710537) |
| Ubuntu, Python 3.13 | 3553 passed, 45 skipped in 202.11s | CPython 3.13.18; [job 136844710420](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179/job/136844710420) |
| Hosted Windows, Python 3.12 | 3559 passed, 39 skipped in 353.13s | CPython 3.12.10; [job 136844710443](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179/job/136844710443) |
| Ubuntu lint/type checks | 295 files already formatted; All checks passed!; Success: no issues found in 68 source files | Python 3.12.16; [job 136844710297](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179/job/136844710297) |
| Ubuntu build / installed wheel | Source distribution and wheel built; fresh-environment install, version and help exited successfully | [job 136844710460](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179/job/136844710460) |

All test cells collected 3598 cases. Ubuntu hosts report Ubuntu 26.04.1 LTS,
image `ubuntu-26.04`, version `20261116.202.1`. Hosted Windows reports Windows Server
2025, version `10.0.26100`, image `windows-2025-vs2026`, version `20261116.315.1`.
All jobs report runner `2.338.2`, provisioner `20261111.635`, and use uv `0.13.7`.
Each matrix job successfully ran `uv sync --locked --python <version>` followed by
`uv run --python <version> pytest`. The build job's fresh pip environment resolves wheel
dependencies separately; it is a packaging smoke check, not another locked test environment.

On each native Ubuntu Python cell, the logs show fifteen passing cases in
`tests/unit/escalation/test_ipc_posix.py`, one passing case in
`test_terminal_posix_identity.py`, eighteen passing cases in `test_terminal_endpoint.py`,
and all 42 cases in `tests/integration/transport/test_proxy_phase4.py` passing.
The intent-store tests also execute without POSIX permission skips. This is real Linux
execution, not cross-platform mypy or a Windows simulation of socket calls.

The POSIX coverage exercises private directory/file ownership and modes; exclusive atomic
publication; refusal of unsafe directories, links, FIFO, nonregular/public files; native
Unix-socket framing, permissions, peer credentials, deadlines, collision and cleanup;
replacement preservation; and denial when peer identity is unavailable. The wrong-peer test
reads real Linux socket credentials but changes the expected UID in-process. It is not an
actual second-principal Linux login/probe and is not reported as one. Native endpoint and
process cases exercise token/instance authentication, complete subjects, grant/retry single
use, replay/flood/isolation, expiry, cleanup and both MCP eras with synthetic fixture servers.

Skips are explicitly not passes:

- Ubuntu: 24 Windows API cases, seven Windows proof-helper cases, one Windows
  sibling-directory identity case, and thirteen opt-in/unavailable real-model cases (45).
- Local and hosted Windows: fifteen POSIX IPC cases, one POSIX peer-identity case, ten POSIX intent
  permission cases, and thirteen real-model cases (39). No Windows IPC/helper case skipped.
- The eight real-model transport cases and five guard-model/pilot cases remain outside
  this no-model Phase 4 matrix. No model was downloaded or guard extra installed.

The owner-executed Windows second-principal denial is ALREADY PASSED on 2026-11-21, as
recorded in the [IPC proof](../../research/phase-4/P4-01c-ipc-proof.md#owner-executed-second-principal-result-2026-11-21).
It established three raw `ERROR_ACCESS_DENIED` results for the live pipe/file/directory,
different unprivileged identity, no stderr and exit 0. This accepted historical OS proof
was not rerun; same-user automated coverage does not impersonate a second-account proof.

## Local commands and actual output

Commands ran from this child repository root using the existing host `python -m uv`
launcher (the documented equivalent of `uv`). Elevated tool execution was needed to see
the existing host launchers; there was no global installation or PATH/account/policy change.
The task's `.venv` was newly created and contains only the 45 locked base/development
packages. Local versions: MCP 2.3.0, pytest 9.2.0, Ruff 0.17.4, mypy 2.4.1,
Hypothesis 6.170.14, platformdirs 4.14.5, uv 0.13.7.

```text
python --version
Python 3.12.6

python -m uv --version
uv 0.13.7 (316c827e0 2026-11-03 x86_64-pc-windows-msvc)

python -m uv sync --locked
Using CPython 3.12.6
Creating virtual environment at: .venv
Resolved 73 packages in 15ms
Prepared 1 package in 2.03s
Installed 45 packages in 3.55s

python -m uv run ruff format --check .
295 files already formatted

python -m uv run ruff check .
All checks passed!

python -m uv run mypy
Success: no issues found in 68 source files

python -m uv run pytest
platform win32 -- Python 3.12.6, pytest-9.2.0, pluggy-1.7.0
collected 3598 items
3559 passed, 39 skipped in 632.99s (0:10:32)
exit 0; no warnings or failures reported

python -m uv build
Building source distribution...
Building wheel from source distribution...
Successfully built dist\mcp_security_proxy-0.1.0.dev0.tar.gz
Successfully built dist\mcp_security_proxy-0.1.0.dev0-py3-none-any.whl

git diff --quiet 71be673cf60202ea2af36e2eaba1f3a46ccf27be -- src tests scripts pyproject.toml uv.lock .github
exit 0; executable/test/dependency/workflow snapshot unchanged
```

Read-only platform inspection: `py -0p` lists only existing Python 3.12;
`wsl --list --verbose` lists only `docker-desktop`, stopped, WSL version 2;
`wsl --status` identifies the same default. There is no general-purpose installed WSL
distribution to use for local Linux verification. Docker's utility distribution was not
started or treated as a development host. No other host was targeted or provisioned.
Native Linux evidence comes solely from the already existing hosted matrix above.

Read-only GitHub inspection used these commands with actual successful responses:

```text
gh api repos/syedukkashah/mcp-security-proxy/commits/71be673cf60202ea2af36e2eaba1f3a46ccf27be/check-runs --jq <name/status/conclusion/head_sha/url projection>
total_count: 6; all completed/success; each head_sha matches the candidate

gh run list --repo syedukkashah/mcp-security-proxy --commit 71be673cf60202ea2af36e2eaba1f3a46ccf27be --json databaseId,headSha,status,conclusion,url,workflowName,event
44903694179; CI; pull_request; completed; success; exact candidate headSha

gh run view 44903694179 --repo syedukkashah/mcp-security-proxy --json headSha,headBranch,event,createdAt,updatedAt,jobs,url --jq <job/step projection>
six successful jobs; all required steps successful

gh run view 44903694179 --repo syedukkashah/mcp-security-proxy --job <job ID in table> --log
exit 0 for all six jobs; checkout/environment/test/skip/build lines inspected

gh api repos/syedukkashah/mcp-security-proxy/git/commits/8c561eeb76e72035b4058fe355a83bd1ca4c2ffd --jq <sha/tree/parents projection>
gh api repos/syedukkashah/mcp-security-proxy/git/commits/71be673cf60202ea2af36e2eaba1f3a46ccf27be --jq <sha/tree/parents projection>
both tree values: 50d333d5e3e1c44c8a977e3f8d7ad97f4b67c781

gh api repos/syedukkashah/mcp-security-proxy/actions/runs/44903694179 --jq <run/head/PR projection>
attempt 1; success; PR 82; head and base match the provenance above
```

Initial sandboxed attempts to launch the configured absolute Orca executable and bare
`orca` returned `CommandNotFoundException`; a directory visibility check returned access
denied. The exact configured executable worked with `sandbox_permissions=require_escalated`,
as the coordinator independently confirmed. Its version-matched orchestration guide and
pending coordinator messages were read successfully. The newly supplied personal Windows
coordination addendum was read, and the coordinator's requested native-messaging diagnostic
acknowledgment succeeded through `orchestration reply` with the exact dispatch identity.
No runtime restart or executable substitution was used. The GitHub connector's run-jobs
call returned 404; existing `gh` access supplied the read-only evidence instead. An initial
inline Python metadata command
hit PowerShell quoting (`SyntaxError`); feeding the script through stdin returned the
versions above. `Get-Date -AsUTC` is unavailable in this host's PowerShell; this was a
metadata-command error, not a project check failure. No failed project check or test fix
has been concealed by those launcher/inspection corrections.

## Acceptance, limits and final-candidate handoff

The existing four-cell hosted matrix, lint and packaging checks cover the assigned source
tree, including native Linux IPC behavior. Local Windows final status is recorded above.
There is no local Linux installation claim and no macOS or actual second-user POSIX proof.
No production/interface/workflow change was necessary or authorized, and no test was
weakened, skipped anew or modified. Only this worklog is changed; no deviation from the
assigned file ownership. No real MCP configuration, credentials or external security
inference were accessed; no infrastructure change, push, merge, rebase or deletion occurred.

Remaining gates belong to the coordinator/owner: assemble all other authorized deliverables
(including any provenance changes), perform the ONE final GPT-6 Astra whole-phase review,
report its findings before any merge, complete the separately recorded live-client/human
keyboard/manual observations, and obtain the owner's G4 decision. Automated callbacks and
authenticated test grants do not establish human UI observations. This report declares no
final phase PASS.

If later fixes or provenance work change executable files, tests, fixtures, scripts,
dependencies or workflows, the matrix above remains evidence only for this frozen tree.
On the final frozen candidate, record `git rev-parse HEAD` and `git rev-parse 'HEAD^{tree}'`,
then rerun the following documented checks on Windows/Python 3.12 and native Linux:

```text
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv build
```

On PowerShell, the documented existing-launcher equivalent is `python -m uv` for every
`uv` invocation. Collect the final Ubuntu Python 3.11/3.12/3.13 and Windows Python 3.12
CI jobs, lint and fresh-wheel smoke results from the existing workflow. Verify actual
checkout SHA/tree in each job against the final candidate, not merely check-run association.
The full suite includes the targeted native IPC/POSIX and 42 adversarial cases named above;
retain their skip reasons explicitly. If publication is needed to obtain those jobs, the
coordinator must arrange it under its authority; this worker has not pushed or changed refs.
For documentation-only additions, compare the executable/test/script/lock/workflow paths
explicitly before retaining this evidence; do not describe the resulting new commit object
as the literal checkout tested here.

The final report commit, `git log --oneline` and clean-tree confirmation are supplied in the
completion message; this document cannot contain its own eventual commit hash.

## 2026-11-22 combined-candidate verification

Task `task_664c462ba662`, dispatch `ctx_8a26c956d7b7`, coordinator run
`run_b8feabf0af82`; branch `syedukkashah/galeocerdo-p4-combined-checks`.
This addendum supersedes the earlier snapshot for current-candidate acceptance.
**Local Windows verification is a separate deliverable; native Linux and the hosted
four-cell matrix remain open for this candidate. This is not Phase 4 PASS,
merge readiness, human acceptance, or the independent Astra review.**

### Assembly, frozen source and environment

The child began clean at `e8f336e4ad3c2c13f00b440721211a5db2fb9340`
(P4-07 implementation, following design `8cebc99`). The coordinator's updated
assignment explicitly authorized these ordinary local cherry-picks, in order:

| Original commit | Child commit | Scope |
|---|---|---|
| `f12f934d478ab98753201ed5df45fb1a75afe486` | `ca32004` | Completed isolated live-check helper, regression tests and evidence |
| `6ce81df61b3f956549454b027b366600a5a17f89` | `4767a61` | Completed native-discovery evidence only |
| `b0af15febe90414df0e1ae0d3712ce6b1079be01` | `e18e3fc` | Historical matrix report preserved above |

All applied without conflicts. No merge command, parent/sibling worktree change,
remote ref change or publication occurred. No other session or helper was contacted.
Only this report was edited after assembly; executable files and tests were frozen
before the first required check at:

```text
git rev-parse HEAD
e18e3fceb19ff17a78713aa6559ff4f4849e9975
git rev-parse 'HEAD^{tree}'
d5e7b6dcf379cde3eed38908de45f992242fb06c
Get-FileHash uv.lock -Algorithm SHA256
95E27C4430CB8EA2C72BEF20E1CDD721E396BFF436097839B6EE1860E4E8156C
git status --short --branch
## syedukkashah/galeocerdo-p4-combined-checks
```

Local environment: Windows 11 `10.0.26300`, AMD64, CPython 3.12.6
(`MSC v.1940 64 bit`), uv 0.13.7
(`316c827e0`, `2026-11-03`, `x86_64-pc-windows-msvc`). The newly created
worktree `.venv` contains 45 locked base/development packages: MCP/mcp-types 2.3.0,
pytest 9.2.0, Ruff 0.17.4, mypy 2.4.1, Hypothesis 6.170.14 and
platformdirs 4.14.5. Torch and transformers are absent; uv is the existing host
launcher, not a package installed into this `.venv`. No guard extra was installed.
Date is Asia/Karachi (UTC+05:00): metadata measured at
`2026-11-21T21:10:33.815047+00:00`, corresponding to 2026-11-22 locally.

Read the local AGENTS, canonical brief, architecture overview, CONTRIBUTING,
development setup/testing docs, Phase 4 plan, ADR-0011/0012/0013/0014, IPC proof,
P4-01c implementation/closeout records, P4-03 and imported P4-00s records.
Enabled Notion skills and the approved Agent Operating Guide were fetched once
with `instructions_version=0.0.6`; no repository-recoverable state was saved there.
Current owner authorization for Codex deliverable workers and the reserved single
final Astra review takes precedence over historical model/process statements.
The Windows coordination addendum and configured executable's runtime-matched
orchestration guide were read. Initial sandbox discovery hid Orca/Python/uv;
`Test-Path` exposed access denial for the selected Orca binary. The same native
binary and existing host Python worked with permitted escalation; no tool was
installed or substituted and no PATH, execution policy or account was changed.
No automatic approval rejection occurred in this verification session.

### Required local checks and observed output

Every `uv` command used the documented `python -m uv` equivalent through the
existing host Python, from this child repository root. Required checks ran once
on the frozen candidate; no previously passing run was repeated without a gap.

```text
python --version
Python 3.12.6

python -m uv --version
uv 0.13.7 (316c827e0 2026-11-03 x86_64-pc-windows-msvc)

python -m uv sync --locked
Using CPython 3.12.6
Creating virtual environment at: .venv
Resolved 73 packages in 2ms
Prepared 1 package in 1.30s
Installed 45 packages in 2.21s
exit 0

python -m uv run ruff format --check .
305 files already formatted
exit 0

python -m uv run ruff check .
All checks passed!
exit 0

python -m uv run mypy
Success: no issues found in 69 source files
exit 0

python -m uv run pytest
platform win32 -- Python 3.12.6, pytest-9.2.0, pluggy-1.7.0
collected 3649 items
3610 passed, 39 skipped in 710.63s (0:11:50)
exit 0; no warnings or failures reported

python -m uv build
Building source distribution...
Building wheel from source distribution...
Successfully built dist\mcp_security_proxy-0.1.0.dev0.tar.gz
Successfully built dist\mcp_security_proxy-0.1.0.dev0-py3-none-any.whl
exit 0
```

The full pytest output is retained in task-local scratch, outside tracked source;
PowerShell `Tee-Object` captured it and the wrapper propagated pytest's exit code.
This run uses synthetic fixture servers and isolated policy/state roots, with
no native live-client probe or authenticated/model turn launched by this session.
No source/test fix, new skip, altered assertion or dependency/workflow edit was made.

Within the full run, all 58 live-check helper regressions, all 42 Phase 4
adversarial process cases and all three provenance process cases passed. Native
Windows coverage passed all 24 IPC API cases, seven proof-helper cases and
18 terminal-endpoint cases. These exercise protected DACLs and identity before
token disclosure, first-instance/local-only creation, bounded I/O, same-user
positive controls, authenticated grants, single use, isolation and cleanup.
They do not establish actual human input or a newly executed second-principal probe.

The 39 skips are explicitly not passes:

- 15 POSIX ownership/Unix-socket cases in `test_ipc_posix.py`;
- one POSIX peer-identity case in `test_terminal_posix_identity.py`;
- ten POSIX intent-store permission cases;
- eight opt-in real-guard transport cases, two guard-model cases and three
  pilot-model cases (optional torch is absent).

No Windows IPC/helper or added provenance/adversarial case skipped. No model was
downloaded, and no simulated POSIX result is substituted for native execution.

After the completed run, `git diff --quiet e18e3fceb19ff17a78713aa6559ff4f4849e9975
-- src tests scripts pyproject.toml uv.lock .github` returned exit 0, confirming
the frozen inputs remained unchanged. `git diff --check` returned exit 0 with no
findings; `git diff --name-only` listed only this report, and the lockfile SHA-256
still matched the pre-test value above. The build artifacts belong to that frozen
snapshot; the later report edit changes documentation, not the executable tested.

### Current platform matrix and limits

| Cell / gate | Current combined candidate |
|---|---|
| Local Windows / Python 3.12.6 | **Passed**: 3610 passed, 39 skipped in 710.63s; required sync, format, lint, type and build also exit 0 |
| Native Linux / Ubuntu Python 3.11 | **Missing**: no authorized running local host or matching existing hosted run |
| Native Linux / Ubuntu Python 3.12 | **Missing**: same platform/evidence gap |
| Native Linux / Ubuntu Python 3.13 | **Missing**: same platform/evidence gap |
| Hosted Windows / Python 3.12 | **Missing**: no matching existing hosted run; local Windows is separate evidence |
| Hosted lint and fresh-wheel install/version/help smoke | **Missing** for this candidate; local lint/type/build results are above |
| Actual Windows second-principal OS denial | Owner-executed **passed 2026-11-21**; retained scoped proof, deliberately not recreated |
| Physical keyboard, forms, terminal UI and real hook acceptance | **Owner-only, pending**; synthetic callbacks are not human observations |
| ONE independent whole-phase Astra review, findings before merge | **Pending**; this task did not start a reviewer |
| Owner G4 / any merge | **Pending**; no phase PASS or merge authorization inferred |

Read-only local inspection used `py -0p`, `wsl --list --verbose` and
`wsl --status`. Python launcher lists only the existing Python 3.12 interpreter.
WSL lists only `docker-desktop`, **Stopped**, version 2, also the default distro.
There is no usable running general-purpose Linux environment here. No WSL or
Docker distribution/container was started, provisioned or repurposed; no other
host was targeted. Native POSIX skipped cases are unexecuted for this candidate.

Read-only GitHub observations:

```text
gh run list --repo syedukkashah/mcp-security-proxy --commit e18e3fceb19ff17a78713aa6559ff4f4849e9975 --json databaseId,headSha,status,conclusion,url,workflowName,event
[]
gh run list --repo syedukkashah/mcp-security-proxy --commit e8f336e4ad3c2c13f00b440721211a5db2fb9340 --json databaseId,headSha,status,conclusion,url,workflowName,event
[]
gh api repos/syedukkashah/mcp-security-proxy/commits/e18e3fceb19ff17a78713aa6559ff4f4849e9975/check-runs --jq <check identity projection>
HTTP 422: No commit found for SHA: e18e3fceb19ff17a78713aa6559ff4f4849e9975
```

`gh run list --repo syedukkashah/mcp-security-proxy --limit 12` with
databaseId/headSha/headBranch/status/conclusion/url/workflowName/event JSON
returned the latest existing run as
[44903694179](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44903694179),
for `71be673cf60202ea2af36e2eaba1f3a46ccf27be`. `gh run view` confirmed the
six successful historical jobs, and `gh api .../git/commits/71be673c...`
returned tree `50d333d5e3e1c44c8a977e3f8d7ad97f4b67c781`. It differs from the
current complete tree and executable/test inputs: `git diff --stat 71be673c HEAD
-- src tests scripts pyproject.toml uv.lock .github` reports 20 files,
1,091 insertions and 31 deletions, including provenance production code, tests
and the live-check helper. Thus the historical Linux 3553/45, Windows 3559/39,
live-only 3575/39 and provenance-only 3594/39 results cannot validate this
combined tree. No check, rerun, workflow dispatch, push or remote write was requested.

The existing workflow remains authoritative: Ubuntu 3.11/3.12/3.13 and Windows
3.12 test cells, Ubuntu lint and build/fresh-wheel smoke. Because it triggers on
PRs and pushes to main, publication may be needed to obtain candidate-specific
CI. That action belongs to the coordinator under separate authority; this worker
has not pushed, opened a PR or changed a workflow to manufacture a result.

### Ownership, deviations and reproducible handoff

The authorized assembled subset relative to `e8f336e` is exactly:

```text
scripts/phase4_spike/p4_00s.py
tests/integration/test_phase4_spike.py
docs/research/phase-4/P4-00s-closeout.md
docs/worklogs/phase-4/P4-00s-final.md
docs/worklogs/phase-4/P4-final-matrix.md
```

The first four paths were copied only by the specified completed commits.
The only newly edited path is `docs/worklogs/phase-4/P4-final-matrix.md`.
No arbitrary source/test repair, accepted architecture change or CI change was
needed. The updated assignment superseded the initial `71be673c` verification
base and broader possible test-fix ownership; only the new exact owned paths
were used. The required native/hosted matrix cannot be completed within currently
available authorized infrastructure; this is an explicit acceptance gap, not an
implementation defect or a reason to substitute a different host.

To finish platform acceptance, the coordinator must arrange the final frozen
candidate's existing CI through authorized publication, or explicitly provide an
existing authorized native Linux environment. Record HEAD/tree and lockfile hash
before execution. Run the documented checks with no guard extra or model:

```text
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest
uv build
```

Capture Ubuntu Python 3.11/3.12/3.13 and hosted Windows Python 3.12 test jobs,
Ubuntu lint and fresh-wheel smoke. Verify each job's actual checkout SHA/tree,
not only its check-run association. The full suite includes the native
`tests/unit/escalation/test_ipc_posix.py`, `test_terminal_posix_identity.py`,
`test_terminal_endpoint.py`, intent permission tests and
`tests/integration/transport/test_proxy_phase4.py`; retain their pass/skip
results explicitly. Do not relabel the changed-expected-UID test as an actual
second-account Linux probe. No new Windows second-principal proof is needed
unless the owner identifies a changed security primitive requiring it.

Physical terminal paging/default-no/queued-key/mode checks remain owner actions.
Real Claude form outcomes, modern retry/model visibility, hook/session equality
and drift, and named/unnamed destination checks also remain open. The owner's
quota is exhausted; no isolated authentication, credential copying, paid turn or
account change was authorized here. Credential-free native listing observations
in the imported P4-00s records remain their own dated scope and were not rerun.

If any executable, test, fixture, helper, dependency or workflow changes after
the frozen SHA, rerun all six local required checks and the complete hosted
matrix on that final candidate. For this report-only follow-up, retain the local
results only after `git diff --quiet e18e3fc -- src tests scripts pyproject.toml
uv.lock .github` confirms unchanged executable/test/dependency/workflow inputs; the report's
eventual new HEAD/tree is not the literal checkout tested. The single independent
Astra whole-phase review, findings reported before any merge, owner/manual
acceptance and G4 remain coordinator/owner gates. Nothing in this record closes
them or begins Phase 5.

The evidence commit, post-commit clean status and actual branch log are supplied
in the completion message; this report cannot contain its own commit hash.
