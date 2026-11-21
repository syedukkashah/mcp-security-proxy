# P4-01c: assembled Windows and native POSIX verification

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
