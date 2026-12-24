# P4-01c OS IPC/access-control spike

Date: 2026-11-20. Branch: `syedukkashah/P4-01c-terminal`.
Status: **reviewable implementation proof, acceptance incomplete**. The owner
second-local-user denial test passed on 2026-11-21; POSIX execution remains
pending. No endpoint is activated; the CLI continues to inject `NoTerminal`.

This is implementation evidence for [accepted ADR-0012](../../../decisions/0012-terminal-approval.md),
not an ADR change or an operator guide. At the time of this 2026-11-20 snapshot,
the coordinator's owner hold permitted this non-UI proof and prevented starting
the unbuilt UI/TerminalApprover/runtime endpoint. That hold has since been lifted;
the UI and runtime endpoint implementation remain incomplete. No new UI was
started for this proof. Popup/onboarding preferences have not been interpreted as
architecture or implementation authorization.

## Windows API and rights choices

`escalation/ipc_windows.py` uses only Python stdlib/ctypes. It constructs a
security descriptor with `O:<user SID>G:<user SID>D:P(A;;FA;;;<user SID>)`.
Every pipe, private directory and published file receives that descriptor at
creation, rather than inheriting the profile's ACL. Verification reads the actual
object handle with `GetSecurityInfo(SE_FILE_OBJECT, OWNER | DACL)`, checks owner,
`SE_DACL_PROTECTED`, exactly one non-inherited access-allowed ACE, the current
process user's SID and `FILE_ALL_ACCESS` (`0x001f01ff`). The current user's own
rights include pipe-instance creation; no other SID receives connection or
instance-creation rights. Administrators and unrestricted same-user processes
remain outside the isolation guarantee.

The named pipe has a 128-bit unpredictable suffix and is created with
`PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED`,
`PIPE_REJECT_REMOTE_CLIENTS`, and maximum one instance. The real collision tests
observe refusal both when the pipe is full and when a pre-existing pipe has spare
capacity; the latter isolates the first-instance protection. Remote rejection is
verified as the flag passed to the real API, with Microsoft's specified semantics;
an actual connection from another machine was **not** attempted. There is no TCP,
UNC endpoint, default ACL or insecure-permissions fallback. The pipe name parser
accepts only the exact local namespace and fixed-format suffix.

The client requests `0x00120083`: read/write data, read attributes, read control
and synchronization. It does not request `FILE_CREATE_PIPE_INSTANCE`/append-data.
It uses `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, checks the pipe's
protected owner/DACL, obtains its server PID, opens that process with
`PROCESS_QUERY_LIMITED_INFORMATION`, and checks the process token's user SID.
All these checks finish before the caller can write application data or a token.
The identity-failure test records zero `WriteFile` calls. Failure to query or
verify any required identity is an error, never a reason to disclose credentials.

Discovery primitives accept local fixed drives only, rejecting UNC and mapped
network drives. Directory traversal opens every ancestor with
`FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`, rejects reparse points
and holds handles without delete sharing. The handles request
`FILE_LIST_DIRECTORY | READ_CONTROL`: the first real test showed that
`READ_CONTROL` alone did not stop directory rename on this host. The corrected
real rename-denial test passes. The final directory additionally requires the
protected user-only owner/DACL. Files are opened without following reparse points;
their actual type, owner, DACL, link count and bounded size are checked on the same
handle used to read. Reparse-point and hardlink tests run against temporary files.

Publication writes a random, exclusively created, protected temporary file,
checks it, closes it, then atomically renames it without replacing an existing
record. Failed publication removes only the newly created temporary file. These
are low-level primitives; discovery schema, instance enumeration, record lifecycle
and token authentication are **not implemented** by this spike.

Pipe connect/read/write operations use explicit monotonic deadlines. Overlapped
timeouts request `CancelIoEx` and drain completion with `GetOverlappedResult`
before releasing the native buffer/event; an interruption follows the same rule.
Cancellation completion still depends on a functioning OS driver, as Microsoft's
cancellation guidance explains. Tests exercise accept/read timeouts, busy connect
deadlines, successful I/O after cancellation, disconnect/reconnect and handle
closure. The I/O primitives neither read nor mutate approval state. No worker
thread has access to an approval table or mode controller.

## POSIX and framing

`escalation/ipc_posix.py` prepares descriptor-relative no-follow directory/file
access; exact private ownership/modes (`0700`/`0600`); regular-file, link and size
checks; exclusive atomic publication; private pathname Unix sockets; same-user
peer credentials via `SO_PEERCRED` or `getpeereid` where exposed; and monotonic
I/O deadlines. Unexpected writable/foreign ancestors are refused; a root-owned
sticky parent such as `/tmp` is allowed. No process-wide umask change, abstract
socket or TCP fallback is used. Cleanup compares the bound socket's device/inode
before unlinking, preserving a replacement path.

The 15 POSIX cases are present but **not run on this Windows host**. This includes
peer UID rejection simulated through the expected UID, not a second-user OS
proof. Linux/macOS execution and their platform-specific peer/permission behavior
remain acceptance work. No cross-platform claim is inferred from Windows skips.

`escalation/ipc_frames.py` implements four-byte big-endian length plus bounded
UTF-8 JSON object framing, at most 1 MiB of payload. It checks the length before
payload allocation/read and retains one caller deadline across partial reads.
Invalid UTF-8, duplicate keys, non-object values, nonfinite numbers (including
overflowing exponents), truncated/oversized frames and deeply invalid JSON fail
with fixed errors. Output is bounded before writing and never pickled. This is
framing only: v2 operation schemas, token authentication and state dispatch remain
pending; a JSON object containing `version: 2` in a test is not a working v2 server.

## Concrete owner handoff: actual second-principal denial

**Owner-executed second-principal proof passed (2026-11-21); acceptance remains incomplete.**
Use only an existing unprivileged second local account. Do not create an account,
change security policy, enable a service, broaden the fixture ACL or supply any
credentials to a script or agent. Administrators are outside this proof. The
PowerShell probe checks that its SID differs from the fixture owner's SID and
rejects an administrative session. The fixture owner must observe it staying
alive for the complete probe. A nonexistent path, expired fixture or busy pipe is
inconclusive rather than a passing denial.

Fixture files:

- `tests/fixtures/terminal_ipc_demo.py`: owner-only server, temporary directory,
  protected `private/fixture.json` containing exactly `{"test_only":true}`, and a
  random local pipe. No bearer credential, call, prompt or real client state is
  created. It prints only the test resource paths, owner SID and bounded lifetime.
- `tests/fixtures/terminal_ipc_probe.ps1`: raw `CreateFileW` probes. It deliberately
  bypasses our ownership verifier so a client-side refusal cannot impersonate an
  OS access denial. It sends no bytes and changes no file/ACL.

Prepare the probe script in the second account's own readable temporary directory
by copying its repository source through an already authorized means. Do not
grant that account access to the owner's repository/profile or private fixture
to transfer the script. If script execution is blocked by policy, report that
block; do not change or bypass execution policy. No installation or new account
is part of these commands.

In an owner PowerShell at the feature worktree, with its existing project Python
environment (use the configured host `python -m uv` form if needed):

```powershell
python -m uv run python tests/fixtures/terminal_ipc_demo.py --serve --seconds 120
```

The maximum supported lifetime is 300 seconds; it defaults to 120. Record the JSON
line while the fixture is live. The exact resource names are generated for that
run; no machine-specific path is checked into the repository. In the existing
second-user PowerShell, assign that JSON line verbatim to `$proof` and execute
the copied probe. The placeholders below must be replaced with that run's actual
JSON and the script path in the second account's own temporary directory:

```powershell
$proof = '<JSON line printed by the LIVE owner fixture>' | ConvertFrom-Json
& "$env:TEMP/terminal_ipc_probe.ps1" -Pipe $proof.pipe -File $proof.file `
    -Directory $proof.directory -OwnerSid $proof.owner_sid
$LASTEXITCODE
```

Required evidence is a different probe SID, an unprivileged session, exit code 0
and all three exact denial lines while the owner fixture remains live:

```text
DENIED pipe: ERROR_ACCESS_DENIED
DENIED file: ERROR_ACCESS_DENIED
DENIED directory: ERROR_ACCESS_DENIED
Probe SID: <different SID>; expected results: 3/3
```

For the same-user positive control, start a **fresh** owner fixture and run the
same probe in another owner PowerShell with `-SameUserControl`. All three `ALLOW`
lines and exit 0 are required. A fresh fixture avoids a positive-control pipe
connection leaving the single pipe instance busy during the second-user probe.
This control has been exercised automatically, without a second account:

```powershell
$proof = '<JSON line from a FRESH owner fixture>' | ConvertFrom-Json
& ./tests/fixtures/terminal_ipc_probe.ps1 -Pipe $proof.pipe -File $proof.file `
    -Directory $proof.directory -OwnerSid $proof.owner_sid -SameUserControl
$LASTEXITCODE
```

After the bounded lifetime, or Ctrl+C, the fixture closes its handles and removes
its own `proxy-ipc-proof-*` temporary tree. Wait for `Fixture closed and temporary
files removed.` and verify the emitted directory/file are absent. Do not issue
recursive deletion against a reconstructed or guessed path. The one-second
bounded-lifecycle test verifies normal cleanup. Forced process termination may
leave only this test fixture's temporary files; do not call that successful
cleanup. No background service is installed or left running.

### Automated probe startup and operation deadlines (CI follow-up)

The automated same-user control uses the fixture-only `-WaitForStart` switch.
The helper flushes `IPC_PROBE compiling` before `Add-Type`, then completes
compilation and the unchanged SID/administrator checks before flushing
`IPC_PROBE ready`. The test allows up to 60 seconds for that cold startup phase.
It then sends the fixed `probe` line on stdin and starts a separate 15-second
deadline covering raw access checks and process exit. The helper flushes
`IPC_PROBE probing` before the first raw open. This handshake controls only an
isolated test process; it is not an approval or human-presence check. The manual
commands above omit the switch and run the same access checks directly.

The parent captures fixture stdout/stderr in test-owned files instead of output
pipes, avoiding a wait for EOF from an output handle a compiler child might
inherit. A failure includes phase/output diagnostics; timeout kills and reaps
the launched probe process within a separate five-second cleanup wait. There is
no automatic retry, execution-policy change, new skip or altered access right.

This follows inspection of
[CI run 44752027708](https://github.com/syedukkashah/mcp-security-proxy/actions/runs/44752027708),
whose only Windows failure was the old combined 15-second `subprocess.run`
timeout while joining its stdout reader. That log has no stage marker and
cannot establish whether cold `Add-Type`, startup or inherited output handles
caused the delay, nor whether a raw access check had started. Cold compilation
is a possibility, not a claimed diagnosis. The new markers distinguish those
phases on the next CI run rather than treating a longer total deadline as proof
of working access control.

Local follow-up verification: all 54 applicable IPC/helper/framing cases pass,
with 15 POSIX cases skipped on this Windows host. The actual PowerShell positive
control passed in 0.58 seconds; a real wrong-SID control failed before readiness
or raw access as required. Simulated delayed startup, stalled startup, stalled
raw probe and startup exit regressions verify independent deadlines, hard
failure and process cleanup. The coordinator owns cherry-pick, review, push and
CI validation; the owner-executed second-principal result is recorded below.
POSIX runtime coverage, human UI observations and other Phase 4 gates remain open.

### Owner-executed second-principal result (2026-11-21)

The owner ran the probe during the live 300-second fixture window on Windows 11
Pro, build 26300. The probe identity differed from the fixture owner and was
verified not to be a local administrator. The fixture remained alive at
verification, its live pipe matched the probe result, and the probe completed
inside the fixture lifetime. Probe start: **2026-11-21 10:24:41.9721202 UTC**;
probe finish: **2026-11-21 10:24:42.2555083 UTC**; receipt verification:
**2026-11-21 10:25:47.2926238 UTC**.

The raw OS probes returned exactly these three denials, with no stderr, and
reported 3/3 with exit code 0:

```text
DENIED pipe: ERROR_ACCESS_DENIED
DENIED file: ERROR_ACCESS_DENIED
DENIED directory: ERROR_ACCESS_DENIED

```

The native same-user positive control had previously passed. Earlier expired,
unsuccessful or otherwise inconclusive attempts remain history only and are not
counted as proof; a missing resource, expired fixture or occupied pipe is not a
denial result. This evidence establishes the scoped second-principal OS access
denials only.

## Evidence and outstanding acceptance

Applicable Windows/framing/helper tests: **49 passed in 3.23s**. After the final
platform-guard correction, IPC and architecture verification produced **242
passed, 15 skipped in 3.91s**; the skips are unrun POSIX cases. Windows and Linux
mypy both pass (type analysis is not POSIX runtime evidence). The full Windows
run produced **3,194 passed, 38 skipped in 414.03s**; its relation to the later
guard correction and the final checks are recorded in the
[P4-01c worklog](../../worklogs/phase-4/P4-01c.md).

ACL inspection, same-user positive controls and the owner-executed second-principal
denial are completed evidence. POSIX runtime coverage and any remote-machine
exercise remain unperformed. Until all required access guarantees are
established/reviewed, the production terminal channel continues to fail closed
through `NoTerminal`.

All full terminal acceptance remains pending: `TerminalApprover`, shared-budget
terminal entries/single-call grants, authenticated v2 discovery/operations,
same-loop async lifecycle wiring, `approve`/`mode` CLI and interactive screens,
TTY/default-no/paging/menu keys, stale-screen refresh and end-to-end lease/grant
races. The existing controller is unchanged. No telemetry schema or core contract
was changed; the spike emits no approval/control events, logs or transcripts.
The original same-user limitation and deny-by-default downgrade behavior remain
the accepted boundary; this work does not offer a bypass or a configurable
security invariant.

## Primary sources consulted

Consulted 2026-11-20, when the second-principal test was still pending. These
document the API semantics; they do not replace the host evidence or the owner
test result recorded later.

- [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew):
  first-instance creation, remote rejection, instance limits and explicit security attributes.
- [Named pipe security and access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights):
  access checks, `GetSecurityInfo`, and avoiding generic-write client rights because of the
  append-data/instance-creation bit alias.
- [GetSecurityInfo](https://learn.microsoft.com/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo)
  and [SE_OBJECT_TYPE](https://learn.microsoft.com/en-us/windows/win32/api/accctrl/ne-accctrl-se_object_type):
  reading the actual owner/DACL using handles and file-object classification.
- [GetNamedPipeServerProcessId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid)
  and [process security rights](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights):
  server process identification and limited-query access.
- [Named pipe impersonation](https://learn.microsoft.com/en-us/windows/win32/ipc/impersonating-a-named-pipe-client)
  and [impersonation levels](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels):
  identification-only client SQOS.
- [Reparse operations](https://learn.microsoft.com/windows/win32/fileio/reparse-point-operations)
  and [opening files](https://learn.microsoft.com/en-us/windows/desktop/FileIO/creating-and-opening-files):
  open-reparse behavior and handle sharing.
- [Overlapped results with timeout](https://learn.microsoft.com/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresultex),
  [CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex)
  and [cancellation completion](https://learn.microsoft.com/en-us/windows/win32/fileio/canceling-pending-i-o-operations):
  bounded waits and native buffer lifetime through cancellation.
- [Linux unix(7)](https://www.man7.org/linux/man-pages/man7/unix.7.html):
  pathname permissions and peer-credential semantics; no abstract socket fallback.
