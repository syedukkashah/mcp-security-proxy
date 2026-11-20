# Isolated ADR-0012 acceptance probe. Run in an EXISTING unprivileged second-user
# PowerShell session. Raw OS opens, no token/credential input and no ACL changes.
# Copy this script into that user's own readable temporary directory if necessary;
# never make the private fixture directory readable to transfer the script.
param(
    [Parameter(Mandatory = $true)][string]$Pipe,
    [Parameter(Mandatory = $true)][string]$File,
    [Parameter(Mandatory = $true)][string]$Directory,
    [Parameter(Mandatory = $true)][string]$OwnerSid,
    [switch]$SameUserControl,
    # Automated fixture handshake only; not an approval or a human-presence check.
    [switch]$WaitForStart
)
$ErrorActionPreference = 'Stop'
if ($Pipe -notmatch '^\\\\\.\\pipe\\mcp-security-proxy-[0-9a-f]{32}$') {
    throw 'Expected a local test pipe name'
}
[Console]::Out.WriteLine('IPC_PROBE compiling')
[Console]::Out.Flush()
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TerminalIpcProof {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@
$probeSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if (($probeSid -eq $OwnerSid) -ne [bool]$SameUserControl) {
    throw 'Wrong principal for the selected proof/control; no acceptance result'
}
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if ((-not $SameUserControl) -and $principal.IsInRole(
    [System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use an unprivileged second-user session; administrators are outside the guarantee'
}
if ($WaitForStart) {
    # Compilation/identity checks finish before the parent's raw-probe clock starts.
    [Console]::Out.WriteLine('IPC_PROBE ready')
    [Console]::Out.Flush()
    if ([Console]::In.ReadLine() -cne 'probe') {
        throw 'Missing automated fixture start; no raw access performed'
    }
}
[Console]::Out.WriteLine('IPC_PROBE probing')
[Console]::Out.Flush()
$cases = @(
    @{ Kind = 'pipe'; Target = $Pipe; Rights = 0x00120083; Flags = 0x00110000 },
    @{ Kind = 'file'; Target = $File; Rights = 0x00120089; Flags = 0x00200000 },
    @{ Kind = 'directory'; Target = $Directory; Rights = 0x00020001; Flags = 0x02200000 }
)
$matched = 0
foreach ($case in $cases) {
    $handle = [TerminalIpcProof]::CreateFileW($case.Target, $case.Rights, 3,
        [IntPtr]::Zero, 3, $case.Flags, [IntPtr]::Zero)
    $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($handle -ne [IntPtr]::new(-1)) {
        [void][TerminalIpcProof]::CloseHandle($handle)
        if ($SameUserControl) {
            $matched++
            Write-Output "ALLOW $($case.Kind): same-user control"
        } else {
            Write-Output "FAIL $($case.Kind): OS granted access"
        }
    } elseif (($errorCode -eq 5) -and (-not $SameUserControl)) {
        $matched++
        Write-Output "DENIED $($case.Kind): ERROR_ACCESS_DENIED"
    } else {
        Write-Output "INCONCLUSIVE $($case.Kind): Windows error $errorCode"
    }
}
Write-Output "Probe SID: $probeSid; expected results: $matched/3"
if ($matched -ne 3) { exit 1 }
exit 0
