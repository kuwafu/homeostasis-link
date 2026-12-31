<#
.SYNOPSIS
    Register or unregister a Windows Scheduled Task for hsl-server.exe.

.DESCRIPTION
    By default, registers a current-user AtLogOn task requiring no Administrator privileges.
    `hsl-server.exe daemon --retry-bind` detaches its console (`FreeConsole`) and stays resident
    in a single process without forking, so Task Scheduler tracks process lifetime and restarts
    the daemon automatically on failure.

    Persist your listen address in `%LOCALAPPDATA%\hsl\server.conf` (UTF-8 without BOM), e.g.:
        listen = <INTERFACE_IP>:49222
    Or pass `-Listen <INTERFACE_IP>:49222` explicitly to override `server.conf`.
    Runtime state (`daemon.lock`, `daemon.log`) is stored under `%LOCALAPPDATA%\hsl\state`
    so the parent `%LOCALAPPDATA%\hsl` directory ACL is never modified.

.PARAMETER Uninstall
    Stop (if running) and unregister the scheduled task.

.PARAMETER TaskName
    Scheduled Task name (default: HomeostasisLinkServer).

.PARAMETER BinaryPath
    Path to hsl-server.exe (default: %LOCALAPPDATA%\hsl\bin\hsl-server.exe).

.PARAMETER Listen
    Optional explicit `--listen <IP:PORT>` argument passed to hsl-server.exe.
    When omitted, hsl-server.exe reads `%LOCALAPPDATA%\hsl\server.conf` or defaults to 127.0.0.1:49222.

.PARAMETER AtStartup
    Use a system-startup trigger (AtStartup) with S4U logon instead of AtLogOn.
    Requires an elevated (Administrator) PowerShell session.
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [string]$TaskName = "HomeostasisLinkServer",
    [string]$BinaryPath = (Join-Path $env:LOCALAPPDATA "hsl\bin\hsl-server.exe"),
    [string]$Listen = "",
    [switch]$AtStartup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Host "Scheduled task '$TaskName' is not registered."
        exit 0
    }
    try {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    } catch {
        # Ignore if already stopped.
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Unregistered scheduled task '$TaskName'."
    exit 0
}

if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
    Write-Error "hsl-server binary not found at '$BinaryPath'. Place hsl-server.exe there or pass -BinaryPath."
    exit 1
}

$resolvedBinary = (Resolve-Path -LiteralPath $BinaryPath).Path
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name

if ($AtStartup -and -not (Test-IsAdministrator)) {
    Write-Error "-AtStartup requires an elevated (Administrator) PowerShell session. Re-run as Administrator, or omit -AtStartup to register a current-user AtLogOn task."
    exit 1
}

$daemonArgs = @("daemon", "--retry-bind")
if (-not [string]::IsNullOrWhiteSpace($Listen)) {
    $trimmedListen = $Listen.Trim()
    if ($trimmedListen -match '[\s"`'']') {
        Write-Error "Invalid -Listen value '$Listen': must be <IP:PORT> without whitespace or quotes."
        exit 1
    }
    $daemonArgs += @("--listen", $trimmedListen)
}
$argString = $daemonArgs -join " "

$action = New-ScheduledTaskAction -Execute $resolvedBinary -Argument $argString

if ($AtStartup) {
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType S4U -RunLevel Limited
    $triggerLabel = "AtStartup (S4U)"
} else {
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    $triggerLabel = "AtLogOn ($currentUser)"
}

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
    -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

$description = "Homeostasis Link (hsl-server) per-user daemon ($triggerLabel)"

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description $description `
    -Force | Out-Null

$confPath = Join-Path $env:LOCALAPPDATA "hsl\server.conf"
$statePath = Join-Path $env:LOCALAPPDATA "hsl\state"
Write-Host "Registered scheduled task '$TaskName' ($triggerLabel)."
Write-Host "  Command : `"$resolvedBinary`" $argString"
Write-Host "  State   : $statePath"
if ([string]::IsNullOrWhiteSpace($Listen)) {
    Write-Host "  Config  : $confPath (used when present; otherwise 127.0.0.1:49222)"
}
Write-Host "Start immediately with: Start-ScheduledTask -TaskName '$TaskName'"
Write-Host "Remove later with     : .\install-hsl-server-task.ps1 -Uninstall -TaskName '$TaskName'"
