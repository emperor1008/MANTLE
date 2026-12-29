<#
.SYNOPSIS
Safely stops only the MANTLE application processes started and tracked by
scripts/start-mantle.ps1. Processes started outside the launcher are left
alone.
#>
[CmdletBinding()]
param(
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$RuntimeDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/mantle_runtime'))
$PidsFile = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'mantle_pids.json'))
$AuditLogPath = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'mantle_audit.log'))

$Stopped = New-Object System.Collections.Generic.List[object]

if (-not (Test-Path $PidsFile)) {
    if ($Json) {
        [PSCustomObject]@{ stopped = @(); message = 'No tracked MANTLE application processes found.' } | ConvertTo-Json
    } else {
        Write-Host 'No tracked MANTLE application processes found (mantle_pids.json absent).' -ForegroundColor Yellow
    }
    exit 0
}

$manifest = Get-Content -Path $PidsFile -Raw | ConvertFrom-Json
foreach ($entry in @($manifest.processes)) {
    $targetPid = [int]$entry.pid
    $expectedName = [string]$entry.process_name
    $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        $Stopped.Add([PSCustomObject]@{ pid = $targetPid; role = $entry.role; status = 'ALREADY_EXITED' }) | Out-Null
        continue
    }
    # Safeguard against PID reuse: verify process name matches the recorded one.
    if ($proc.ProcessName -ne $expectedName) {
        $Stopped.Add([PSCustomObject]@{
            pid    = $targetPid
            role   = $entry.role
            status = "SKIPPED_NAME_MISMATCH (expected=$expectedName actual=$($proc.ProcessName))"
        }) | Out-Null
        continue
    }
    Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
    $Stopped.Add([PSCustomObject]@{ pid = $targetPid; role = $entry.role; status = 'STOPPED' }) | Out-Null
}

Remove-Item -Path $PidsFile -Force -ErrorAction SilentlyContinue

if (Test-Path $RuntimeDir) {
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-Content -Path $AuditLogPath -Value "$ts | MANTLE_STOPPED | tracked_count=$($Stopped.Count)" -Encoding UTF8
}

if ($Json) {
    [PSCustomObject]@{ stopped = $Stopped } | ConvertTo-Json -Depth 4
} else {
    Write-Host 'MANTLE Application Shutdown Summary:' -ForegroundColor Cyan
    foreach ($item in $Stopped) {
        Write-Host ("  - {0} (PID {1}): {2}" -f $item.role, $item.pid, $item.status)
    }
}
