<#
.SYNOPSIS
Safely stops only processes started and tracked by release/hackathon/start_demo.ps1.
Never terminates arbitrary processes by port or modifies user databases.
#>
[CmdletBinding()]
param(
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '../..')).Path
$DemoRoot = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/demo/hackathon'))
$PidsFile = Join-Path $DemoRoot 'hackathon_pids.json'

$Stopped = New-Object System.Collections.Generic.List[object]

if (-not (Test-Path $PidsFile)) {
    if ($Json) {
        [PSCustomObject]@{ stopped = @(); message = 'No tracked hackathon demo processes found.' } | ConvertTo-Json
    } else {
        Write-Host 'No tracked MANTLE hackathon demo processes found.' -ForegroundColor Yellow
    }
    exit 0
}

$manifest = Get-Content -Path $PidsFile -Raw | ConvertFrom-Json
# Stop in reverse startup order (web -> api -> attestor -> verifier -> hardhat)
$entries = @($manifest.processes)
[array]::Reverse($entries)

foreach ($entry in $entries) {
    $targetPid = [int]$entry.pid
    $expectedName = [string]$entry.process_name
    $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        $Stopped.Add([PSCustomObject]@{ pid = $targetPid; role = $entry.role; status = 'ALREADY_EXITED' }) | Out-Null
        continue
    }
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

if ($Json) {
    [PSCustomObject]@{ stopped = $Stopped } | ConvertTo-Json -Depth 4
} else {
    Write-Host 'MANTLE Hackathon Demo Shutdown Summary:' -ForegroundColor Cyan
    foreach ($item in $Stopped) {
        Write-Host ("  - {0} (PID {1}): {2}" -f $item.role, $item.pid, $item.status)
    }
}
