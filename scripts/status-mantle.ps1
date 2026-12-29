<#
.SYNOPSIS
Read-only status of the MANTLE application started by scripts/start-mantle.ps1.
Reports API/frontend/DB/PostgreSQL/AI-provider/logs without printing secrets.
#>
[CmdletBinding()]
param(
    [int]$ApiPort = 8000,
    [int]$WebPort = 3000,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$RealDbPath = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/mantle.db'))
$RuntimeDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/mantle_runtime'))
$PidsFile = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'mantle_pids.json'))
$LogsDir = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'logs'))

function Test-PortListening {
    param([int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(400, $false)
        if ($ok -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Dispose()
    }
}

# Tracked launcher processes (live or exited).
$Tracked = @()
if (Test-Path $PidsFile) {
    $manifest = Get-Content -Path $PidsFile -Raw | ConvertFrom-Json
    foreach ($entry in @($manifest.processes)) {
        $proc = Get-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue
        $state = if ($null -eq $proc) { 'EXITED' } elseif ($proc.ProcessName -eq [string]$entry.process_name) { 'RUNNING' } else { 'PID_REUSED (not the tracked process)' }
        $Tracked += [PSCustomObject]@{ role = $entry.role; pid = $entry.pid; state = $state }
    }
} else {
    $Tracked = [PSCustomObject]@{ role = ''; pid = 0; state = 'NO_MANIFEST' }
}

# API liveness + readiness components (no secrets in the summary).
$ApiUp = $false
$Ops = $null
if (Test-PortListening -Port $ApiPort) {
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/health" -TimeoutSec 2
        $ApiUp = ($h.status -eq 'healthy')
    } catch { $ApiUp = $false }
    if ($ApiUp) {
        try { $Ops = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/api/health/operations" -TimeoutSec 4 } catch { $Ops = $null }
    }
}
$OpsChecks = @()
if ($null -ne $Ops) {
    foreach ($c in @($Ops.checks)) {
        $OpsChecks += [PSCustomObject]@{ name = $c.name; status = $c.status }
    }
}

$WebUp = $false
if (Test-PortListening -Port $WebPort) {
    try {
        $w = Invoke-WebRequest -Uri "http://127.0.0.1:$WebPort/" -TimeoutSec 2 -UseBasicParsing
        $WebUp = ($w.StatusCode -eq 200)
    } catch { $WebUp = $false }
}

$DbFile = Get-Item $RealDbPath -ErrorAction SilentlyContinue
$PostgresUp = Test-PortListening -Port 5432
$OllamaUp = Test-PortListening -Port 11434

$Status = [PSCustomObject]@{
    generated_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    api          = [PSCustomObject]@{ url = "http://127.0.0.1:$ApiPort"; up = $ApiUp; overall_status = if ($Ops) { $Ops.overall_status } else { 'UNAVAILABLE' } }
    web          = [PSCustomObject]@{ url = "http://127.0.0.1:$WebPort"; up = $WebUp }
    database     = [PSCustomObject]@{ path = $RealDbPath; exists = [bool]$DbFile; size_bytes = if ($DbFile) { $DbFile.Length } else { 0 } }
    postgres     = [PSCustomObject]@{ local_5432_listening = $PostgresUp }
    ollama       = [PSCustomObject]@{ local_11434_listening = $OllamaUp }
    readiness    = $OpsChecks
    tracked      = $Tracked
    logs_dir     = $LogsDir
}

if ($Json) {
    $Status | ConvertTo-Json -Depth 5
} else {
    Write-Host 'MANTLE Application Status' -ForegroundColor Cyan
    Write-Host ("  API   : http://127.0.0.1:{0}  ({1})" -f $ApiPort, $(if ($Status.api.up) { 'UP' } else { 'DOWN' }))
    if ($Ops) { Write-Host ("  Ready : overall_status={0}" -f $Status.api.overall_status) }
    Write-Host ("  Web   : http://127.0.0.1:{0}  ({1})" -f $WebPort, $(if ($WebUp) { 'UP' } else { 'DOWN' }))
    Write-Host ("  DB    : {0}  ({1})" -f $RealDbPath, $(if ($DbFile) { "$($DbFile.Length) bytes" } else { 'MISSING' }))
    Write-Host ("  PG    : 127.0.0.1:5432 {0}" -f $(if ($PostgresUp) { 'LISTENING' } else { 'not listening' }))
    Write-Host ("  AI    : Ollama 127.0.0.1:11434 {0}" -f $(if ($OllamaUp) { 'LISTENING' } else { 'not listening' }))
    foreach ($t in @($Tracked)) {
        if ($t.role) { Write-Host ("  Proc  : {0} (PID {1}) {2}" -f $t.role, $t.pid, $t.state) }
    }
    if ($OpsChecks.Count -gt 0) {
        Write-Host '  Components:' -ForegroundColor DarkGray
        foreach ($c in $OpsChecks) { Write-Host ("    - {0}: {1}" -f $c.name, $c.status) }
    }
    Write-Host ("  Logs  : {0}" -f $LogsDir)
}
