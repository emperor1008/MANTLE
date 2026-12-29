<#
.SYNOPSIS
Starts the REAL MANTLE application (FastAPI + Next.js) on apps/data/mantle.db.
Tracks the PIDs it launches so stop-mantle.ps1 can stop exactly those and only
those. Never selects the demo database.
#>
[CmdletBinding()]
param(
    [int]$ApiPort = 8000,

    [int]$WebPort = 3000,

    [switch]$RebuildWeb,

    [switch]$KeepAlive,

    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path

# Real application database (NOT the demo DB).
$RealDbPath = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/mantle.db'))
$DemoDbPath = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/demo/demo_mantle.db'))
if ($RealDbPath.Equals($DemoDbPath, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "SAFETY REJECTION: refusing to start against the demo database."
}

# Pin the project venv Python 3.11 (PATH python may be a newer, incompatible version).
$VenvPython = [System.IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'MANTLE\venv-py311\Scripts\python.exe'))
if (-not (Test-Path $VenvPython)) {
    throw "Python venv not found at '$VenvPython'. Restore the MANTLE Python 3.11 venv first."
}

$RuntimeDir = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/mantle_runtime'))
$LogsDir = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'logs'))
$PidsFile = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'mantle_pids.json'))
$AuditLogPath = [System.IO.Path]::GetFullPath((Join-Path $RuntimeDir 'mantle_audit.log'))
New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null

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

$RecordedPids = New-Object System.Collections.Generic.List[object]
if (Test-Path $PidsFile) {
    try {
        $existingRaw = Get-Content -Path $PidsFile -Raw | ConvertFrom-Json
        foreach ($entry in @($existingRaw.processes)) {
            $RecordedPids.Add($entry) | Out-Null
        }
    } catch { }
}

function Save-PidManifest {
    [PSCustomObject]@{
        updated_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        db         = $RealDbPath
        api_url    = "http://127.0.0.1:$ApiPort"
        web_url    = "http://127.0.0.1:$WebPort"
        processes  = $RecordedPids
    } | ConvertTo-Json -Depth 5 | Set-Content -Path $PidsFile -Encoding UTF8
}

$ApiStarted = $false
$WebStarted = $false

# 1. Start the real backend only if not already running as MANTLE on the port.
if (Test-PortListening -Port $ApiPort) {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/health" -TimeoutSec 2
    if ($h.status -ne 'healthy') {
        throw "Port $ApiPort is occupied by a non-MANTLE process. Do not start a second instance."
    }
    Write-Host "Reusing already-running MANTLE API at http://127.0.0.1:$ApiPort" -ForegroundColor Yellow
} else {
    $env:DB_PATH = $RealDbPath
    $env:MANTLE_DATABASE_PATH = $RealDbPath
    $apiOutLog = Join-Path $LogsDir 'api.out.log'
    $apiErrLog = Join-Path $LogsDir 'api.err.log'
    $apiProc = Start-Process -FilePath $VenvPython `
        -ArgumentList @('-m', 'uvicorn', 'apps.api.main:app', '--host', '127.0.0.1', '--port', "$ApiPort") `
        -WorkingDirectory $RepoRoot `
        -RedirectStandardOutput $apiOutLog `
        -RedirectStandardError $apiErrLog `
        -WindowStyle Hidden `
        -PassThru

    $apiReady = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ($apiProc.HasExited) {
            throw "MANTLE API exited early with code $($apiProc.ExitCode). Inspect '$apiErrLog'."
        }
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/health" -TimeoutSec 2
            if ($h.status -eq 'healthy') {
                $apiReady = $true
                break
            }
        } catch { }
    }
    if (-not $apiReady) {
        Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
        throw "MANTLE API failed readiness check within 20s. Inspect '$apiErrLog'."
    }
    $ApiStarted = $true
    $RecordedPids.Add([PSCustomObject]@{
        role         = 'api'
        pid          = $apiProc.Id
        process_name = $apiProc.ProcessName
        port         = $ApiPort
        out_log      = $apiOutLog
        err_log      = $apiErrLog
    }) | Out-Null
    Save-PidManifest
}

# 2. Build the frontend if the production bundle is missing or a rebuild is forced.
$WebDir = Join-Path $RepoRoot 'apps/web'
$BuildIdPath = Join-Path $WebDir '.next/BUILD_ID'
if ($RebuildWeb -or -not (Test-Path $BuildIdPath)) {
    Write-Host 'Building Next.js production bundle in apps/web...' -ForegroundColor Cyan
    Push-Location $WebDir
    try {
        & npm run build
        if ($LASTEXITCODE -ne 0) {
            throw 'npm run build failed.'
        }
    } finally {
        Pop-Location
    }
}

# 3. Start the Next.js production server only if not already running.
if (Test-PortListening -Port $WebPort) {
    $w = Invoke-WebRequest -Uri "http://127.0.0.1:$WebPort/" -TimeoutSec 2 -UseBasicParsing
    if ($w.StatusCode -ne 200 -or $w.Content -notmatch 'MANTLE') {
        throw "Port $WebPort is occupied by a non-MANTLE web server. Do not start a second instance."
    }
    Write-Host "Reusing already-running MANTLE Web UI at http://127.0.0.1:$WebPort" -ForegroundColor Yellow
} else {
    $webOutLog = Join-Path $LogsDir 'web.out.log'
    $webErrLog = Join-Path $LogsDir 'web.err.log'
    $env:MANTLE_API_URL = "http://127.0.0.1:$ApiPort"
    $nextCli = Join-Path $WebDir 'node_modules/next/dist/bin/next'
    $webProc = Start-Process -FilePath 'node' `
        -ArgumentList @($nextCli, 'start', '-H', '127.0.0.1', '-p', "$WebPort") `
        -WorkingDirectory $WebDir `
        -RedirectStandardOutput $webOutLog `
        -RedirectStandardError $webErrLog `
        -WindowStyle Hidden `
        -PassThru

    $webReady = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ($webProc.HasExited) {
            throw "Next.js frontend exited early with code $($webProc.ExitCode). Inspect '$webErrLog'."
        }
        try {
            $w = Invoke-WebRequest -Uri "http://127.0.0.1:$WebPort/" -TimeoutSec 2 -UseBasicParsing
            if ($w.StatusCode -eq 200) {
                $webReady = $true
                break
            }
        } catch { }
    }
    if (-not $webReady) {
        Stop-Process -Id $webProc.Id -Force -ErrorAction SilentlyContinue
        throw "Next.js frontend failed readiness check within 20s. Inspect '$webErrLog'."
    }
    $WebStarted = $true
    $RecordedPids.Add([PSCustomObject]@{
        role         = 'web'
        pid          = $webProc.Id
        process_name = $webProc.ProcessName
        port         = $WebPort
        out_log      = $webOutLog
        err_log      = $webErrLog
    }) | Out-Null
    Save-PidManifest
}

$ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
Add-Content -Path $AuditLogPath -Value "$ts | MANTLE_STARTED | api=http://127.0.0.1:$ApiPort web=http://127.0.0.1:$WebPort db=$RealDbPath" -Encoding UTF8

if ($Json) {
    [PSCustomObject]@{
        ready       = $true
        db          = $RealDbPath
        api_url     = "http://127.0.0.1:$ApiPort"
        web_url     = "http://127.0.0.1:$WebPort"
        api_started = $ApiStarted
        web_started = $WebStarted
        pids_file   = $PidsFile
    } | ConvertTo-Json -Depth 4
} else {
    Write-Host ''
    Write-Host 'MANTLE Application Ready (real database)' -ForegroundColor Green
    Write-Host "  UI URL : http://127.0.0.1:$WebPort"
    Write-Host "  API URL: http://127.0.0.1:$ApiPort"
    Write-Host "  Docs   : http://127.0.0.1:$ApiPort/docs"
    Write-Host "  DB     : $RealDbPath"
    Write-Host "  Logs   : $LogsDir"
    Write-Host "  Stop   : .\scripts\stop-mantle.ps1"
}

if ($KeepAlive) {
    Write-Host 'KeepAlive enabled; press Ctrl+C or run .\scripts\stop-mantle.ps1 to exit.' -ForegroundColor DarkGray
    while ($true) {
        Start-Sleep -Seconds 2
        if (-not (Test-Path $PidsFile)) {
            break
        }
    }
}
