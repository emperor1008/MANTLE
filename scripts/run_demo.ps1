<#
.SYNOPSIS
Repeatable startup launcher for the isolated MANTLE demonstration environment.
#>
[CmdletBinding()]
param(
    [ValidateSet('live', 'deterministic')]
    [string]$Mode = 'live',

    [int]$ApiPort = 8000,

    [int]$WebPort = 3000,

    [string]$OllamaUrl = 'http://127.0.0.1:11434',

    [string]$OllamaModel = 'qwen2.5:3b',

    [int]$AITimeoutSeconds = 180,

    [switch]$ResetDemoData,

    [switch]$RebuildWeb,

    [switch]$KeepAlive,

    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$DemoEnvScript = Join-Path $ScriptDir 'demo_env.ps1'
$PreflightScript = Join-Path $ScriptDir 'preflight.ps1'
$DemoRoot = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/demo'))
$DemoDbPath = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'demo_mantle.db'))
$DemoLogsDir = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'logs'))
$PidsFile = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'demo_pids.json'))
$AuditLogPath = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'demo_audit.log'))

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

# 1. Initialize or explicitly reset isolated demo environment
if ($ResetDemoData) {
    & $DemoEnvScript -ResetDemoData | Out-Null
} else {
    & $DemoEnvScript | Out-Null
}

# 2. Run mandatory non-destructive preflight checks
$env:MANTLE_AI_PROVIDER = if ($Mode -eq 'live') { 'ollama' } else { 'none' }
$env:MANTLE_OLLAMA_URL = $OllamaUrl
$env:MANTLE_OLLAMA_MODEL = if ($Mode -eq 'live') { $OllamaModel } else { '' }
$env:MANTLE_AI_TIMEOUT_SECONDS = [string]$AITimeoutSeconds
$env:MANTLE_API_URL = "http://127.0.0.1:$ApiPort"

& $PreflightScript -Mode $Mode -OllamaUrl $OllamaUrl -OllamaModel $OllamaModel -ApiPort $ApiPort -WebPort $WebPort -AllowRunningMantle | Out-Host
if ($LASTEXITCODE -ne 0) {
    Write-Host ''
    Write-Host 'Manual fallback commands if starting services yourself:' -ForegroundColor Yellow
    Write-Host "  1) ollama serve   (ensure '$OllamaModel' is installed locally)"
    Write-Host "  2) Set-Location '$RepoRoot'; `$env:DB_PATH='$DemoDbPath'; python -m uvicorn apps.api.main:app --host 127.0.0.1 --port $ApiPort"
    Write-Host "  3) Set-Location '$RepoRoot\apps\web'; `$env:MANTLE_API_URL='http://127.0.0.1:$ApiPort'; npx next start -H 127.0.0.1 -p $WebPort"
    exit 1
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
        mode       = $Mode
        demo_db    = $DemoDbPath
        api_url    = "http://127.0.0.1:$ApiPort"
        web_url    = "http://127.0.0.1:$WebPort"
        processes  = $RecordedPids
    } | ConvertTo-Json -Depth 5 | Set-Content -Path $PidsFile -Encoding UTF8
}

$ApiStarted = $false
$WebStarted = $false

# 3. Start backend API only if not already running cleanly
if (Test-PortListening -Port $ApiPort) {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/health" -TimeoutSec 2
    if ($h.status -ne 'healthy') {
        throw "Port $ApiPort is occupied by non-MANTLE process."
    }
    Write-Host "Reusing already-running MANTLE API at http://127.0.0.1:$ApiPort" -ForegroundColor Yellow
} else {
    $env:DB_PATH = $DemoDbPath
    $apiOutLog = Join-Path $DemoLogsDir 'api.out.log'
    $apiErrLog = Join-Path $DemoLogsDir 'api.err.log'
    $apiProc = Start-Process -FilePath 'python' `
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

# 4. Build frontend if missing or requested, then start Next.js production server only if not running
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

if (Test-PortListening -Port $WebPort) {
    $w = Invoke-WebRequest -Uri "http://127.0.0.1:$WebPort/" -TimeoutSec 2 -UseBasicParsing
    if ($w.StatusCode -ne 200 -or $w.Content -notmatch 'MANTLE') {
        throw "Port $WebPort is occupied by a non-MANTLE web server."
    }
    Write-Host "Reusing already-running MANTLE Web UI at http://127.0.0.1:$WebPort" -ForegroundColor Yellow
} else {
    $webOutLog = Join-Path $DemoLogsDir 'web.out.log'
    $webErrLog = Join-Path $DemoLogsDir 'web.err.log'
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
Add-Content -Path $AuditLogPath -Value "$ts | DEMO_STARTED | mode=$Mode api=http://127.0.0.1:$ApiPort web=http://127.0.0.1:$WebPort db=$DemoDbPath" -Encoding UTF8

if ($Json) {
    [PSCustomObject]@{
        ready       = $true
        mode        = $Mode
        api_url     = "http://127.0.0.1:$ApiPort"
        web_url     = "http://127.0.0.1:$WebPort"
        demo_db     = $DemoDbPath
        api_started = $ApiStarted
        web_started = $WebStarted
        pids_file   = $PidsFile
    } | ConvertTo-Json -Depth 4
} else {
    Write-Host ''
    Write-Host 'MANTLE Demo Environment Ready' -ForegroundColor Green
    Write-Host "  UI URL     : http://127.0.0.1:$WebPort"
    Write-Host "  API URL    : http://127.0.0.1:$ApiPort"
    Write-Host "  Mode       : $Mode ($OllamaModel)"
    Write-Host "  Demo DB    : $DemoDbPath"
    Write-Host "  Logs Dir   : $DemoLogsDir"
    Write-Host "  Stop Demo  : .\scripts\stop_demo.ps1"
}

if ($KeepAlive) {
    Write-Host 'KeepAlive enabled; press Ctrl+C or run .\scripts\stop_demo.ps1 to exit.' -ForegroundColor DarkGray
    while ($true) {
        Start-Sleep -Seconds 2
        if (-not (Test-Path $PidsFile)) {
            break
        }
    }
}
