<#
.SYNOPSIS
Start pinned @truefoundry/trueforge@0.188.0 strictly on loopback (127.0.0.1) with isolated SQLite state and optional Ollama.
#>
[CmdletBinding()]
param(
    [int]$Port = 8790,
    [int]$OllamaPort = 11434,
    [switch]$ResetState,
    [switch]$SkipOllama,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$TfWorkspace = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/trueforge'))
$TfCli = [System.IO.Path]::GetFullPath((Join-Path $TfWorkspace 'node_modules/@truefoundry/trueforge/dist/cli.js'))
$TfRoot = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/trueforge'))
$TfLogs = [System.IO.Path]::GetFullPath((Join-Path $TfRoot 'logs'))
$TfDbPath = [System.IO.Path]::GetFullPath((Join-Path $TfRoot 'trueforge.db'))
$PidsFile = [System.IO.Path]::GetFullPath((Join-Path $TfRoot 'trueforge_pids.json'))
$TokenFile = [System.IO.Path]::GetFullPath((Join-Path $TfRoot 'trueforge_auth.json'))

if (-not (Test-Path $TfCli)) {
    throw "Pinned TrueForge CLI not found at '$TfCli'. Run 'npm install' in apps/trueforge first."
}

$nodeVerRaw = (& node -v).Trim()
$nodeMajor = [int](($nodeVerRaw.TrimStart('vV')).Split('.')[0])
if ($nodeMajor -lt 22) {
    throw "Node.js >= 22.14 required for TrueForge; found $nodeVerRaw."
}

function Test-PortListening {
    param([int]$CheckPort)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $CheckPort, $null, $null)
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

if (Test-Path $PidsFile) {
    & (Join-Path $ScriptDir 'stop_trueforge.ps1') | Out-Null
}

if ($ResetState -and (Test-Path $TfRoot)) {
    Get-ChildItem -Path $TfRoot -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

New-Item -ItemType Directory -Path $TfLogs -Force | Out-Null

$Tracked = New-Object System.Collections.Generic.List[object]

function Save-PidManifest {
    $items = @()
    foreach ($t in $Tracked) {
        $items += $t
    }
    $obj = New-Object PSObject -Property ([ordered]@{
        updated_at    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        trueforge_url = "http://127.0.0.1:$Port"
        ollama_url    = "http://127.0.0.1:$OllamaPort"
        sqlite_path   = $TfDbPath
        processes     = @($items)
    })
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($PidsFile, ($obj | ConvertTo-Json -Depth 5), $utf8NoBom)
}

$OllamaReady = $false
$OllamaStarted = $false
if (-not $SkipOllama) {
    if (Test-PortListening -CheckPort $OllamaPort) {
        $OllamaReady = $true
    } else {
        $ollamaBin = Get-Command ollama -ErrorAction SilentlyContinue
        if ($ollamaBin) {
            $env:OLLAMA_CONTEXT_LENGTH = '16384'
            $env:OLLAMA_KEEP_ALIVE = '15m'
            $olOut = Join-Path $TfLogs 'ollama.out.log'
            $olErr = Join-Path $TfLogs 'ollama.err.log'
            $olProc = Start-Process -FilePath $ollamaBin.Source `
                -ArgumentList @('serve') `
                -RedirectStandardOutput $olOut `
                -RedirectStandardError $olErr `
                -WindowStyle Hidden `
                -PassThru
            $Tracked.Add((New-Object PSObject -Property ([ordered]@{
                role         = 'ollama-daemon'
                pid          = $olProc.Id
                process_name = $olProc.ProcessName
                port         = $OllamaPort
            }))) | Out-Null
            Save-PidManifest
            for ($i = 0; $i -lt 30; $i++) {
                Start-Sleep -Milliseconds 400
                if ($olProc.HasExited) { break }
                try {
                    $tags = Invoke-RestMethod -Uri "http://127.0.0.1:$OllamaPort/api/tags" -TimeoutSec 2
                    if ($null -ne $tags) {
                        $OllamaReady = $true
                        $OllamaStarted = $true
                        break
                    }
                } catch { }
            }
        }
    }
}

if (Test-PortListening -CheckPort $Port) {
    throw "Port $Port is already bound on 127.0.0.1. Run .\scripts\stop_trueforge.ps1 or specify -Port."
}

$ApiKey = (& python -c "import secrets; print(secrets.token_hex(24))").Trim()
$authCfg = New-Object PSObject -Property ([ordered]@{
    base_url = "http://127.0.0.1:$Port"
    api_key  = $ApiKey
    version  = "0.188.0"
})
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($TokenFile, ($authCfg | ConvertTo-Json -Depth 3), $utf8NoBom)

# Isolate TrueForge strictly to loopback + isolated SQLite DB + loopback outbound whitelist
$env:HOST = '127.0.0.1'
$env:PORT = "$Port"
$env:SERVER_URL = "http://127.0.0.1:$Port"
$env:STANDALONE = 'true'
$env:SQLITE_PATH = $TfDbPath
$env:APP_DATA_DIR_SUFFIX = 'mantle-local'
$env:TRUEFORGE_API_KEY = $ApiKey
$env:TRUEFOUNDRY_MEMORY_ENABLED = 'false'
$env:NETWORK_POLICY_ENABLED = 'true'
$env:OUTBOUND_URL_ALLOWED_HOSTS = '["127.0.0.1","localhost"]'
$env:MODEL_HTTP_CONNECT_TIMEOUT_MS = '15000'
$env:MODEL_HTTP_HEADERS_TIMEOUT_MS = '180000'
$env:MODEL_HTTP_BODY_TIMEOUT_MS = '180000'
$env:MCP_HTTP_CONNECT_TIMEOUT_MS = '10000'
$env:MCP_HTTP_HEADERS_TIMEOUT_MS = '60000'
$env:MCP_HTTP_BODY_TIMEOUT_MS = '60000'
$env:ACCESS_LOGS = 'true'
$env:LOG_LEVEL = 'info'

$tfOut = Join-Path $TfLogs 'trueforge.out.log'
$tfErr = Join-Path $TfLogs 'trueforge.err.log'
$tfProc = Start-Process -FilePath 'node' `
    -ArgumentList @($TfCli, '--port', "$Port") `
    -WorkingDirectory $TfWorkspace `
    -RedirectStandardOutput $tfOut `
    -RedirectStandardError $tfErr `
    -WindowStyle Hidden `
    -PassThru

$Tracked.Add((New-Object PSObject -Property ([ordered]@{
    role         = 'trueforge-server'
    pid          = $tfProc.Id
    process_name = $tfProc.ProcessName
    port         = $Port
}))) | Out-Null
Save-PidManifest

$TfUrl = "http://127.0.0.1:$Port"
$CapReady = $false
for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 400
    if ($tfProc.HasExited) {
        throw "TrueForge server exited early (code $($tfProc.ExitCode)). Inspect $tfErr"
    }
    try {
        $resp = Invoke-WebRequest -Uri "$TfUrl/api/v1/capabilities" `
            -Headers @{ Authorization = "Bearer $ApiKey" } `
            -TimeoutSec 2 -UseBasicParsing
        if ($resp.StatusCode -eq 200) {
            $CapReady = $true
            break
        }
    } catch { }
}
if (-not $CapReady) {
    & (Join-Path $ScriptDir 'stop_trueforge.ps1') | Out-Null
    throw "TrueForge server failed readiness probe at $TfUrl/api/v1/capabilities. Inspect $tfErr"
}

$summary = New-Object PSObject -Property ([ordered]@{
    ready          = $true
    trueforge_url  = $TfUrl
    version        = '0.188.0'
    node_version   = $nodeVerRaw
    sqlite_path    = $TfDbPath
    ollama_url     = "http://127.0.0.1:$OllamaPort"
    ollama_ready   = $OllamaReady
    ollama_started = $OllamaStarted
    pids_file      = $PidsFile
    auth_file      = $TokenFile
})

if ($Json) {
    $summary | ConvertTo-Json -Depth 4
} else {
    Write-Output "MANTLE TrueForge Runtime Ready ($TfUrl, v0.188.0, Node $nodeVerRaw)"
    Write-Output "  SQLite DB    : $TfDbPath"
    Write-Output "  Ollama Ready : $OllamaReady (http://127.0.0.1:$OllamaPort)"
    Write-Output "  Stop Command : .\scripts\stop_trueforge.ps1"
}
