<#
.SYNOPSIS
Non-destructive release candidate preflight checker for MANTLE.
#>
[CmdletBinding()]
param(
    [ValidateSet('check', 'deterministic', 'live')]
    [string]$Mode = 'check',

    [string]$OllamaUrl = $(if ($env:MANTLE_OLLAMA_URL) { $env:MANTLE_OLLAMA_URL } else { 'http://127.0.0.1:11434' }),

    [string]$OllamaModel = $(if ($env:MANTLE_OLLAMA_MODEL) { $env:MANTLE_OLLAMA_MODEL } else { 'qwen2.5:3b' }),

    [int]$ApiPort = 8000,

    [int]$WebPort = 3000,

    [switch]$AllowRunningMantle,

    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path

$Results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param(
        [string]$Name,
        [ValidateSet('PASS', 'WARN', 'FAIL')]
        [string]$Status,
        [string]$Detail,
        [bool]$Required = $true
    )
    $Results.Add([PSCustomObject]@{
        name     = $Name
        status   = $Status
        required = $Required
        detail   = $Detail
    }) | Out-Null
}

function Test-TcpPortOpen {
    param([string]$HostAddr, [int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostAddr, $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(400, $false)
        if ($connected -and $client.Connected) {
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

# 1. Required directories & configuration/documentation files
$RequiredPaths = @(
    'apps/api/main.py',
    'apps/api/db.py',
    'apps/api/schema.sql',
    'apps/web/package.json',
    'apps/web/pages/api/[...path].ts',
    'docs/ARCHITECTURE.md',
    'docs/UI_UX_DESIGN_SYSTEM.md',
    'requirements.txt',
    '.env.example',
    'README.md'
)
$MissingPaths = @($RequiredPaths | Where-Object { -not (Test-Path -LiteralPath (Join-Path $RepoRoot $_)) })
if ($MissingPaths.Count -eq 0) {
    Add-Check -Name 'Repository Structure & Docs' -Status 'PASS' -Detail 'All required API, frontend, config, and documentation files present.'
} else {
    Add-Check -Name 'Repository Structure & Docs' -Status 'FAIL' -Detail ("Missing files: " + ($MissingPaths -join ', '))
}

# 2. Python version
$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    Add-Check -Name 'Python Runtime' -Status 'FAIL' -Detail 'python executable not found on PATH. Install Python 3.11+.'
} else {
    $pyVer = (& python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')") 2>&1
    $pyOk = (& python -c "import sys; print('OK' if sys.version_info >= (3, 11) else 'OLD')") 2>&1
    if ($pyOk -eq 'OK') {
        Add-Check -Name 'Python Runtime' -Status 'PASS' -Detail "Python $pyVer detected."
    } else {
        Add-Check -Name 'Python Runtime' -Status 'FAIL' -Detail "Python $pyVer detected; Python 3.11+ is required."
    }
}

# 3. Required Python packages
if ($PythonCmd) {
    $pkgScript = @"
import importlib
required = ['fastapi', 'uvicorn', 'pydantic', 'httpx', 'mcp', 'pytest', 'mypy']
missing = []
for name in required:
    try:
        importlib.import_module(name)
    except Exception:
        missing.append(name)
print(','.join(missing))
"@
    $missingPkgsRaw = (& python -c $pkgScript) 2>&1
    $missingPkgs = ($missingPkgsRaw | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($missingPkgs)) {
        Add-Check -Name 'Python Dependencies' -Status 'PASS' -Detail 'fastapi, uvicorn, pydantic, httpx, mcp, pytest, and mypy installed.'
    } else {
        Add-Check -Name 'Python Dependencies' -Status 'FAIL' -Detail "Missing Python packages: $missingPkgs. Install with: pip install -r requirements.txt"
    }
}

# 4. Node.js, npm & pinned third-party MCP package dependencies
$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NodeCmd -or -not $NpmCmd) {
    Add-Check -Name 'Node.js & npm' -Status 'FAIL' -Detail 'node or npm not found on PATH. Install Node.js 24+.'
} else {
    $nodeVer = ((& node -v) 2>&1 | Out-String).Trim()
    $nodeMajor = 0
    if ($nodeVer -match '^v?(\d+)') { $nodeMajor = [int]$Matches[1] }
    $nodeModules = Join-Path $RepoRoot 'apps/web/node_modules'
    if ($nodeMajor -ge 24 -and (Test-Path $nodeModules)) {
        Add-Check -Name 'Node.js & npm' -Status 'PASS' -Detail "Node $nodeVer (>=24 required for third-party MCP) and apps/web/node_modules present."
    } elseif ($nodeMajor -lt 24) {
        Add-Check -Name 'Node.js & npm' -Status 'FAIL' -Detail "Node $nodeVer detected; Node >= 24 is required for @modelcontextprotocol/server-filesystem@2.4.1."
    } else {
        Add-Check -Name 'Node.js & npm' -Status 'FAIL' -Detail "Node $nodeVer detected, but apps/web/node_modules is missing. Run 'npm install' inside apps/web."
    }
}

# 5. Frontend production build readiness (advisory if not yet built)
$BuildIdPath = Join-Path $RepoRoot 'apps/web/.next/BUILD_ID'
if (Test-Path $BuildIdPath) {
    $buildId = (Get-Content -Path $BuildIdPath -TotalCount 1).Trim()
    Add-Check -Name 'Frontend Production Build' -Status 'PASS' -Required $false -Detail "Next.js build ready (BUILD_ID=$buildId)."
} else {
    Add-Check -Name 'Frontend Production Build' -Status 'WARN' -Required $false -Detail "apps/web/.next/BUILD_ID not found. Run 'npm run build' in apps/web before production start."
}

# 6. Safe Environment Variables Check (never print secret values)
$ProviderVal = if ($env:MANTLE_AI_PROVIDER) { $env:MANTLE_AI_PROVIDER.Trim().ToLower() } else { 'none (default)' }
$TimeoutVal = if ($env:MANTLE_AI_TIMEOUT_SECONDS) { $env:MANTLE_AI_TIMEOUT_SECONDS } else { '60 (default)' }
$ApiUrlVal = if ($env:MANTLE_API_URL) { $env:MANTLE_API_URL } else { "http://127.0.0.1:$ApiPort (default)" }
if ($Mode -eq 'live' -and $ProviderVal -eq 'none') {
    Add-Check -Name 'Environment Config' -Status 'WARN' -Required $false -Detail "MANTLE_AI_PROVIDER=none; set MANTLE_AI_PROVIDER=ollama and MANTLE_OLLAMA_MODEL=$OllamaModel for live mode (proxy target: $ApiUrlVal, timeout=$TimeoutVal)."
} else {
    Add-Check -Name 'Environment Config' -Status 'PASS' -Required $false -Detail "AI provider=$ProviderVal, proxy target=$ApiUrlVal, timeout=$TimeoutVal (secrets intentionally omitted)."
}

# 7. SQLite initialization check using an isolated temp DB (never mutates user DB)
if ($PythonCmd) {
    $TempDbDir = Join-Path $RepoRoot ("apps/data/.preflight_tmp_" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $TempDbDir -Force | Out-Null
    $TempDbFile = Join-Path $TempDbDir 'preflight.db'
    $prevDbPath = $env:DB_PATH
    try {
        $env:DB_PATH = $TempDbFile
        Push-Location $RepoRoot
        $dbOut = (& python -c "from apps.api import db; db.init_db(); from apps.api.security_knowledge.repository import SecurityKnowledgeRepository; print(len(SecurityKnowledgeRepository().list_entries()))") 2>&1
        $kbText = ($dbOut | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $kbText -match '^\d+$' -and [int]$kbText -ge 17) {
            Add-Check -Name 'SQLite Schema & Migrations' -Status 'PASS' -Detail "Clean temp SQLite initialized cleanly ($kbText security knowledge entries seeded)."
        } else {
            Add-Check -Name 'SQLite Schema & Migrations' -Status 'FAIL' -Detail "SQLite init check failed: $kbText"
        }
    } catch {
        Add-Check -Name 'SQLite Schema & Migrations' -Status 'FAIL' -Detail "SQLite init exception: $($_.Exception.Message)"
    } finally {
        Pop-Location
        if ($null -eq $prevDbPath) { Remove-Item Env:DB_PATH -ErrorAction SilentlyContinue } else { $env:DB_PATH = $prevDbPath }
        Remove-Item -LiteralPath $TempDbDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 8. Local MCP STDIO fixture + pinned third-party server availability
if ($PythonCmd) {
    Push-Location $RepoRoot
    try {
        $mcpScript = @'
from apps.api.mcp_integration.registry import ALLOWED_MCP_SERVERS, inspect_external_server_readiness, resolve_allowed_server
from apps.api.mcp_test_server.server import TOOLS
ext = inspect_external_server_readiness(resolve_allowed_server('official-filesystem-2.4.1'))
ready_int = 1 if ext.get('ready') else 0
err_txt = ext.get('error') or 'ok'
print(str(len(ALLOWED_MCP_SERVERS)) + ':' + str(len(TOOLS)) + ':' + str(ready_int) + ':' + str(err_txt))
'@
        $mcpCheck = ($mcpScript | & python -) 2>&1
        $mcpText = ($mcpCheck | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $mcpText -match '^(\d+):(\d+):([01]):(.*)$') {
            $srvCount = $Matches[1]
            $toolCount = $Matches[2]
            $extReady = $Matches[3]
            $extErr = $Matches[4]
            if ($extReady -eq '1') {
                Add-Check -Name 'Local MCP Test Fixtures' -Status 'PASS' -Detail "Allowlisted MCP servers: $srvCount (incl. pinned official-filesystem-2.4.1 ready); internal tools: $toolCount."
            } else {
                Add-Check -Name 'Local MCP Test Fixtures' -Status 'FAIL' -Detail "Internal fixtures ok, but third-party official-filesystem-2.4.1 not ready: $extErr"
            }
        } else {
            Add-Check -Name 'Local MCP Test Fixtures' -Status 'FAIL' -Detail "Unable to import local MCP fixture modules: $mcpText"
        }
    } finally {
        Pop-Location
    }
}

# 9. Port conflict & Backend health checks
$apiListening = Test-TcpPortOpen -HostAddr '127.0.0.1' -Port $ApiPort
if ($apiListening) {
    try {
        $healthResp = Invoke-RestMethod -Uri "http://127.0.0.1:$ApiPort/health" -TimeoutSec 2
        if ($healthResp.status -eq 'healthy') {
            if ($AllowRunningMantle) {
                Add-Check -Name "Backend Health (127.0.0.1:$ApiPort)" -Status 'PASS' -Required $false -Detail 'MANTLE FastAPI /health returned healthy.'
            } else {
                Add-Check -Name "Port $ApiPort Status" -Status 'WARN' -Required $false -Detail "MANTLE API is already running cleanly on 127.0.0.1:$ApiPort."
            }
        } else {
            Add-Check -Name "Port $ApiPort Conflict" -Status 'FAIL' -Detail "Port $ApiPort is occupied and did not return MANTLE healthy status."
        }
    } catch {
        Add-Check -Name "Port $ApiPort Conflict" -Status 'FAIL' -Detail "Port $ApiPort is already bound by an unrelated service. Stop it or select another -ApiPort."
    }
} else {
    Add-Check -Name "Backend Health (127.0.0.1:$ApiPort)" -Status 'WARN' -Required $false -Detail "Port $ApiPort is free; MANTLE backend is not currently running."
}

$webListening = Test-TcpPortOpen -HostAddr '127.0.0.1' -Port $WebPort
if ($webListening) {
    try {
        $webResp = Invoke-WebRequest -Uri "http://127.0.0.1:$WebPort/" -TimeoutSec 2 -UseBasicParsing
        if ($webResp.StatusCode -eq 200 -and $webResp.Content -match 'MANTLE') {
            if ($AllowRunningMantle) {
                Add-Check -Name "Frontend Health (127.0.0.1:$WebPort)" -Status 'PASS' -Required $false -Detail 'MANTLE Next.js frontend responded HTTP 200.'
            } else {
                Add-Check -Name "Port $WebPort Status" -Status 'WARN' -Required $false -Detail "MANTLE Next.js UI is already running cleanly on 127.0.0.1:$WebPort."
            }
        } else {
            Add-Check -Name "Port $WebPort Conflict" -Status 'FAIL' -Detail "Port $WebPort is occupied by a non-MANTLE web server."
        }
    } catch {
        Add-Check -Name "Port $WebPort Conflict" -Status 'FAIL' -Detail "Port $WebPort is already in use by another process. Stop it or pass -WebPort."
    }
} else {
    Add-Check -Name "Frontend Health (127.0.0.1:$WebPort)" -Status 'WARN' -Required $false -Detail "Port $WebPort is free; Next.js frontend is not currently running."
}

# 10. Ollama service & qwen2.5:3b model check (HTTP-only check; never auto-pulls or launches GUI)
$OllamaNormalized = $OllamaUrl.TrimEnd('/')
$OllamaTagsOk = $false
$ModelPresent = $false
$AvailableModels = @()
try {
    $tags = Invoke-RestMethod -Uri "$OllamaNormalized/api/tags" -TimeoutSec 3
    $OllamaTagsOk = $true
    if ($tags -and $tags.models) {
        $AvailableModels = @($tags.models | ForEach-Object { [string]$_.name })
        $ModelPresent = ($AvailableModels -contains $OllamaModel) -or (($OllamaModel -notmatch ':') -and ($AvailableModels -contains "${OllamaModel}:latest"))
    }
} catch {
    $OllamaTagsOk = $false
}

if ($OllamaTagsOk -and $ModelPresent) {
    Add-Check -Name "Ollama & Model ($OllamaModel)" -Status 'PASS' -Required ($Mode -eq 'live') -Detail "Ollama reachable at $OllamaNormalized and model '$OllamaModel' is installed locally."
} elseif ($OllamaTagsOk -and -not $ModelPresent) {
    $statusVal = if ($Mode -eq 'live') { 'FAIL' } else { 'WARN' }
    Add-Check -Name "Ollama & Model ($OllamaModel)" -Status $statusVal -Required ($Mode -eq 'live') -Detail "Ollama is running, but '$OllamaModel' is not installed (installed: $($AvailableModels -join ', ')). Run manually: ollama pull $OllamaModel"
} else {
    $statusVal = if ($Mode -eq 'live') { 'FAIL' } else { 'WARN' }
    Add-Check -Name "Ollama & Model ($OllamaModel)" -Status $statusVal -Required ($Mode -eq 'live') -Detail "Ollama is not reachable at $OllamaNormalized. Start manually with 'ollama serve' (or run in deterministic mode: -Mode deterministic)."
}

$FailCount = @($Results | Where-Object { $_.status -eq 'FAIL' }).Count
$WarnCount = @($Results | Where-Object { $_.status -eq 'WARN' }).Count
$PassCount = @($Results | Where-Object { $_.status -eq 'PASS' }).Count

if ($Json) {
    [PSCustomObject]@{
        mode       = $Mode
        repo_root  = $RepoRoot
        pass_count = $PassCount
        warn_count = $WarnCount
        fail_count = $FailCount
        ready      = ($FailCount -eq 0)
        checks     = $Results
    } | ConvertTo-Json -Depth 5
} else {
    Write-Host "MANTLE Preflight ($Mode mode) - $RepoRoot" -ForegroundColor Cyan
    foreach ($item in $Results) {
        $color = switch ($item.status) {
            'PASS' { 'Green' }
            'WARN' { 'Yellow' }
            'FAIL' { 'Red' }
        }
        Write-Host ("[{0,-4}] {1}: {2}" -f $item.status, $item.name, $item.detail) -ForegroundColor $color
    }
    Write-Host ("Summary: {0} PASS, {1} WARN, {2} FAIL" -f $PassCount, $WarnCount, $FailCount)
}

if ($FailCount -gt 0) {
    exit 1
}
exit 0
