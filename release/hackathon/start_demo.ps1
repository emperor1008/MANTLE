<#
.SYNOPSIS
Clean, reproducible startup launcher for the MANTLE Day 4 Hackathon demonstration environment.
Starts only MANTLE's required local services on 127.0.0.1 using isolated demo data under
apps/data/demo/hackathon/ and tracks only the PIDs launched by this script.
#>
[CmdletBinding()]
param(
    [int]$RpcPort = 8545,
    [int]$VerifierPort = 8555,
    [int]$AttestorPort = 8556,
    [int]$ApiPort = 8000,
    [int]$WebPort = 3000,
    [switch]$ResetDemoData,
    [switch]$RebuildWeb,
    [switch]$AuthRequired,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '../..')).Path
$ChainDir = Join-Path $RepoRoot 'apps/chain'
$WebDir = Join-Path $RepoRoot 'apps/web'

$DemoRoot = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/demo/hackathon'))
$KeysDir = Join-Path $DemoRoot 'web3_keys'
$LogsDir = Join-Path $DemoRoot 'logs'
$PidsFile = Join-Path $DemoRoot 'hackathon_pids.json'
$DemoDbPath = Join-Path $DemoRoot 'hackathon_mantle.db'

if ($ResetDemoData -and (Test-Path $DemoRoot)) {
    if (Test-Path $PidsFile) {
        & (Join-Path $ScriptDir 'stop_demo.ps1') | Out-Null
    }
    Remove-Item -Path $DemoRoot -Recurse -Force -ErrorAction SilentlyContinue
}

New-Item -ItemType Directory -Path $DemoRoot -Force | Out-Null
New-Item -ItemType Directory -Path $KeysDir -Force | Out-Null
New-Item -ItemType Directory -Path $LogsDir -Force | Out-Null

function Test-PortInUse {
    param([int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(350, $false)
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

# Refuse to run if any required loopback port is already occupied (avoid killing unrelated processes).
$portChecks = @(
    @{ Name = 'Hardhat Local EVM'; Port = $RpcPort },
    @{ Name = 'Chain Verifier Service'; Port = $VerifierPort },
    @{ Name = 'Attestation Writer Service'; Port = $AttestorPort },
    @{ Name = 'FastAPI Backend'; Port = $ApiPort },
    @{ Name = 'Next.js Frontend'; Port = $WebPort }
)
foreach ($chk in $portChecks) {
    if (Test-PortInUse -Port $chk.Port) {
        throw "Port $($chk.Port) required for $($chk.Name) is already in use. Stop existing services or pass an alternate port."
    }
}

$RecordedPids = New-Object System.Collections.Generic.List[object]

function Save-PidManifest {
    $procArray = @()
    foreach ($item in $RecordedPids) {
        $procArray += $item
    }
    $manifest = New-Object PSObject -Property ([ordered]@{
        started_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        demo_db    = $DemoDbPath
        processes  = $procArray
    })
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -Path $PidsFile -Encoding UTF8
}

function Register-TrackedProcess {
    param(
        [string]$Role,
        [System.Diagnostics.Process]$Process,
        [int]$Port,
        [string]$OutLog,
        [string]$ErrLog
    )
    $entry = New-Object PSObject -Property ([ordered]@{
        role         = $Role
        pid          = [int]$Process.Id
        process_name = [string]$Process.ProcessName
        port         = [int]$Port
        out_log      = $OutLog
        err_log      = $ErrLog
    })
    $RecordedPids.Add($entry) | Out-Null
    Save-PidManifest
}

function Cleanup-OnFailure {
    if (Test-Path $PidsFile) {
        try {
            & (Join-Path $ScriptDir 'stop_demo.ps1') | Out-Null
        } catch { }
    }
}

function Wait-HttpOk {
    param(
        [string]$Url,
        [System.Diagnostics.Process]$Process,
        [string]$Label,
        [string]$ErrLog,
        [int]$MaxAttempts = 50
    )
    for ($i = 0; $i -lt $MaxAttempts; $i++) {
        Start-Sleep -Milliseconds 400
        if ($Process.HasExited) {
            throw "$Label exited early (code $($Process.ExitCode)). Inspect $ErrLog"
        }
        try {
            $resp = Invoke-WebRequest -Uri $Url -TimeoutSec 2 -UseBasicParsing
            if ($resp.StatusCode -eq 200) {
                return $resp
            }
        } catch { }
    }
    throw "$Label failed readiness probe at $Url. Inspect $ErrLog"
}

function Wait-JsonRpcReady {
    param(
        [string]$RpcUrl,
        [System.Diagnostics.Process]$Process,
        [string]$ErrLog
    )
    $body = '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 400
        if ($Process.HasExited) {
            throw "Hardhat EVM exited early (code $($Process.ExitCode)). Inspect $ErrLog"
        }
        try {
            $res = Invoke-RestMethod -Uri $RpcUrl -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 2
            if ($null -ne $res.result) {
                return [string]$res.result
            }
        } catch { }
    }
    throw "Hardhat EVM RPC did not respond at $RpcUrl. Inspect $ErrLog"
}

try {
    # 1. Generate/load untracked local demo credentials & attestor config outside Git
    $credJsonOut = & python (Join-Path $RepoRoot 'scripts/issue_demo_web3_credential.py') --out-dir $KeysDir
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to issue local demo Ed25519 credential.'
    }
    $credSummary = ($credJsonOut -join "`n") | ConvertFrom-Json
    $credFile = Join-Path $KeysDir 'demo_credential.json'
    $trustedIssuersFile = Join-Path $KeysDir 'trusted_issuers.json'
    $attestorConfigFile = Join-Path $KeysDir 'attestor_config.json'

    # Local dev Hardhat account #2 private key (ATTESTOR_ROLE granted by configure_roles.ts);
    # kept isolated in gitignored apps/data/demo/hackathon/web3_keys/attestor_config.json and never printed.
    $authToken = (& python -c "import secrets; print(secrets.token_hex(32))").Trim()
    $initCfgScript = @"
import json, pathlib
p = pathlib.Path(r'$attestorConfigFile')
p.write_text(json.dumps({
    'authToken': '$authToken',
    'attestorPrivateKey': '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a'
}, indent=2), encoding='utf-8')
"@
    & python -c $initCfgScript
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to write local demo attestor config.'
    }

    $RpcUrl = "http://127.0.0.1:$RpcPort"
    $VerifierUrl = "http://127.0.0.1:$VerifierPort"
    $AttestorUrl = "http://127.0.0.1:$AttestorPort"
    $ApiUrl = "http://127.0.0.1:$ApiPort"
    $WebUrl = "http://127.0.0.1:$WebPort"

    $ChainCacheDir = Join-Path $ChainDir 'cache'
    New-Item -ItemType Directory -Path $ChainCacheDir -Force | Out-Null

    $ManifestPath = Join-Path $DemoRoot 'local-deployment.json'
    $AbiPath = Join-Path $DemoRoot 'MantleTrustRegistry.abi.json'
    $BootstrapJs = Join-Path $ChainDir 'node_modules/hardhat/internal/cli/bootstrap.js'
    $TsNodeReg = Join-Path $ChainDir 'node_modules/ts-node/register'

    $OrigAppData = $env:APPDATA
    $OrigLocalAppData = $env:LOCALAPPDATA

    # Export shared non-secret chain parameters
    $env:HARDHAT_DISABLE_TELEMETRY_PROMPT = 'true'
    $env:MANTLE_CHAIN_RPC_URL = $RpcUrl
    $env:MANTLE_CHAIN_VERIFIER_PORT = "$VerifierPort"
    $env:MANTLE_CHAIN_ATTESTOR_PORT = "$AttestorPort"
    $env:MANTLE_CHAIN_MANIFEST_PATH = $ManifestPath
    $env:MANTLE_CHAIN_ABI_PATH = $AbiPath
    $env:MANTLE_WEB3_CHAIN_ID = '31337'
    $env:MANTLE_ATTESTOR_CONFIG_PATH = $attestorConfigFile
    $env:MANTLE_ATTESTATION_SERVICE_TOKEN = $authToken
    $env:MANTLE_CREDENTIAL_FILE = $credFile

    # 2. Start Hardhat local EVM on 127.0.0.1 with cache-isolated APPDATA
    $env:APPDATA = $ChainCacheDir
    $env:LOCALAPPDATA = $ChainCacheDir
    $hhOut = Join-Path $LogsDir 'hardhat.out.log'
    $hhErr = Join-Path $LogsDir 'hardhat.err.log'
    $hhProc = Start-Process -FilePath 'node' `
        -ArgumentList @($BootstrapJs, 'node', '--hostname', '127.0.0.1', '--port', "$RpcPort") `
        -WorkingDirectory $ChainDir `
        -RedirectStandardOutput $hhOut `
        -RedirectStandardError $hhErr `
        -WindowStyle Hidden `
        -PassThru
    Register-TrackedProcess -Role 'hardhat-evm' -Process $hhProc -Port $RpcPort -OutLog $hhOut -ErrLog $hhErr
    $hexChainId = Wait-JsonRpcReady -RpcUrl $RpcUrl -Process $hhProc -ErrLog $hhErr
    $liveChainId = [Convert]::ToInt32($hexChainId, 16)
    if ($liveChainId -ne 31337) {
        throw "Unexpected local EVM chain ID: $liveChainId (expected 31337)"
    }

    # 3. Deploy MantleTrustRegistry, configure separated roles, and register demo credential
    foreach ($script in @('scripts/deploy.ts', 'scripts/configure_roles.ts', 'scripts/register_credential.ts')) {
        Push-Location $ChainDir
        try {
            & node $BootstrapJs run $script --network localhost | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Hardhat script $script failed with exit code $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }
    }

    $deployManifest = Get-Content -Path $ManifestPath -Raw | ConvertFrom-Json

    # 4. Start Read-Only Verifier Service (127.0.0.1:$VerifierPort)
    $verOut = Join-Path $LogsDir 'verifier.out.log'
    $verErr = Join-Path $LogsDir 'verifier.err.log'
    $verProc = Start-Process -FilePath 'node' `
        -ArgumentList @('-r', $TsNodeReg, 'service/verifier_service.ts') `
        -WorkingDirectory $ChainDir `
        -RedirectStandardOutput $verOut `
        -RedirectStandardError $verErr `
        -WindowStyle Hidden `
        -PassThru
    Register-TrackedProcess -Role 'chain-verifier' -Process $verProc -Port $VerifierPort -OutLog $verOut -ErrLog $verErr
    Wait-HttpOk -Url "$VerifierUrl/health" -Process $verProc -Label 'Chain Verifier Service' -ErrLog $verErr | Out-Null

    # 5. Start Restricted Attestation Writer Service (127.0.0.1:$AttestorPort)
    $attOut = Join-Path $LogsDir 'attestor.out.log'
    $attErr = Join-Path $LogsDir 'attestor.err.log'
    $attProc = Start-Process -FilePath 'node' `
        -ArgumentList @('-r', $TsNodeReg, 'service/attestation_service.ts') `
        -WorkingDirectory $ChainDir `
        -RedirectStandardOutput $attOut `
        -RedirectStandardError $attErr `
        -WindowStyle Hidden `
        -PassThru
    Register-TrackedProcess -Role 'attestation-writer' -Process $attProc -Port $AttestorPort -OutLog $attOut -ErrLog $attErr
    Wait-HttpOk -Url "$AttestorUrl/health" -Process $attProc -Label 'Attestation Writer Service' -ErrLog $attErr | Out-Null

    # Restore host APPDATA/LOCALAPPDATA so Python resolves user site-packages cleanly.
    $env:APPDATA = $OrigAppData
    $env:LOCALAPPDATA = $OrigLocalAppData

    # 6. Configure and start FastAPI Backend (127.0.0.1:$ApiPort) using isolated demo SQLite DB
    $env:DB_PATH = $DemoDbPath
    $env:MANTLE_DATABASE_PATH = $DemoDbPath
    $env:MANTLE_ENV = 'development'
    $env:MANTLE_AUTH_REQUIRED = if ($AuthRequired) { 'true' } else { 'false' }
    if ($AuthRequired -and -not $env:MANTLE_SESSION_SECRET) {
        $env:MANTLE_SESSION_SECRET = (& python -c "import secrets; print(secrets.token_hex(32))").Trim()
        $env:MANTLE_CSRF_SECRET = (& python -c "import secrets; print(secrets.token_hex(32))").Trim()
    }
    $env:MANTLE_WEB3_ASSURANCE_ENABLED = 'true'
    $env:MANTLE_WEB3_VERIFIER_URL = $VerifierUrl
    $env:MANTLE_WEB3_ATTESTOR_URL = $AttestorUrl
    $env:MANTLE_WEB3_REGISTRY_ADDRESS = [string]$deployManifest.contractAddress
    $env:MANTLE_WEB3_TRUSTED_ISSUERS_PATH = $trustedIssuersFile

    $apiOut = Join-Path $LogsDir 'api.out.log'
    $apiErr = Join-Path $LogsDir 'api.err.log'
    $apiProc = Start-Process -FilePath 'python' `
        -ArgumentList @('-m', 'uvicorn', 'apps.api.main:app', '--host', '127.0.0.1', '--port', "$ApiPort") `
        -WorkingDirectory $RepoRoot `
        -RedirectStandardOutput $apiOut `
        -RedirectStandardError $apiErr `
        -WindowStyle Hidden `
        -PassThru
    Register-TrackedProcess -Role 'fastapi-backend' -Process $apiProc -Port $ApiPort -OutLog $apiOut -ErrLog $apiErr
    Wait-HttpOk -Url "$ApiUrl/health" -Process $apiProc -Label 'FastAPI Backend' -ErrLog $apiErr | Out-Null

    # Seed one real completed red-team run if the isolated demo database has no runs yet
    if (-not $AuthRequired) {
        $runsCheck = Invoke-RestMethod -Uri "$ApiUrl/api/redteam/runs?limit=1&offset=0" -TimeoutSec 5
        if ([int]$runsCheck.total -eq 0) {
            $seedBody = '{"attack_id":"ATK-01","include_legitimate_baseline":true}'
            Invoke-RestMethod -Uri "$ApiUrl/api/redteam/runs" -Method Post -Body $seedBody -ContentType 'application/json' -TimeoutSec 30 | Out-Null
        }
    }

    # 7. Build Next.js if requested or missing, then start Next.js Frontend (127.0.0.1:$WebPort)
    $BuildIdPath = Join-Path $WebDir '.next/BUILD_ID'
    if ($RebuildWeb -or -not (Test-Path $BuildIdPath)) {
        Push-Location $WebDir
        try {
            & npm run build | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw 'Next.js production build failed.'
            }
        } finally {
            Pop-Location
        }
    }

    $env:MANTLE_API_URL = $ApiUrl
    $env:BACKEND_ORIGIN = $ApiUrl
    $webOut = Join-Path $LogsDir 'web.out.log'
    $webErr = Join-Path $LogsDir 'web.err.log'
    $nextCli = Join-Path $WebDir 'node_modules/next/dist/bin/next'
    $webProc = Start-Process -FilePath 'node' `
        -ArgumentList @($nextCli, 'start', '-H', '127.0.0.1', '-p', "$WebPort") `
        -WorkingDirectory $WebDir `
        -RedirectStandardOutput $webOut `
        -RedirectStandardError $webErr `
        -WindowStyle Hidden `
        -PassThru
    Register-TrackedProcess -Role 'nextjs-frontend' -Process $webProc -Port $WebPort -OutLog $webOut -ErrLog $webErr
    Wait-HttpOk -Url "$WebUrl/" -Process $webProc -Label 'Next.js Frontend' -ErrLog $webErr | Out-Null

    # 8. Query live integrated Web3 status through FastAPI proxy/backend (no secrets)
    $web3Status = Invoke-RestMethod -Uri "$ApiUrl/api/web3/status?limit=5" -TimeoutSec 5
    $summary = New-Object PSObject -Property ([ordered]@{
        status                        = 'MANTLE_HACKATHON_DEMO_READY'
        network_label                 = [string]$web3Status.label
        local_evm_healthy             = $true
        chain_id                      = [int]$web3Status.chain_id
        registry_address              = [string]$web3Status.registry_address
        registry_deployed             = [bool]$web3Status.contract_deployed
        abi_verified                  = [bool]$web3Status.abi_verified
        credential_verifier_available = [bool]$web3Status.credential_verifier_available
        attestation_writer_available  = [bool]$web3Status.attestation_writer_available
        demo_credential_id            = [string]$credSummary.credential_id
        demo_db                       = $DemoDbPath
        api_url                       = $ApiUrl
        web_url                       = $WebUrl
        pids_file                     = $PidsFile
    })

    if ($Json) {
        $summary | ConvertTo-Json -Depth 5
    } else {
        Write-Host ''
        Write-Host 'MANTLE Day 4 Hackathon Stack Ready' -ForegroundColor Green
        Write-Host "  Network Label              : $($summary.network_label) (Chain ID $($summary.chain_id))"
        Write-Host "  Registry Contract          : $($summary.registry_address) (deployed=$($summary.registry_deployed), abi=$($summary.abi_verified))"
        Write-Host "  Chain Verifier (read-only) : $VerifierUrl (available=$($summary.credential_verifier_available))"
        Write-Host "  Attestation Writer (fixed) : $AttestorUrl (available=$($summary.attestation_writer_available))"
        Write-Host "  FastAPI Backend            : $ApiUrl (healthy=True)"
        Write-Host "  Next.js Frontend           : $WebUrl (available=True)"
        Write-Host "  Demo Credential Registered : $($summary.demo_credential_id)"
        Write-Host "  Isolated Demo DB           : $($summary.demo_db)"
        Write-Host "  Stop Demo Command          : .\release\hackathon\stop_demo.ps1"
    }
} catch {
    if ($OrigAppData) { $env:APPDATA = $OrigAppData }
    if ($OrigLocalAppData) { $env:LOCALAPPDATA = $OrigLocalAppData }
    Cleanup-OnFailure
    throw
}
