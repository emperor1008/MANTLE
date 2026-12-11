<#
.SYNOPSIS
Manages the explicitly isolated MANTLE demonstration database directory without touching user DBs.
#>
[CmdletBinding()]
param(
    [switch]$ResetDemoData,

    [string]$TargetPath = '',

    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$DemoRoot = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/demo'))
$DemoDbPath = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'demo_mantle.db'))
$DemoLogsDir = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'logs'))
$NormalUserDbPath = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/mantle.db'))
$AuditLogPath = [System.IO.Path]::GetFullPath((Join-Path $DemoRoot 'demo_audit.log'))

New-Item -ItemType Directory -Path $DemoRoot -Force | Out-Null
New-Item -ItemType Directory -Path $DemoLogsDir -Force | Out-Null

function Write-DemoAuditEntry {
    param([string]$Action, [string]$Detail)
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-Content -Path $AuditLogPath -Value "$ts | $Action | $Detail" -Encoding UTF8
}

$ResolvedTarget = if ([string]::IsNullOrWhiteSpace($TargetPath)) {
    $DemoDbPath
} else {
    [System.IO.Path]::GetFullPath($TargetPath)
}

# Safety guard: reject any path equal to normal user DB or outside DemoRoot
$NormalizedDemoPrefix = $DemoRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
if ($ResolvedTarget.Equals($NormalUserDbPath, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "SAFETY REJECTION: Refusing to operate on normal application database '$NormalUserDbPath'."
}
if (-not ($ResolvedTarget.StartsWith($NormalizedDemoPrefix, [System.StringComparison]::OrdinalIgnoreCase))) {
    throw "SAFETY REJECTION: Target path '$ResolvedTarget' is outside isolated demo directory '$DemoRoot'."
}

if ($ResetDemoData) {
    $BaseName = [System.IO.Path]::GetFileName($ResolvedTarget)
    $ParentDir = [System.IO.Path]::GetDirectoryName($ResolvedTarget)
    if ($ParentDir -ne $DemoRoot -or $BaseName -ne 'demo_mantle.db') {
        throw "SAFETY REJECTION: ResetDemoData only allows '$DemoDbPath'."
    }
    foreach ($suffix in @('', '-wal', '-shm', '-journal')) {
        $candidate = "$ResolvedTarget$suffix"
        if (Test-Path $candidate) {
            Remove-Item -Path $candidate -Force
        }
    }
    Write-DemoAuditEntry -Action 'DEMO_DB_RESET' -Detail "Reset isolated demo database at $ResolvedTarget (normal mantle.db untouched)."
}

# Idempotent initialization of the isolated demo SQLite database
$prevDbPath = $env:DB_PATH
try {
    $env:DB_PATH = $ResolvedTarget
    Push-Location $RepoRoot
    & python -c "from apps.api import db; db.init_db()" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to initialize isolated demo SQLite database.'
    }
    Write-DemoAuditEntry -Action 'DEMO_DB_READY' -Detail "Initialized isolated demo DB at $ResolvedTarget."
} finally {
    Pop-Location
    if ($null -eq $prevDbPath) { Remove-Item Env:DB_PATH -ErrorAction SilentlyContinue } else { $env:DB_PATH = $prevDbPath }
}

if ($Json) {
    [PSCustomObject]@{
        demo_root         = $DemoRoot
        demo_db_path      = $ResolvedTarget
        demo_logs_dir     = $DemoLogsDir
        normal_user_db    = $NormalUserDbPath
        reset_performed   = [bool]$ResetDemoData
        audit_log_path    = $AuditLogPath
    } | ConvertTo-Json -Depth 4
} else {
    Write-Host "Isolated Demo DB Ready: $ResolvedTarget (normal DB preserved at $NormalUserDbPath)" -ForegroundColor Green
}
