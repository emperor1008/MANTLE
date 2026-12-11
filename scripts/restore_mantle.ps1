<#
.SYNOPSIS
Verifies checksums and integrity of a MANTLE backup bundle before restoring SQLite state
and target configuration into a controlled destination.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupDir,
    [Parameter(Mandatory = $true)]
    [string]$TargetDatabasePath,
    [string]$TargetManifestPath = "",
    [string]$TargetEvidenceDir = "",
    [string]$PythonExe = "python",
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path $BackupDir)) {
    throw "Backup directory not found: $BackupDir"
}

$manifestJsonPath = Join-Path $BackupDir "backup_manifest.json"
if (-not (Test-Path $manifestJsonPath)) {
    throw "Missing backup_manifest.json in '$BackupDir'; refusing untrusted restore."
}

$manifest = Get-Content -Path $manifestJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $manifest.files) {
    throw "Malformed backup_manifest.json: missing 'files' map."
}

# Verify every listed file checksum before touching destination
$verifiedCount = 0
foreach ($prop in $manifest.files.PSObject.Properties) {
    $relPath = $prop.Name
    $expectedHash = [string]$prop.Value.sha256
    $localFile = Join-Path $BackupDir ($relPath.Replace("/", "\"))
    if (-not (Test-Path $localFile)) {
        throw "Backup verification failed: missing archived file '$relPath'."
    }
    $actualHash = (Get-FileHash -Path $localFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash.ToLowerInvariant()) {
        throw "Backup checksum mismatch for '$relPath' (expected $expectedHash, got $actualHash)."
    }
    $verifiedCount++
}

$srcDb = Join-Path $BackupDir "mantle.db"
if (-not (Test-Path $srcDb)) {
    throw "Backup archive is missing mantle.db."
}

# Validate SQLite integrity + migration version before copying to destination
$repoRoot = Split-Path -Parent $PSScriptRoot
$verifyScript = @'
import sqlite3
import sys

db_path = sys.argv[1]
conn = sqlite3.connect(db_path)
try:
    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        raise RuntimeError(f"SQLite PRAGMA integrity_check failed: {integrity}")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "schema_migrations" not in tables:
        raise RuntimeError("Missing schema_migrations table in backup database.")
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
    if 4 not in versions:
        raise RuntimeError(f"Expected migration version 4 in backup database, found: {versions}")
finally:
    conn.close()
'@

$tmpVerify = Join-Path $env:TEMP ("mantle_restore_verify_" + [System.Guid]::NewGuid().ToString("N") + ".py")
try {
    Set-Content -Path $tmpVerify -Value $verifyScript -Encoding UTF8
    & $PythonExe $tmpVerify $srcDb
    if ($LASTEXITCODE -ne 0) {
        throw "Backup database validation failed."
    }
} finally {
    if (Test-Path $tmpVerify) {
        Remove-Item $tmpVerify -Force
    }
}

# Verify any archived exported evidence JSON files using scripts/verify_evidence.py
$srcEvidenceDir = Join-Path $BackupDir "evidence"
if (Test-Path $srcEvidenceDir) {
    $verifier = Join-Path $repoRoot "scripts\verify_evidence.py"
    $evFiles = Get-ChildItem -Path $srcEvidenceDir -Filter "*.json" -File -ErrorAction SilentlyContinue
    foreach ($ef in $evFiles) {
        & $PythonExe $verifier $ef.FullName --json | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Evidence integrity check failed for archived bundle: $($ef.Name)"
        }
    }
}

# Refuse accidental overwrite unless -Force is supplied (with safety pre-restore snapshot)
if (Test-Path $TargetDatabasePath) {
    if (-not $Force) {
        throw "Refusing to overwrite existing database at '$TargetDatabasePath'. Pass -Force to create a pre-restore safety snapshot and overwrite."
    }
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $preSnap = "$TargetDatabasePath.pre_restore_$stamp.bak"
    Copy-Item -Path $TargetDatabasePath -Destination $preSnap -Force
    Write-Host "[OK] Saved pre-restore snapshot to $preSnap"
}

$targetDir = Split-Path -Parent $TargetDatabasePath
if ($targetDir -and -not (Test-Path $targetDir)) {
    New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
}
Copy-Item -Path $srcDb -Destination $TargetDatabasePath -Force

# Validate restored target DB once more at destination path
try {
    Set-Content -Path $tmpVerify -Value $verifyScript -Encoding UTF8
    & $PythonExe $tmpVerify $TargetDatabasePath
    if ($LASTEXITCODE -ne 0) {
        throw "Restored destination database failed post-copy verification."
    }
} finally {
    if (Test-Path $tmpVerify) {
        Remove-Item $tmpVerify -Force
    }
}

$srcManifest = Join-Path $BackupDir "config\mcp_targets.toml"
if ($TargetManifestPath -and (Test-Path $srcManifest)) {
    $mDir = Split-Path -Parent $TargetManifestPath
    if ($mDir -and -not (Test-Path $mDir)) {
        New-Item -ItemType Directory -Path $mDir -Force | Out-Null
    }
    Copy-Item -Path $srcManifest -Destination $TargetManifestPath -Force
    $targetsCli = Join-Path $repoRoot "scripts\mantle_targets.py"
    & $PythonExe $targetsCli --manifest $TargetManifestPath validate
    if ($LASTEXITCODE -ne 0) {
        throw "Restored target manifest failed validation."
    }
}

if ($TargetEvidenceDir -and (Test-Path $srcEvidenceDir)) {
    if (-not (Test-Path $TargetEvidenceDir)) {
        New-Item -ItemType Directory -Path $TargetEvidenceDir -Force | Out-Null
    }
    Copy-Item -Path (Join-Path $srcEvidenceDir "*.json") -Destination $TargetEvidenceDir -Force
}

Write-Host "[OK] Restored MANTLE database to $TargetDatabasePath ($verifiedCount verified checksum(s))."
