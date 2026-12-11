<#
.SYNOPSIS
Creates a verified, online-consistent backup bundle of MANTLE SQLite state, target manifest,
and exported evidence JSON bundles, excluding ephemeral session secrets and temporary sandboxes.
#>
[CmdletBinding()]
param(
    [string]$DatabasePath = "apps\data\mantle.db",
    [string]$ManifestPath = "config\mcp_targets.toml",
    [string]$EvidenceDir = "apps\data\evidence",
    [string]$OutputDir = "backups",
    [string]$PythonExe = "python"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path $DatabasePath)) {
    throw "Source SQLite database not found: $DatabasePath"
}

$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$bundleDir = Join-Path $OutputDir "mantle_backup_$stamp"
New-Item -ItemType Directory -Path $bundleDir -Force | Out-Null

$backupDbPath = Join-Path $bundleDir "mantle.db"

# Use SQLite online backup API so writes/WAL checkpoints remain consistent and clear ephemeral sessions.
$pyScript = @'
import sqlite3
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
src = sqlite3.connect(src_path)
dst = sqlite3.connect(dst_path)
try:
    src.backup(dst)
    # Strip ephemeral session tokens from backup archive
    tables = {r[0] for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "user_sessions" in tables:
        dst.execute("DELETE FROM user_sessions")
    row = dst.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone() if "schema_migrations" in tables else (0,)
    dst.commit()
    integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        raise RuntimeError(f"Backup DB integrity_check failed: {integrity}")
    print(int(row[0]))
finally:
    dst.close()
    src.close()
'@

$tmpPy = Join-Path $bundleDir "_snapshot.py"
try {
    Set-Content -Path $tmpPy -Value $pyScript -Encoding UTF8
    $schemaVersionRaw = & $PythonExe $tmpPy $DatabasePath $backupDbPath
    if ($LASTEXITCODE -ne 0) {
        throw "SQLite online backup failed with exit code $LASTEXITCODE"
    }
    $schemaVersion = [int]($schemaVersionRaw | Select-Object -Last 1)
} finally {
    if (Test-Path $tmpPy) {
        Remove-Item $tmpPy -Force
    }
}

if (Test-Path $ManifestPath) {
    $cfgDestDir = Join-Path $bundleDir "config"
    New-Item -ItemType Directory -Path $cfgDestDir -Force | Out-Null
    Copy-Item -Path $ManifestPath -Destination (Join-Path $cfgDestDir "mcp_targets.toml") -Force
}

if (Test-Path $EvidenceDir) {
    $evFiles = Get-ChildItem -Path $EvidenceDir -Filter "*.json" -File -ErrorAction SilentlyContinue
    if ($evFiles) {
        $evDestDir = Join-Path $bundleDir "evidence"
        New-Item -ItemType Directory -Path $evDestDir -Force | Out-Null
        foreach ($f in $evFiles) {
            Copy-Item -Path $f.FullName -Destination (Join-Path $evDestDir $f.Name) -Force
        }
    }
}

$filesMap = @{}
$rootFull = (Resolve-Path $bundleDir).Path
$archivedFiles = Get-ChildItem -Path $bundleDir -Recurse -File | Where-Object { $_.Name -ne "backup_manifest.json" }
foreach ($file in $archivedFiles) {
    $rel = $file.FullName.Substring($rootFull.Length).TrimStart("\", "/").Replace("\", "/")
    $hash = (Get-FileHash -Path $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $filesMap[$rel] = @{
        sha256 = $hash
        size_bytes = $file.Length
    }
}

$manifestObj = @{
    schema_version = "1.0"
    created_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    schema_migration_version = $schemaVersion
    file_count = $filesMap.Count
    files = $filesMap
}

$manifestOut = Join-Path $bundleDir "backup_manifest.json"
$manifestJson = $manifestObj | ConvertTo-Json -Depth 6
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestOut, $manifestJson, $utf8NoBom)

Write-Host "[OK] Created verified MANTLE backup bundle: $bundleDir"
Write-Host "[OK] Schema migration version: $schemaVersion | Archived files: $($filesMap.Count)"
