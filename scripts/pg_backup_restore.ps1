<#
.SYNOPSIS
    MANTLE Production Phase 2 — Safe PostgreSQL Backup, Restore, and Schema Verification Helper.
.DESCRIPTION
    Supports isolated backup (`pg_dump`), restore (`pg_restore`), and schema/RLS inspection
    against a running PostgreSQL cluster configured via DATABASE_URL or POSTGRES_* environment variables.
    Never modifies local SQLite databases (`apps/data/mantle.db`).
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('verify', 'apply-ddl', 'backup', 'restore')]
    [string]$Action,

    [string]$BackupFile = "",
    [string]$DatabaseUrl = $env:DATABASE_URL
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($DatabaseUrl)) {
    throw "DATABASE_URL is required (e.g. postgresql://user:pass@127.0.0.1:5432/mantle)."
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$Psql = Get-Command psql -ErrorAction SilentlyContinue
$PgDump = Get-Command pg_dump -ErrorAction SilentlyContinue

if (-not $Psql) {
    throw "BLOCKED: psql client binary is not installed or not on PATH."
}

switch ($Action) {
    'apply-ddl' {
        $ddl1 = Join-Path $RepoRoot "deploy\postgres\001_roles_and_schemas.sql"
        $ddl2 = Join-Path $RepoRoot "deploy\postgres\002_app_schema_and_rls.sql"
        & $Psql.Source $DatabaseUrl -v ON_ERROR_STOP=1 -f $ddl1
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $Psql.Source $DatabaseUrl -v ON_ERROR_STOP=1 -f $ddl2
        exit $LASTEXITCODE
    }
    'verify' {
        $query = @"
SELECT schemaname, tablename, rowsecurity
FROM pg_tables
WHERE schemaname IN ('app', 'auth')
ORDER BY schemaname, tablename;
"@
        & $Psql.Source $DatabaseUrl -v ON_ERROR_STOP=1 -c $query
        exit $LASTEXITCODE
    }
    'backup' {
        if (-not $PgDump) {
            throw "BLOCKED: pg_dump binary is not installed or not on PATH."
        }
        if ([string]::IsNullOrWhiteSpace($BackupFile)) {
            $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
            $BackupFile = Join-Path $RepoRoot "apps\data\mantle-pg-$stamp.dump"
        }
        & $PgDump.Source "--format=custom" "--file=$BackupFile" $DatabaseUrl
        exit $LASTEXITCODE
    }
    'restore' {
        $PgRestore = Get-Command pg_restore -ErrorAction SilentlyContinue
        if (-not $PgRestore) {
            throw "BLOCKED: pg_restore binary is not installed or not on PATH."
        }
        if ([string]::IsNullOrWhiteSpace($BackupFile) -or -not (Test-Path $BackupFile)) {
            throw "BackupFile must exist for restore: '$BackupFile'"
        }
        & $PgRestore.Source "--clean" "--if-exists" "--dbname=$DatabaseUrl" $BackupFile
        exit $LASTEXITCODE
    }
}
