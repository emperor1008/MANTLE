<#
.SYNOPSIS
Cleanly stop local TrueForge (and optional Ollama process started by start_trueforge.ps1) using tracked PIDs.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..')).Path
$TfRoot = [System.IO.Path]::GetFullPath((Join-Path $RepoRoot 'apps/data/trueforge'))
$PidsFile = [System.IO.Path]::GetFullPath((Join-Path $TfRoot 'trueforge_pids.json'))

if (-not (Test-Path $PidsFile)) {
    Write-Output 'No TrueForge PID manifest found; nothing tracked to stop.'
    exit 0
}

try {
    $raw = Get-Content -Path $PidsFile -Raw | ConvertFrom-Json
} catch {
    Write-Warning "Could not parse '$PidsFile'; removing stale manifest."
    Remove-Item -Path $PidsFile -Force -ErrorAction SilentlyContinue
    exit 0
}

$entries = @($raw.processes)
[array]::Reverse($entries)

foreach ($entry in $entries) {
    $pidVal = [int]$entry.pid
    $expectedName = [string]$entry.process_name
    $role = [string]$entry.role
    try {
        $proc = Get-Process -Id $pidVal -ErrorAction Stop
        if ($expectedName -and $proc.ProcessName -ne $expectedName) {
            Write-Warning "Skipping PID $pidVal ($role): process name '$($proc.ProcessName)' != expected '$expectedName'."
            continue
        }
        Stop-Process -Id $pidVal -Force -ErrorAction Stop
        $proc.WaitForExit(5000) | Out-Null
        Write-Output "  - $role (PID $pidVal): STOPPED"
    } catch [Microsoft.PowerShell.Commands.ProcessCommandException] {
        Write-Output "  - $role (PID $pidVal): ALREADY_EXITED"
    } catch {
        Write-Warning "Could not stop $role (PID $pidVal): $($_.Exception.Message)"
    }
}

Remove-Item -Path $PidsFile -Force -ErrorAction SilentlyContinue
Write-Output 'MANTLE TrueForge local runtime stopped.'
