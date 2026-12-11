$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
Write-Host "Starting local MANTLE EVM node on http://127.0.0.1:8545 (chainId 31337)..." -ForegroundColor Cyan
npx hardhat node --hostname 127.0.0.1 --port 8545
