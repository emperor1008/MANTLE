# MANTLE Web3 Trust Layer (`apps/chain`)

Isolated local EVM workspace for **Day 1: Smart Contract and Agent Credential Registry**.

> **Scope & Limitations (Day 1)**
> - Runs strictly on a local Hardhat EVM development network (`chainId: 31337`). No public blockchain deployment, no real tokens, and no mainnet/testnet funds.
> - Defines a provider-neutral interface (`contracts/interfaces/IAgentCredentialVerifier.sol`) aligned with future external trust adapters, **without** claiming official Soulverse SDK integration or W3C Verifiable Credential compliance.
> - Complements MANTLE's off-chain `ToolGateway`, `PolicyEngine`, `TaskMandate`, and SHA-256 evidence chains; does not replace or alter existing Python/Next.js code.

## Workspace Layout

```text
apps/chain/
├── contracts/
│   ├── MantleTrustRegistry.sol
│   └── interfaces/
│       └── IAgentCredentialVerifier.sol
├── scripts/
│   ├── lib/registry_helpers.ts
│   ├── start_local_chain.ps1
│   ├── deploy.ts
│   ├── configure_roles.ts
│   ├── register_credential.ts
│   ├── check_credential.ts
│   ├── revoke_credential.ts
│   ├── attest_evidence.ts
│   ├── read_attestation.ts
│   └── demo_workflow.ts
├── test/
│   └── MantleTrustRegistry.test.ts
├── deployments/
│   ├── MantleTrustRegistry.abi.json
│   └── local-deployment.json
├── hardhat.config.ts
├── package.json
└── tsconfig.json
```

## Setup & Prerequisites

From `mantle-redteam/`:

```powershell
npm --prefix apps/chain install --no-audit --no-fund
npm --prefix apps/chain run compile
```

## Smart Contract Tests

```powershell
npm --prefix apps/chain test
```

## Local Blockchain Deployment & Step-by-Step Operations

1. **Start the local Hardhat EVM node** (`http://127.0.0.1:8545`, `chainId: 31337`) in Terminal 1:

```powershell
npm --prefix apps/chain run node
# or: powershell -ExecutionPolicy Bypass -File apps/chain/scripts/start_local_chain.ps1
```

2. **Deploy `MantleTrustRegistry`** (writes `apps/chain/deployments/local-deployment.json` and ABI export) in Terminal 2:

```powershell
npm --prefix apps/chain run deploy:local
```

3. **Configure separated `ISSUER_ROLE` and `ATTESTOR_ROLE` permissions**:

```powershell
npx --prefix apps/chain hardhat run scripts/configure_roles.ts --network localhost
```

4. **Register a demonstration credential** (uses `keccak256` hashes only):

```powershell
npx --prefix apps/chain hardhat run scripts/register_credential.ts --network localhost
```

5. **Check credential status** (`validateCredential`):

```powershell
npx --prefix apps/chain hardhat run scripts/check_credential.ts --network localhost
```

6. **Revoke the credential and confirm immediate invalidation**:

```powershell
npx --prefix apps/chain hardhat run scripts/revoke_credential.ts --network localhost
npx --prefix apps/chain hardhat run scripts/check_credential.ts --network localhost
```

7. **Create and read a sample security evidence attestation**:

```powershell
npx --prefix apps/chain hardhat run scripts/attest_evidence.ts --network localhost
npx --prefix apps/chain hardhat run scripts/read_attestation.ts --network localhost
```

8. **Or run the complete end-to-end demonstration workflow cleanly**:

```powershell
npm --prefix apps/chain run demo:local
```

## Day 2: Read-Only Verifier Service & Signed Credential Workflow

Web3 Assurance Mode is **disabled by default** (`MANTLE_WEB3_ASSURANCE_ENABLED=false`) for backward compatibility.

1. **Issue a local demo Ed25519 credential** (writes private key and credential under gitignored `apps/data/demo/web3_keys/`):

```powershell
python scripts/issue_demo_web3_credential.py
```

2. **Start local Hardhat EVM node** (`127.0.0.1:8545`), deploy, configure roles, and register the signed credential:

```powershell
npm --prefix apps/chain run node
npm --prefix apps/chain run deploy:local
npx --prefix apps/chain hardhat run scripts/configure_roles.ts --network localhost
$env:MANTLE_CREDENTIAL_FILE="apps\data\demo\web3_keys\demo_credential.json"
npx --prefix apps/chain hardhat run scripts/register_credential.ts --network localhost
```

3. **Start the read-only Chain Verifier Service** (strictly `127.0.0.1:8555`, zero transaction signing endpoints):

```powershell
npm --prefix apps/chain run verifier:service
```

4. **Enable live Web3 Assurance in MANTLE**:

```powershell
$env:MANTLE_WEB3_ASSURANCE_ENABLED="true"
$env:MANTLE_WEB3_VERIFIER_URL="http://127.0.0.1:8555"
```

When enabled, `ToolGateway` requires BOTH Web3 verification (Ed25519 signature, agent identity, scope, policy version, live on-chain registration & non-revocation) AND MANTLE `PolicyEngine` approval. Any verifier outage or mismatch fails closed.

## Security Notes
- Local Hardhat accounts (`signers[0]` admin, `signers[1]` issuer, `signers[2]` attestor) are restricted strictly to the local Hardhat node; never use Hardhat test keys on public networks.
- Deployment manifests store only `chainId`, contract address, deployment block, ABI path, timestamp, and public admin address—never private keys.
- `DEFAULT_ADMIN_ROLE`, `ISSUER_ROLE`, and `ATTESTOR_ROLE` are strictly separated; credential updates require registering a new `credentialId`, revocations cannot be undone, and evidence commitments cannot be overwritten.
