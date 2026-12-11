# MANTLE — 90-Second Hackathon Live Demo Script

**Event:** Code Relay 5.0 — IIT Bhubaneswar (AI × Web3 × Soulverse Track)  
**Environment:** Local loopback stack (`127.0.0.1`) — Local Hardhat EVM (`chainId 31337`), FastAPI (`:8000`), Next.js (`:3000`)

---

## Pre-Demo Launch (30 seconds before stage)

From the repository root (`mantle-redteam`):

```powershell
.\release\hackathon\start_demo.ps1 -ResetDemoData
```

Verify terminal output shows:
- `Network Label              : LOCAL DEVELOPMENT CHAIN (Chain ID 31337)`
- `Registry Contract          : 0x5FbDB2315678afecb367f032d93F642f64180aa3 (deployed=True, abi=True)`
- `Chain Verifier (read-only) : http://127.0.0.1:8555 (available=True)`
- `Attestation Writer (fixed) : http://127.0.0.1:8556 (available=True)`
- `FastAPI Backend            : http://127.0.0.1:8000 (healthy=True)`
- `Next.js Frontend           : http://127.0.0.1:3000 (available=True)`
- `Demo Credential Registered : cred_demo_researcher_01`

Optionally run the automated walkthrough once to populate an attested execution and print receipts:

```powershell
python .\release\hackathon\run_e2e_demo.py
```

Open **`http://127.0.0.1:3000`** in Chrome/Edge at `1440×900`.

---

## Live 90-Second Judge Walkthrough

### 0:00 – 0:15 | The Problem & Dual-Layer Architecture (**Overview**)
- **Show:** Overview Dashboard -> **Application Health** card.
- **Point out:**
  - MANTLE evaluates AI agent MCP tool calls deterministically through **two orthogonal gates**: local Policy Engine (`TaskMandate` + `PermissionManifest`) and a cryptographic **Web3 Trust Layer** pinned to `LOCAL DEVELOPMENT CHAIN` (`Chain ID 31337`).
  - Point out `Registry: DEPLOYED`, `Cred Verifier: AVAILABLE`, and live attestation count.

### 0:15 – 0:35 | Live Valid Execution & On-Chain Evidence Anchoring (**Evidence Explorer / Execution Detail**)
- **Show:** Navigate to **Evidence Explorer** -> switch mode to **Research Execution Bundle** -> select the seeded execution (`hexec_...`).
- **Explain & Click:**
  - In `run_e2e_demo.py` (or live in UI via `Anchor Evidence Digest on Blockchain`), MANTLE verifies the Ed25519-signed credential (`cred_demo_researcher_01`), confirms on-chain non-revocation on `MantleTrustRegistry`, runs the isolated MCP tool check, exports a canonical SHA-256 evidence bundle, and anchors the digest on-chain via the isolated `ATTESTOR_ROLE` writer service (`:8556`).
  - Click **Reverify Evidence** -> point to **`VERIFIED`** (`Block #5`, matching canonical SHA-256 digest `on-chain` vs `computed`).

### 0:35 – 0:55 | Instant Cryptographic Tamper Detection (**Evidence Explorer -> Manual Verification**)
- **Show:** Click **Download Evidence Bundle** (or use the copied JSON in the **Manual Bundle Verification** panel), alter 1 field (e.g., modify `post_execution_summary`), and even update `bundle_digest` cleanly to simulate a sophisticated forged report.
- **Click:** **Verify Bundle Against Blockchain**.
- **Point out:** **`MISMATCH`** triggers immediately! The forged copy's recomputed SHA-256 digest does not match the immutable `bytes32` commitment stored on `MantleTrustRegistry`, while the original DB record and export remain completely untouched.

### 0:55 – 1:15 | Fail-Closed Revocation & Policy Enforcement (**CLI / Test Proof + Admin & Audit**)
- **Show / Explain:** Run or display output from the 5-scenario E2E suite:
  ```powershell
  python -m pytest apps/api/tests/test_web3_trust_day4_e2e.py -v
  ```
- **Highlight:**
  1. **Revoked Credential -> Zero Side Effects:** Revoking `cred_demo_researcher_01` on-chain causes `ToolGateway` to fail closed with `WEB3_CREDENTIAL_REVOKED` before touching the MCP server.
  2. **Chain Outage -> Fail Closed + Clean Recovery:** Killing Hardhat EVM causes `WEB3_REGISTRY_UNAVAILABLE` (zero MCP side effects); restarting & redeploying recovers seamlessly.
  3. **Valid Credential + Policy Denial:** A valid on-chain credential with broader Web3 scope is STILL blocked (`TASK_MANDATE_DENIED`) when `TaskMandate(payments_authorized=False)` forbids payment execution.

### 1:15 – 1:30 | Security Boundaries & Honest Scope
- **Show:** **Admin & Audit** showing immutable hash-chained events (`WEB3_EVIDENCE_ATTESTED`).
- **Summarize cleanly:**
  - Read-only verifier (`:8555`) holds zero signing keys; `ATTESTOR_ROLE` (`:8556`) is strictly separated from `DEFAULT_ADMIN_ROLE` and `ISSUER_ROLE` and locked to `POST /attestations`.
  - Runs strictly on local Hardhat EVM (`31337`); on-chain digest verification proves commitment consistency, not off-chain execution truthfulness or public decentralized consensus.

---

## Clean Teardown After Demo

```powershell
.\release\hackathon\stop_demo.ps1
```
