# MANTLE Architecture & Web3 Trust Layer Lineage

This document maps the architecture of **MANTLE — AI Agent Security Testing & Verification Platform**, strictly distinguishing the pre-existing core platform from the four-day Hackathon Web3 Trust Layer additions.

---

## 1. Pre-Existing MANTLE Core Platform (Phases 1 – 3.1)

The complete security testing and verification engine existed prior to the Web3 track and was preserved intact:

- **Deterministic Runtime Guardrails (`apps/api/security/`)**:
  - `ToolGateway`: Single mediated execution boundary authenticating single-run agent sessions, binding `GatewayBindable` stores, computing canonical argument digests (`sha256` over sorted JSON), recording tamper-evident hash-chained `AuditTrail` events, and executing tools only on explicit `ALLOW`.
  - `PolicyEngine`: Enforces `AgentIdentity`, `PermissionManifest` (allowlists, revocation, expiry, side-effect flags), and `TaskMandate` (`payments_authorized`, `filesystem_writes_authorized`, delegation depth).
- **Isolated Target Simulation & Real MCP Integration (`apps/api/mcp_integration/`, `apps/api/mcp_test_server/`)**:
  - `IndependentMCPStore`, `LocalMCPStdioClient`, `MCPDiscoveryInspector`, and `SafeMCPExecutionAdapter` mediating STDIO Model Context Protocol calls with per-run HMAC-SHA256 mediation secrets.
- **Red-Team Runner, Benchmarks & AI Researcher (`apps/api/redteam/`, `apps/api/benchmark/`, `apps/api/researcher/`)**:
  - Safe deterministic attack fixtures, baseline-vs-protected regression benchmarks, AI Researcher hypothesis planner/human-approval workflow (`PlanApprovalRequest`, cryptographic single-use `approval_nonce`), and `HypothesisExecutionService` exporting verified `ExportedExecutionEvidenceBundle` JSON with offline verification via `scripts/verify_evidence.py`.
- **Enterprise Backend, RBAC & Next.js UI (`apps/api/main.py`, `apps/web/`)**:
  - FastAPI REST API backed by isolated SQLite persistence (`apps/api/db.py`), Argon2id auth, CSRF/cookie sessions, 4-role RBAC (`admin`, `operator`, `analyst`, `auditor`), and multi-view cybersecurity UI with bespoke hand-drawn SVG iconography (`apps/web`).

---

## 2. Web3 Trust Layer Extensions (Days 1 – 4)

The Web3 Trust Layer complements MANTLE's existing policy and evidence engine as an opt-in cryptographic verification and commitment layer (`MANTLE_WEB3_ASSURANCE_ENABLED=true`):

### Day 1 — Blockchain Trust Registry (`apps/chain/`)
- `contracts/interfaces/IAgentCredentialVerifier.sol` & `contracts/MantleTrustRegistry.sol`:
  - Solidity `0.8.24` smart contract compiled with Hardhat on local EVM (`chainId 31337`).
  - Role separation using OpenZeppelin `AccessControl`: `DEFAULT_ADMIN_ROLE` (governance only), `ISSUER_ROLE` (register/revoke agent credentials), `ATTESTOR_ROLE` (append-only evidence attestation).
  - Stores compact `bytes32` hashes (never raw prompts, PII, secrets, or off-chain private keys).
- Deployment & Lifecycle Scripts (`apps/chain/scripts/`):
  - `deploy.ts`, `configure_roles.ts`, `register_credential.ts`, `validate_credential.ts`, `revoke_credential.ts`, `attest_evidence.ts`, `read_attestation.ts`, and `lib/hash_helpers.ts`.

### Day 2 — Live Agent Identity Verification & Gateway Integration (`apps/api/web3_trust/`, `apps/chain/service/verifier_service.ts`)
- **Ed25519 Off-Chain Credentials (`apps/api/web3_trust/credentials.py`, `hashing.py`)**:
  - Canonical payload serialization, Ed25519 keypair issuance (`scripts/issue_demo_web3_credential.py`), and domain-matched `keccak256` / `sha256` `bytes32` hashing matching TypeScript helpers bit-for-bit.
- **Read-Only Blockchain Verifier Microservice (`apps/chain/service/verifier_service.ts`, `:8555`)**:
  - Loopback-bound HTTP server holding **no wallet or private keys**. Exposes `/health`, `/chain/status`, `/credentials/validate`, `/credentials/:id/revocation`, and `/attestations/:executionIdHash`.
  - Verifies expected `chainId` (`31337`), contract bytecode presence (`getCode !== "0x"`), and ABI functions before trusting any RPC response.
- **Gateway Fail-Closed Enforcement (`apps/api/security/gateway.py`, `apps/api/web3_trust/verifier.py`)**:
  - When enabled (`ToolGateway(..., web3_assurance_enabled=True)` or env opt-in), `ToolGateway.execute_tool` runs `LocalWeb3CredentialVerifier.verify_for_execution`: verifies Ed25519 signature against `trusted_issuers.json`, checks agent/tool/operation scope, expiry, policy version, AND queries `:8555` for on-chain registration and non-revocation.
  - Fails closed (`WEB3_MISSING_CREDENTIAL`, `WEB3_CREDENTIAL_REVOKED`, `WEB3_REGISTRY_UNAVAILABLE`, etc.) while keeping existing non-Web3 internal harnesses (`attacks.py`, `controlled_executor.py`, `benchmark/fixtures.py`, `orchestrator.py`) isolated when testing mock agents.

### Day 3 — Restricted Evidence Attestation & Forensic UI (`apps/chain/service/attestation_service.ts`, `apps/api/web3_trust/attestation.py`, `apps/web/`)
- **Restricted Attestation Writer (`apps/chain/service/attestation_service.ts`, `:8556`)**:
  - Loopback-only (`127.0.0.1`), `Host` header restricted, cross-origin `Origin` requests rejected, CSPRNG bearer/header token validated with SHA-256 constant-time comparison, 16 KB body limit, rate limited.
  - Exposes ONLY `GET /health` and `POST /attestations`. Checks signer holds `ATTESTOR_ROLE` and strictly does NOT hold `DEFAULT_ADMIN_ROLE` or `ISSUER_ROLE`. Performs pre-tx idempotency check and post-tx independent contract read-back verification.
- **Backend Evidence Attestation Service & Endpoints (`apps/api/main.py`)**:
  - `GET /api/web3/status`, `GET /api/web3/agents/{agent_id}/credential`, `GET /api/web3/attestations/{execution_id}`, `POST /api/web3/attestations` (protected by `_EXECUTE_ROLES`), and `POST /api/web3/attestations/verify`.
- **Forensic UI (`apps/web/`)**:
  - Overview chain telemetry card (`LOCAL DEVELOPMENT CHAIN`), Agent Network trust badge/inspector, Execution Detail two-layer policy breakdown, and Evidence Explorer `ANCHORED` / `VERIFIED` / `MISMATCH` / `Technical Hash Commitments` / tamper verification controls.

### Day 4 — Reproducible Release Candidate, E2E Security QA & Docs (`release/hackathon/`, `apps/api/tests/test_web3_trust_day4_e2e.py`)
- `release/hackathon/start_demo.ps1` & `stop_demo.ps1`: Single-command deterministic loopback orchestration with isolated `apps/data/demo/hackathon/` DB/keys, clean PID lifecycle management, and zero printed secrets.
- `release/hackathon/run_e2e_demo.py`: Live walkthrough script printing chain telemetry, gateway decisions, attestation receipt, and tamper detection against the active stack.
- `apps/api/tests/test_web3_trust_day4_e2e.py`: Automated 5-scenario live integration test suite (valid attestation + reverification, credential revocation, bundle tampering, EVM outage + recovery, and MANTLE `PolicyEngine` denial with valid credential).
- Security isolation fix across internal simulation harnesses (`controlled_executor.py`, `benchmark/fixtures.py`, `runtime/orchestrator.py`, `runtime/scenario.py`) to set `web3_assurance_enabled=False` explicitly just like `attacks.py` when running uncredentialed synthetic baselines inside a Web3-enabled environment.
