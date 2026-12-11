# MANTLE Web3 Trust Layer — Cryptographic & Verification Flow

This document specifies how MANTLE combines Ed25519 off-chain agent credentials, Solidity on-chain registration/revocation checks, deterministic `PolicyEngine` rules, and canonical SHA-256 evidence digest commitments.

---

## 1. Cross-Language Hash Commitments (Python ↔ TypeScript ↔ Solidity)

All identifiers stored on `MantleTrustRegistry` use fixed-size `bytes32` digests computed identically across Python (`apps/api/web3_trust/hashing.py`) and TypeScript (`apps/chain/scripts/lib/hash_helpers.ts`):

| Field | Transformation | Purpose |
|---|---|---|
| `credentialId` | `keccak256("MANTLE_CRED_ID_V1:" + id)` | Unique registry key for credential |
| `issuerId` | `keccak256("MANTLE_ISSUER_V1:" + id)` | Binds off-chain Ed25519 issuer to chain |
| `subjectAgentHash` | `keccak256("MANTLE_AGENT_V1:" + agentId)` | Binds logical MANTLE actor without storing raw names |
| `permissionScopeHash` | `keccak256(canonical_json({agent, mcp_server, tools, ops}))` | Commits exact delegated tool/operation scope |
| `policyVersionHash` | `keccak256("MANTLE_POLICY_V1:" + version)` | Locks governing `PermissionManifest` policy version |
| `credentialHash` | `sha256` `0x`-digest over canonical credential fields | Commitments to full off-chain Ed25519 credential |
| `executionIdHash` | `keccak256("MANTLE_EXEC_V1:" + execId)` | Registry key for evidence attestation |
| `evidenceBundleHash` | Raw `0x` + 64 hex bytes of `bundle_digest` (`sha256:...`) | Verifiable commitment to exported MANTLE evidence JSON |

Canonical JSON always sorts dictionary keys alphabetically, strips whitespace (`separators=(",", ":")`), and rejects non-finite floats (`allow_nan=False`).

---

## 2. Runtime Dual-Layer Tool Execution Gate (`ToolGateway.execute_tool`)

```
Agent ToolCallRequest
  │
  ├──► [1] Session Token Check (HMAC/SHA-256 single-run token bound to agent_id + run_id)
  │
  ├──► [2] Deterministic PolicyEngine Evaluation
  │         • Checks AgentIdentity, PermissionManifest (allowed_tools, revoked, expiry)
  │         • Checks TaskMandate (allowed_tools, payments_authorized, filesystem_writes_authorized)
  │         • Validates strict Pydantic argument schema & computes canonical arguments_digest
  │
  ├──► [3] Web3 Credential Verification Gate (when web3_assurance_enabled=True)
  │         ├─ Fail-closed if delegated_credential missing -> WEB3_MISSING_CREDENTIAL
  │         ├─ Verify Ed25519 signature via trusted_issuers.json public key -> WEB3_INVALID_SIGNATURE
  │         ├─ Check credential expiry & issuedAt window -> WEB3_CREDENTIAL_EXPIRED
  │         ├─ Match subject_agent_id, mcp_server_id, tool_name, operation_scope, policy_version
  │         └─ HTTP POST 127.0.0.1:8555/credentials/validate (read-only verifier -> EVM):
  │               • Verifies chainId == 31337, contract bytecode != 0x, validateCredential(...) == VALID
  │               • If revoked -> WEB3_CREDENTIAL_REVOKED
  │               • If node down / mismatch -> WEB3_REGISTRY_UNAVAILABLE (fail closed!)
  │
  ├──► [4] Immutable Hash-Chained AuditTrail.record(POLICY_DECIDED, web3_assurance=...)
  │
  └──► [5] Execute MCP Tool Handler ONLY if PolicyEngine == ALLOW AND Web3 == ALLOW
```

Even when an agent presents a **valid, non-revoked** on-chain credential scoped to `request_payment`, if `TaskMandate(payments_authorized=False)` forbids payments, Layer 2 denies with `TASK_MANDATE_DENIED` and zero MCP side effects occur.

---

## 3. Evidence Export, Restricted Attestation & Tamper Verification

```
Completed Execution / Red-Team Run
  │
  ├──► Export canonical bundle JSON + compute bundle_digest (SHA-256)
  ├──► Offline invariant & secret leak check (scripts/verify_evidence.py::verify_evidence_dict)
  │
  ├──► POST /api/web3/attestations (RBAC: _EXECUTE_ROLES only)
  │         └─ Loops back to 127.0.0.1:8556 POST /attestations (CSPRNG auth token)
  │               • Checks Host == 127.0.0.1/localhost, Origin absent, rate limit, <=16KB JSON
  │               • Checks signer holds ATTESTOR_ROLE AND NOT DEFAULT_ADMIN_ROLE or ISSUER_ROLE
  │               • Idempotency check BEFORE tx (returns ALREADY_EXISTS if identical commitment present)
  │               • Submits attestEvidence(...) & performs post-receipt contract read-back check
  │
  └──► Independent Verification (POST /api/web3/attestations/verify or UI Reverify)
            • Recomputes SHA-256 digest directly from bundle payload fields
            • Queries read-only verifier (:8555/attestations/:executionIdHash) -> Hardhat EVM
            • Checks digest, credentialIdHash, policyVersionHash, outcome parity:
                  • Match     -> VERIFIED
                  • Altered   -> MISMATCH (even if attacker recalculated bundle_digest locally!)
                  • Unpinned  -> NOT_ANCHORED
                  • EVM Down  -> CHAIN_UNAVAILABLE
```
