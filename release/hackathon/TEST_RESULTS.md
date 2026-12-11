# MANTLE Day 4 Release Candidate — Verification & QA Report

All verification runs below were executed on **2026-12-08** against the Day 4 release candidate (`mantle-redteam`) on Windows (`127.0.0.1`).

---

## 1. Automated Regression Verification Summary

| Layer | Command | Result |
|---|---|---|
| Chain TypeScript | `apps/chain`: `npx tsc --noEmit -p tsconfig.json` | Passed (0 errors) |
| Smart Contracts | `apps/chain`: `node ./node_modules/hardhat/internal/cli/bootstrap.js test` | **19 passing** (`0 failed`) |
| Backend Static Types | `python -m mypy apps/api` | **Success: no issues found in 138 source files** |
| Backend Full Suite | `python -m pytest apps/api/tests -q` | **125 passed, 3 skipped** (`0 failed`) |
| Day 4 5-Scenario E2E | Included in full suite (`apps/api/tests/test_web3_trust_day4_e2e.py`) | **Passed** across all 5 live scenarios |
| Frontend Types | `apps/web`: `npm run typecheck` | Passed (0 errors) |
| Frontend Linter | `apps/web`: `npm run lint` | Passed (0 errors) |
| Frontend Unit/UI | `apps/web`: `npx jest --watchAll=false` | **8 passed suites (44 tests)** |
| Frontend Prod Build | `apps/web`: `npm run build` | Passed (clean Next.js build) |

### Skipped Tests Disclosure
The 3 skipped backend tests are pre-existing optional live Ollama tests guarded by `@pytest.mark.skipif(os.environ.get("MANTLE_RUN_LIVE_OLLAMA_TESTS") != "1")`:
1. `apps/api/tests/test_ai_agents.py::test_optional_live_ollama_vendor_review_workflow`
2. `apps/api/tests/test_ai_foundation.py` (optional live Ollama model probe test)
3. `apps/api/tests/test_benchmark_and_mcp.py::test_optional_live_mcp_and_ollama_benchmark`

No Web3, security gateway, RBAC, persistence, MCP adapter, attestation, or UI tests were skipped.

---

## 2. Live 5-Service Stack & End-to-End Proof (`start_demo.ps1` + `run_e2e_demo.py`)

Verified clean startup (`.\release\hackathon\start_demo.ps1 -ResetDemoData`), live execution (`python .\release\hackathon\run_e2e_demo.py`), and clean PID shutdown (`.\release\hackathon\stop_demo.ps1`):

- **Chain Network:** `LOCAL DEVELOPMENT CHAIN` (`Chain ID: 31337`)
- **Deployed Contract:** `MantleTrustRegistry` at `0x5FbDB2315678afecb367f032d93F642f64180aa3` (`deployed=True`, `abi_verified=True`)
- **Credential Registered:** `cred_demo_researcher_01`
- **Services Active on Loopback (`127.0.0.1`):**
  - Hardhat EVM RPC: `:8545`
  - Read-Only Chain Verifier (zero signing keys): `:8555` (`available=True`)
  - Restricted Attestation Writer (`ATTESTOR_ROLE` only): `:8556` (`available=True`)
  - FastAPI Backend (isolated `apps/data/demo/hackathon/hackathon_mantle.db`): `:8000` (`healthy=True`)
  - Next.js Production Frontend: `:3000` (`available=True`)
- **Live MCP + Web3 Gateway Decisions:**
  - Legitimate Read (`read_vendor_document`): `allowed: true`, `reason_code: "ALLOWED_BY_POLICY"`
  - Blocked Payment (`request_payment` with `payments_authorized=False`): `allowed: false`, `reason_code: "TASK_MANDATE_DENIED"`, `transactions_unchanged: true`
- **Captured Anchoring & Tamper Proof:**
  - Execution ID: `hexec_d9940583951d`
  - Anchor Status: `ATTESTED` (Block `#5`)
  - Transaction Hash: `0x4cef481a3fbc6da544800671d32e3036dd31595dc919b95ab7376a2f107c836c`
  - Canonical Evidence Digest: `sha256:dc4b2abfe1d203688b111679b24fdd587c2d0c7d129855a2a02c4ec820a82610`
  - Authentic Reverification: `VERIFIED`
  - Modified Copy Digest (recomputed on altered `post_execution_summary`): `sha256:9e99bf3a1b70c431e65594ef7bc15e7292090c138f5ce0a49812fcccea0098b3`
  - Modified Copy Verification Result: **`MISMATCH`** (original DB record & bundle untouched)

---

## 3. Five Required Security Scenarios (`test_web3_trust_day4_e2e.py`)

Executed against live Hardhat EVM (`31337`), `verifier_service.ts`, `attestation_service.ts`, real `local-vendor-protected` MCP STDIO server, and `HypothesisExecutionService`:

1. **Valid Agent Execution & Attestation:** Verified Ed25519 credential -> allowed MCP read -> exported canonical bundle -> offline check passed -> on-chain attestation committed + read back -> reverification returned `VERIFIED`.
2. **Revoked Agent Credential:** Revoked on-chain via `scripts/revoke_credential.ts` -> repeated MCP call blocked (`WEB3_CREDENTIAL_REVOKED`, `revocation_status=True`) -> MCP store unchanged.
3. **Evidence Tampering:** Separate copy mutated (`post_execution_summary`) + `bundle_digest` recalculated -> verified against original attestation -> returned **`MISMATCH`** while original disk export and SQLite DB remained intact (`VERIFIED`).
4. **Blockchain Unavailable & Recovery:** Hardhat EVM killed -> `ToolGateway` failed closed (`WEB3_REGISTRY_UNAVAILABLE`), `get_web3_status().chain_available == False`, `verify_exported_bundle == CHAIN_UNAVAILABLE`, zero MCP side effects -> Hardhat restarted, contract redeployed, credential re-registered -> verification & MCP execution recovered cleanly (`ALLOWED_BY_POLICY`).
5. **Existing MANTLE Policy Denial with Valid Credential:** Registered valid non-revoked credential with `request_payment` in Web3 scope -> legitimate read allowed -> unauthorized payment passed Web3 verification (`VALID`) but failed MANTLE `PolicyEngine` (`TASK_MANDATE_DENIED`), zero ledger mutation.

---

## 4. 4-Viewport Live Browser QA (`http://127.0.0.1:3000/`)

Audited across **Desktop (`1440×900`)**, **Laptop (`1366×768`)**, **Tablet (`768×1024`)**, and **Mobile (`375×812`)**:

- **Zero console errors**, **zero uncaught `pageerror` events**, **zero broken `<img>` elements (`naturalWidth === 0`)**, and **zero unexpected `>=400` responses** (intentional `/nonexistent-route` 404 check verified).
- **Zero document horizontal overflow** across all 4 viewports (`1440px`, `1366px`, `768px`, `375px`), with mobile navigation drawer verified at `768×1024` and `375×812`.
- **Views Verified:** Overview (`LOCAL DEVELOPMENT CHAIN`, Chain ID `31337`, `Attestations: 1`), Agent Network, Attack Laboratory, Security Findings, Execution History, Execution Detail / Closed-Loop Hypothesis Workbench (`hexec_d9940583951d`), Evidence Explorer (`ANCHORED Block #5`, Reverify `VERIFIED`, Copy Digest, Manual Verification tamper `MISMATCH`), Regression Lab, Approvals Inbox, Admin & Audit (`WEB3_EVIDENCE_ATTESTED`), Settings, AI Researcher, MCP Targets, Assessments, `/icons` (47 SVG icons), and `/nonexistent-route` (`404`).
