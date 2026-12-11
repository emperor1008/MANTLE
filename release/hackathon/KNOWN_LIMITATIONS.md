# MANTLE Hackathon Build — Known Limitations & Scope Disclosures

This document states the exact operational boundaries and non-goals of the Day 4 Code Relay 5.0 release candidate. Do not misrepresent these items as production-grade guarantees.

---

## 1. Local Development EVM Only (`chainId 31337`)
- All Web3 credential registrations, revocations, and evidence attestations run against an ephemeral local **Hardhat EVM (`127.0.0.1:8545`, `chainId 31337`)**.
- No public testnet, public mainnet, bridge, or live external RPC network is used.
- Restarting `start_demo.ps1 -ResetDemoData` resets local chain state, re-deploys `MantleTrustRegistry`, and re-registers `cred_demo_researcher_01`. Persisted demo history is stored locally under `apps/data/demo/hackathon/` (`gitignored`).

## 2. No Live Soulverse Chain or Identity Integration
- This prototype implements the AI × Web3 trust layer architecture cleanly within MANTLE without connecting to external Soulverse contracts, wallets, or third-party identity providers.
- Any external chain or Soulverse deployment remains post-hackathon work requiring formal contract audits and external KMS key custody.

## 3. Single Dedicated Local Attestor Key (No Decentralized Consensus)
- Evidence commitments are submitted by a single local Hardhat dev key holding `ATTESTOR_ROLE` inside `apps/chain/service/attestation_service.ts` (isolated via `apps/data/demo/hackathon/web3_keys/attestor_config.json`).
- A `VERIFIED` attestation status proves **consistency between the exported evidence bundle and the bytes32 digest recorded on the local development blockchain** at the time of attestation.
- It does **not** independently prove that the off-chain execution host was free from tampering before digest submission, nor does it establish decentralized multi-validator consensus.

## 4. Loopback & Development Mode Posture
- `start_demo.ps1` runs with `MANTLE_ENV=development` and `MANTLE_AUTH_REQUIRED=false` by default for judge walkthrough speed unless `-AuthRequired` is supplied.
- Verifier (`:8555`), attestor (`:8556`), API (`:8000`), and web UI (`:3000`) bind strictly to loopback (`127.0.0.1`).

## 5. Simulation Harness Boundaries
- Pre-existing synthetic attack/benchmark suites (`apps/api/redteam/attacks.py`, `apps/api/researcher/controlled_executor.py`, `apps/api/benchmark/fixtures.py`, `apps/api/runtime/orchestrator.py`, `apps/api/runtime/scenario.py`) explicitly instantiate internal mock agents (`web3_assurance_enabled=False`) so baseline red-team regression suites remain deterministic when `MANTLE_WEB3_ASSURANCE_ENABLED=true` is configured globally.
- Real Web3 credential-gated MCP enforcement executes whenever `ToolGateway(..., web3_assurance_enabled=True)` is active (verified directly in `test_web3_trust_day2.py`, `test_web3_trust_day4_e2e.py`, and `release/hackathon/run_e2e_demo.py`).

## 6. Minor UI/UX Polish Items Observed During 4-Viewport QA
- Overview's `Application Health` card surfaces `LOCAL DEVELOPMENT CHAIN`, `Chain ID: 31337`, `Registry: DEPLOYED`, `Cred Verifier: AVAILABLE`, attestation count, and latest attested commitment hash; full execution details, full `0x5FbDB...` registry address display, and manual tamper verification live in **Evidence Explorer**, **AI Researcher Execution Workbench**, and **Admin & Audit**.
- Switching views via the sidebar retains scroll position until manually scrolled up (`window.scrollY`).
- Header quick-search box (`Search attack ID, run ID...`) filters red-team attack/run lookups rather than Researcher `hexec_*` IDs (which open from **AI Researcher** or **Evidence Explorer** -> `Research Execution Bundle`).
- Wide forensic tables in Evidence Explorer and Admin & Audit use internal horizontal scroll wrappers at `375×812` so the document viewport maintains zero horizontal overflow.
