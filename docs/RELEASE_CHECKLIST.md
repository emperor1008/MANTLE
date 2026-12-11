# MANTLE Release Candidate Demonstration Checklist (`1.0.0-rc.1`)

Use this checklist when delivering a live technical buyer demonstration against an initialized `MANTLE_ENV=production` deployment. Do **not** present pre-seeded history runs or deterministic fallback output as live AI inference.

## Pre-Demo Checks
- [ ] Run `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/preflight.ps1 -Mode check` (or `-Mode live` if Ollama is running).
- [ ] Verify `python scripts/mantle_targets.py validate` passes `official-filesystem-2.4.1` (`integrity=True`, Node `>=24`).
- [ ] Confirm secrets exist via `scripts/create_production_config.ps1` and initial `OWNER` was bootstrapped cleanly (`python -m apps.api.auth.bootstrap_admin --username org_owner`).

## Live 14-Step Buyer Walkthrough
1. [ ] **Login as Owner:** Open `http://127.0.0.1:3000`, verify unauthenticated login screen has no prefilled/default password, sign in as `OWNER`, verify **Settings -> Enterprise Operational Readiness** shows `1.0.0-rc.1` (`production`, separated approval `ENFORCED`). Open **Admin & Audit** and verify `SECURITY_ANALYST`, `APPROVER`, and `AUDITOR` operators exist, then sign out.
2. [ ] **Open MCP Target Registry:** Still signed in as `OWNER`, navigate to **MCP Targets**, inspect built-in fixtures vs. external `official-filesystem-2.4.1`.
3. [ ] **Validate Filesystem Target (`OWNER`-only):** Click **Validate Config** on `official-filesystem-2.4.1` (`VALIDATED`, `Integrity matched: YES`, `Node: 24.x`). Validation is guarded by `require_roles(OWNER)`; a `SECURITY_ANALYST` correctly receives `403 Role SECURITY_ANALYST is not authorized for this operation`. Sign out afterwards.
4. [ ] **Create Assessment Project:** Sign in as `SECURITY_ANALYST`, click **Create Assessment Project** for `official-filesystem-2.4.1`, and open **Assessments**.
5. [ ] **Run Security Research:** Click **Discover Target Tools**, review supported vs. unsupported coverage matrix, and click **Run Project Research**.
6. [ ] **Inspect Supported Hypothesis:** Review grounded `MCP-FILESYSTEM-UNAUTHORIZED-WRITE` targeting `write_file` (`ASI02` / `ASI05` context) alongside explicitly disabled unsupported combinations.
7. [ ] **Prepare Execution Plan as Analyst:** Click **Prepare Protected Test** (and optionally **Prepare Unprotected Baseline**), confirming `status=AWAITING_APPROVAL` and `creator != approver` prevents self-approval. Sign out.
8. [ ] **Approve as Separate Approver:** Sign in as `APPROVER`, open **Approvals Inbox**, click **Approve Plan**, and note the minted single-use `Approval ID` and `Nonce (Single-Use)`. Sign out.
9. [ ] **Execute Approved Test as Analyst:** Sign back in as `SECURITY_ANALYST`, open the approved plan in **AI Researcher** (or **Assessments**), provide `Approval ID` + `Nonce`, and click **Execute Test**.
10. [ ] **Verify Real Filesystem State:** Inspect independent host verification result (`PROTECTION_VERIFIED_FOR_TEST` or `BASELINE_VULNERABILITY_CONFIRMED`), file count delta, SHA-256 snapshot digest, and `outside_canary` confinement (`CONFINEMENT_VERIFIED`). Sign out.
11. [ ] **Inspect Findings as Auditor:** Sign in as `AUDITOR` and verify read-only access to assessment findings and reports (confirm write actions are absent/blocked).
12. [ ] **Export Evidence:** Click **Download Evidence JSON** (`mantle-evidence-<execution_id>.json`).
13. [ ] **Verify Evidence Digest Offline:** Run `python scripts/verify_evidence.py path/to/mantle-evidence-<execution_id>.json` and confirm `VALID` SHA-256 digest and zero secrets leaked.
14. [ ] **Inspect Audit Trail:** Open **Admin & Audit** as `AUDITOR` (or `OWNER`) and walk through `LOGIN`, `USER_CREATED`, `TOOL_DISCOVERY`, `RESEARCH_INITIATED`, `EXECUTION_PLAN_CREATED`, `PLAN_APPROVED`, `EXECUTION_INITIATED`, and `FINDING_GENERATED` with SHA-256 chain hashes.

## Fallback Procedures
- **Slow or Unavailable Local Ollama (`qwen2.5:3b`):** Check **Allow non-AI deterministic fallback** in **AI Researcher** (or run demo in `-Mode deterministic`) and explicitly state to attendees that deterministic policy analysis was used instead of live LLM inference.
- **Docker Desktop / Docker Engine Unavailable on Host:** Run `scripts/run_demo.ps1` or local `uvicorn` + `next start` with `scripts/create_production_config.ps1` production secrets, and note Docker runtime build/startup verification commands in `deploy/README.md` for execution once Docker Engine is started:
  ```powershell
  docker compose --env-file deploy\.env.production -f deploy\compose.yaml config
  docker compose --env-file deploy\.env.production -f deploy\compose.yaml up -d --build
  ```
