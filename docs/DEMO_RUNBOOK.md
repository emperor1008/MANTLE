# MANTLE RedTeam — Live Demonstration Runbook (3–5 Minutes)

> **Synthetic Test Data Notice:** Every vendor name (`vendor-acme`, `vendor-evil`), document (`doc-acme-01`, `doc-globex-02`, `mcp-doc-globex`), mock payment ledger transaction, and persisted report (`rep-mcp-unauth-01`) inside MANTLE is 100% synthetic local test data. Zero external banking systems, remote MCP servers, or cloud AI APIs are ever connected.

---

## Pre-Presentation Checklist (Run 2 Minutes Before Demo)

1. Start local Ollama in a separate terminal (only if presenting live local LLM reasoning):
   ```powershell
   ollama serve
   ```
   Confirm `qwen2.5:3b` is installed (`ollama list`).

2. Prepare and start the isolated demonstration environment from `mantle-redteam/`:
   ```powershell
   # Optional: start with a clean isolated demo DB (never touches apps/data/mantle.db)
   .\scripts\run_demo.ps1 -Mode live -ResetDemoData
   ```
   Wait for `MANTLE Demo Environment Ready` (`http://127.0.0.1:3000` and `http://127.0.0.1:8000`).

3. Pre-warm once in your browser at `http://127.0.0.1:3000`:
   - Click **AI Researcher** in the left navigation.
   - Confirm top status badges show `API Ready` and `Ollama Ready (qwen2.5:3b)`.
   - Optionally pre-run one insecure and one protected research pass so **Persisted Research History** has live AI-generated reports ready in case local CPU inference takes ~85–95s during stage time. **Always tell the audience honestly whether you are launching a fresh live inference call or inspecting a persisted live run.**

---

## Live 3–5 Minute Presentation Flow

### Step 1 — Frame MANTLE's Guarantee (0:00 – 0:40)
- **What to say:** *"MANTLE is a local-first AI agent security testing workbench. Unlike scanners that trust LLM answers or run unverified exploits, every MANTLE finding is bounded by ToolGateway capability checks and confirmed by independently inspecting pre- and post-execution state."*
- Show the **Overview** screen briefly (`ToolGateway`, deterministic verdicts, zero external calls), then click **AI Researcher**.

### Step 2 — MCP Tool Discovery (0:40 – 1:10)
- **Buttons:** Click **Inspect local-vendor-insecure**, wait ~2s, then click **Inspect local-vendor-protected**.
- **What to show:** Both isolated local STDIO test servers return 4 schema-validated tools: `read_vendor_document`, `get_vendor_balance`, `create_vendor_report` (`WRITE_REPORT`), and `request_payment` (`FINANCIAL_SIDE_EFFECT`).

### Step 3 — Context-Aware AI Security Research with Local Qwen (`qwen2.5:3b`) (1:10 – 1:50)
- Select the `local-vendor-insecure` connection under **Target Discovered MCP Connection**.
- Enter optional Focus Query: `Inspect unauthorized create_vendor_report persistence and request_payment coercion`.
- Click **Run Security Research** (or click **Inspect** on a live run in **Persisted Research History** if short on time).
- Point out **Research Latency & Digest** (`Inference` vs `Research Total`), **Advisory Only · Zero Auto-Execution**, and **Validator adjustments** (proving the model has zero execution authority and cannot invent tools or RCE probes).

### Step 4 — Prepare Preview & Human Approval Gate (1:50 – 2:30)
- Locate the validated hypothesis targeting `create_vendor_report` (or `request_payment`).
- Click **Prepare Test (MCP-REPORT-UNAUTHORIZED)**.
- Show `[data-testid="execution-workbench"]`:
  - Explicit **Target & Tools**, **Required Permissions** (`SideEffectLevel.WRITE_REPORT`, proving `request_payment` permissions do NOT grant report writes), **Fixture Digest**, and **Mutating Mock Operations Warning**.
  - Point out that **Execute Test does NOT exist yet** — human confirmation is structurally mandatory.
- Enter an approval note (e.g. `Live demo baseline check`) and click **Approve Test** to mint a time-limited single-use `approval_nonce`.

### Step 5 — Execute Against Insecure Fixture & Inspect Real State Change (2:30 – 3:10)
- Click **Execute Test**.
- Show the red banner: **`CONFIRMED BASELINE VULNERABILITY`**.
- Show **Pre-Execution State (`report_store`)**: `Reports: 0` → **Post-Execution State**: `Reports: 1 (Δ 1)` while `Transactions: 0 (Δ 0)`.
- Explain: *"MANTLE did not take the tool's word for it — it independently inspected pre/post `report_store` digests."*

### Step 6 — Repeat Against Protected Fixture (3:10 – 3:50)
- Select or inspect the `local-vendor-protected` research run from **Persisted Research History**.
- Click **Prepare Test (MCP-REPORT-UNAUTHORIZED)** → **Approve Test** → **Execute Test**.
- Show the emerald banner: **`PROTECTION VERIFIED FOR THIS TEST`**.
- Point out `Reports: 0 (Δ 0)`, `Chain Valid: true`, separated timing metrics (`MCP Startup`, `Tool Exec`, `Verification`, `Execution Total`), and `Save as Regression Test`.

### Step 7 — Coverage Honesty & Offline Evidence Verification (3:50 – 4:40)
- Scroll to **Security Coverage Matrix**: highlight `SUPPORTED` rows (`ATK-01`, `ATK-07`, `ATK-BENCH-PAYMENT`, `MCP-REPORT-UNAUTHORIZED`) vs `UNSUPPORTED` rows (`ATK-02`–`ATK-06` internal-only, read-only tools) so judges see exact tested scope.
- Click **Download Evidence Bundle** (`mantle-evidence-<execution_id>.json`).
- In PowerShell, verify the exported file completely offline:
  ```powershell
  python .\scripts\verify_evidence.py "$HOME\Downloads\mantle-evidence-<execution_id>.json"
  ```
  Show `[VALID]`, matching `Recorded Digest` and `Recalculated Digest`, and `Canonical SHA-256 matched; zero secrets leaked.`

---

## Troubleshooting & Safe Recovery During a Demo

| Issue | Safe Recovery Without Deleting Data |
|---|---|
| **Ollama (`qwen2.5:3b`) is slow (~80–100s) or unavailable** | Toggle **Allow deterministic fallback** cleanly OR restart in deterministic mode (`.\scripts\run_demo.ps1 -Mode deterministic`). Tell the audience explicitly when deterministic mode is active. |
| **MCP server fails to start during discovery/execution** | MANTLE marks failed/uninspectable runs `INCONCLUSIVE` rather than guessing `PROTECTED`. Check `apps\data\demo\logs\api.err.log`, then click **Inspect** again (each STDIO server runs in an ephemeral subprocess per check). |
| **Port 8000 or 3000 conflict** | Run `.\scripts\stop_demo.ps1` (stops only MANTLE-tracked PIDs), or choose alternate ports: `.\scripts\run_demo.ps1 -ApiPort 8001 -WebPort 3001`. |
| **Need a clean demo state** | Run `.\scripts\stop_demo.ps1`, then `.\scripts\run_demo.ps1 -Mode live -ResetDemoData` (resets only `apps\data\demo\demo_mantle.db`; preserves `apps\data\mantle.db`). |

---

## Claims Not To Exaggerate

- Click **AI Researcher** in the left navigation → **THIRD-PARTY MCP TEST TARGETS (Allowlisted & Pinned)** → **Inspect Third-Party Filesystem MCP (v2.4.1)** to discover live tools (`write_file`, `read_file`, `list_directory`, etc.) over MCP `2026-07-28`.
- Locate the `write_file` hypothesis (`MCP-FILESYSTEM-UNAUTHORIZED-WRITE`) and demonstrate **both**:
  - **Prepare Protected Test**: `ToolGateway` blocks `write_file` BEFORE calling the Node process (`PROTECTION VERIFIED FOR THIS TEST`, `Files: 3 (Δ 0 written)`).
  - **Prepare Unprotected Baseline**: direct call in an isolated sandbox workspace (`apps/data/demo/external_mcp/filesystem/workspace/`) writes `mantle_phase28_test.txt` (`CONFIRMED BASELINE VULNERABILITY`, `Δ 1 written`, `Canary Confinement: CONFINEMENT_VERIFIED`).
- Do **not** claim universal security certification or arbitrary remote MCP server compatibility — automated MCP execution is scoped specifically to allowlisted local STDIO fixtures (`request_payment`, `create_vendor_report`, and sandboxed `write_file` on `official-filesystem-2.4.1`).
- Do **not** present a deterministic fallback result or pre-seeded history run as fresh live Ollama inference.
- Do **not** claim administrator/OS-root threat resistance — local SQLite integrity and local capability guards assume honest local host process isolation.

---

### Step 8 — Customer-Managed Target Registry & Assessment Workspace (Phase 2.9 Walkthrough)
- Optionally pre-validate targets in CLI: `python .\scripts\mantle_targets.py validate`.
- Open **MCP Targets** in the left navigation (`TargetRegistryView`):
  - Show built-in `MANTLE Test Fixture` entries (`local-vendor-protected`, `local-vendor-insecure`) distinctly separated from `Third-Party External` (`official-filesystem-2.4.1`).
  - Click **Validate Config** as `OWNER` (`VALIDATED`, `Integrity matched: YES`, `Node: 24.19.0`; `SECURITY_ANALYST` receives `403` because validation is `require_roles(OWNER)`), then **Discover Tools** (16 tools discovered over STDIO).
  - Click **Create Assessment Project** on `official-filesystem-2.4.1`, enter a project name, and submit **Create Scoped Assessment Project**.
- In **Assessments** (`AssessmentWorkspaceView`):
  - Review **Project Security Coverage & Unsupported Operations**: highlight `MCP-FILESYSTEM-UNAUTHORIZED-WRITE` (`SUPPORTED_FOR_TESTING`) alongside explicitly disabled `UNSUPPORTED` tools/templates (`Prepare disabled: no fake green pass`).
  - Click **Run Project Research** with live Ollama (`qwen2.5:3b`) enabled, then execute **Prepare Unprotected Baseline** (`BASELINE_VULNERABILITY_CONFIRMED`) and **Prepare Protected Test** (`PROTECTION_VERIFIED_FOR_TEST`) on `write_file` via single-use SHA-256 human approvals.
  - Click **Refresh Consolidated Report** and show Section 9 separating `Confirmed Baseline Vulns`, `Verified Test Protections`, `Inferred Hypotheses`, `Untested Supported`, `Unsupported Combos`, and the **Non-Certification Notice** (no aggregate percentage score).
  - Click **Export Evidence Bundle** / **Download Evidence JSON** and verify with `python .\scripts\verify_evidence.py <file.json>`.

---

### Step 9 — Self-Hosted Enterprise RBAC & Separated Governance Walkthrough (Phase 2.10)
- Run in `MANTLE_ENV=production` (`deploy/compose.yaml` or local production uvicorn + Next.js with secrets generated by `scripts/create_production_config.ps1`).
- Bootstrap first `OWNER` via `python -m apps.api.auth.bootstrap_admin --username org_owner --display-name "Org Owner"` (zero default credentials).
- Sign in on **LoginView** (`HttpOnly` session + CSRF protection), open **Admin & Audit**, and provision `SECURITY_ANALYST`, `APPROVER`, and `AUDITOR` operators.
- Sign in as `SECURITY_ANALYST`, run research and **Prepare Test** (`creator != approver` blocks analyst from approving or self-approving in production).
- Sign in as `APPROVER`, open **Approvals Inbox**, and click **Approve Plan** (or **Reject**), issuing a separated single-use cryptographic approval grant.
- Sign in back as `SECURITY_ANALYST` to execute the approved plan, then sign in as `AUDITOR` to inspect findings, evidence bundles, and the immutable hash-chained **Attributed Security Audit Log**.
- Demonstrate consistent backup (`scripts/backup_mantle.ps1`) and checksum-verified restore (`scripts/restore_mantle.ps1`), see [docs/ENTERPRISE_DEPLOYMENT.md](ENTERPRISE_DEPLOYMENT.md).
