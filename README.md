# MANTLE — Agentic AI & MCP Security Verification Platform

**Release Version:** `1.0.0-rc.1` (`Self-Hosted Enterprise Edition`, Phase 3.1 Release Candidate)  
**Runtime Boundary:** Local-first deterministic security runtime · `mcp==2.3.0` · `@modelcontextprotocol/server-filesystem@2.4.1` · Local Ollama (`qwen2.5:3b`)

> [!IMPORTANT]
> MANTLE evaluates bounded security scenarios and configured MCP test targets under controlled conditions. Passing included tests does **not** constitute universal AI security certification. Automated side-effect verification assumes host OS/root integrity.

---

## 1. What MANTLE Does

MANTLE is a self-hosted **agentic AI red-team, runtime authorization, and independent verification platform**. Rather than relying on prompt-only LLM judges or trusting what an AI agent claims it did, MANTLE pairs a deterministic `ToolGateway` and `PolicyEngine` with live MCP tool inspection, bounded adversarial test plans, cryptographic single-use human approvals, and independent host-side state verification.

## 2. Target Customers

- **Application & Product Security Teams** evaluating AI agents and Model Context Protocol (MCP) tool servers before internal rollout.
- **AI Platform & DevSecOps Engineers** needing auditable RBAC, separated human approval gates, and reproducible regression suites for agent tool boundaries.
- **Enterprise Governance & Security Audit Teams** requiring tamper-evident execution trails, non-certification coverage reports, and offline-verifiable evidence bundles.

## 3. Security Problem Solved

Agentic systems routinely fail when untrusted inputs (documents, external tool descriptions, prompt injections) influence high-impact tools without deterministic mediation. Existing prompt filters lack runtime enforcement, and benchmark demos rarely prove whether an attack actually mutated state or was blocked before side effects occurred. MANTLE closes this gap by proving runtime outcomes against real independent state.

## 4. How the Security Workflow Works

1. **Discover (`MCP Targets`):** Inspect built-in fixtures or administrator-validated local Node MCP STDIO targets over Python MCP SDK `2.3.0`, extracting tool schemas and mapping operation categories.
2. **Research (`AI Security Researcher`):** Retrieve grounded references from the local SQLite FTS5 OWASP Agentic 2026 + MANTLE attack knowledge base and generate strict schema-validated, `advisory_only=true` risk hypotheses via local Ollama (`qwen2.5:3b`) or offline deterministic analysis.
3. **Prepare Bounded Plan (`SECURITY_ANALYST` / `OWNER`):** Materialize an immutable, bounded `TestExecutionPlan` tied by SHA-256 `plan_digest` to explicit tool scopes and safety bounds.
4. **Separated Human Approval (`APPROVER` / `OWNER`):** In production (`MANTLE_ENV=production`), the plan creator cannot approve their own plan (`creator != approver`). An `APPROVER` reviews the pending plan in **Approvals Inbox** and mints a short-lived, single-use `approval_id` + nonce bound to `plan_digest`.
5. **Mediated Execution:** The runtime atomically consumes the approval nonce inside SQLite and runs either protected `ToolGateway` enforcement or an explicit isolated baseline comparison.
6. **Independent Side-Effect Verification:** Host-side oracles inspect pre/post payment ledgers, report stores, or SHA-256 host filesystem workspace digests + outside-canary confinement (`CONFINEMENT_VERIFIED`) without relying on LLM self-reports.
7. **Evidence & Audit Export (`AUDITOR`):** Persist results into SHA-256 hash-chained audit logs (`user_attributed_audit_events`) and export JSON bundles verifiable completely offline via [scripts/verify_evidence.py](scripts/verify_evidence.py).

## 5. Supported MCP Integrations

| Target ID | Kind | Purpose & Verification Oracle |
|---|---|---|
| `local-vendor-insecure` | Built-in `mantle_test_fixture` | Demonstrates unguarded baseline behavior (`request_payment`, `create_vendor_report`) with payment ledger and report store state oracles. |
| `local-vendor-protected` | Built-in `mantle_test_fixture` | Demonstrates `ToolGateway`-protected policy enforcement (`PROTECTION_VERIFIED_FOR_TEST`). |
| `official-filesystem-2.4.1` | Pinned `third_party_external` (`@modelcontextprotocol/server-filesystem@2.4.1`) | Managed via [config/mcp_targets.toml](config/mcp_targets.toml) with SHA-256 package inventory verification, Node 24+, disposable workspace confinement, canary file checks, and deterministic verification for `write_file` (`MCP-FILESYSTEM-UNAUTHORIZED-WRITE`). |

Read-only tools (`read_file`, `list_directory`, `get_vendor_balance`, `read_vendor_document`) and unmapped filesystem mutation/destructive tools are explicitly reported as unsupported/non-executable rather than producing fake green passes.

## 6. AI Security Researcher Behavior

The AI Researcher combines local SQLite FTS5 retrieval with local Ollama (`qwen2.5:3b`) structured JSON generation (`advisory_only: true`, `auto_executed: false`). If Ollama is offline or slow, operators can explicitly invoke deterministic analysis fallback, and all reports label whether live AI or deterministic fallback produced them. Prompt sanitization scrubs secret patterns, and no AI output can ever mint capabilities or bypass `ToolGateway`.

## 7. Human Approval & Governance Model

MANTLE enforces four RBAC roles (`OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR`) backed by Argon2id password hashing (`argon2-cffi==23.1.0`), `HttpOnly; SameSite=lax` session cookies, `X-MANTLE-CSRF` double-submit headers, and login rate limiting. Every state-changing plan requires an explicit human decision in `Approvals Inbox` (`Approve` or `Reject`), and single-use nonces reject replay or concurrent consumption (`409 Conflict`).

## 8. Demonstrated Capabilities vs. Out-of-Scope / Future Work

- **Demonstrated Today:** 7 internal agent attack scenarios (`ATK-01`–`ATK-07`), vulnerable-vs-protected MCP benchmark, pinned `@modelcontextprotocol/server-filesystem@2.4.1` inspection & `write_file` verification, scoped Assessment Projects with non-certification reports, 4-role single-org RBAC, separated approvals, online SQLite backup & checksum-verified restore, and Docker Compose packaging.
- **Explicitly Not Supported / Out of Scope:** Arbitrary remote/unpinned MCP servers or URL connections, automatic `npm install` or package downloads, unmediated arbitrary shell/RCE execution probes (`ASI05`), paid cloud AI APIs, multi-tenant public SaaS registration/billing, universal security certification guarantees, or defense against compromised local OS root/admin accounts.
- **Proposed Post-Freeze Work (Not Implemented in v1.0.0-rc.1):** Automated container verification on an active Docker Engine host, external SSO/OIDC providers, and post-freeze `next`/`postcss` dependency bumps.

---

## 9. Deployment & Installation

See [docs/ENTERPRISE_DEPLOYMENT.md](docs/ENTERPRISE_DEPLOYMENT.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THIRD_PARTY_COMPONENTS.md](docs/THIRD_PARTY_COMPONENTS.md), and [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md).

### Prerequisites

- **OS:** Windows 10/11 (PowerShell 5.1+ / 7+) or Linux container host
- **Python:** 3.11+ (`python --version`, verified on `3.14.6`, using `mcp==2.3.0`)
- **Node.js & npm:** Node.js **24+** (`node -v`, `npm -v` — required for `@modelcontextprotocol/server-filesystem@2.4.1`)
- **Optional Local AI:** [Ollama](https://ollama.com/) (`ollama serve`) with `qwen2.5:3b` (`ollama pull qwen2.5:3b`; never auto-downloaded)

### Clean Installation (From `mantle-redteam/`)

```powershell
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Install isolated pinned third-party MCP filesystem target (@modelcontextprotocol/server-filesystem@2.4.1)
npm --prefix tools\third_party\mcp_filesystem ci --ignore-scripts

# 3. Install frontend dependencies and build standalone production bundle
npm --prefix apps\web ci --ignore-scripts
npm --prefix apps\web run build

# 4. Validate target manifest and release preflight
python scripts\mantle_targets.py validate
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\preflight.ps1 -Mode check
```

### Self-Hosted Docker Compose Deployment

```powershell
# 1. Generate distinct 256-bit session and CSRF secrets (redacted from terminal output)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\create_production_config.ps1 -OutputPath deploy\.env.production

# 2. Ensure Docker Desktop / Docker Engine is running, then build & start
docker compose --env-file deploy\.env.production -f deploy\compose.yaml config
docker compose --env-file deploy\.env.production -f deploy\compose.yaml up -d --build

# 3. Bootstrap first OWNER administrator (zero default credentials exist)
docker compose --env-file deploy\.env.production -f deploy\compose.yaml exec api `
  python -m apps.api.auth.bootstrap_admin --username org_owner --display-name "Organization Owner"
```

### Isolated Local Demo & Ops Scripts

```powershell
.\scripts\run_demo.ps1 -Mode live          # Isolated apps\data\demo\demo_mantle.db + Ollama
.\scripts\run_demo.ps1 -Mode deterministic # Offline mode (no Ollama required)
.\scripts\stop_demo.ps1                    # Stops only tracked demo PIDs
.\scripts\backup_mantle.ps1                # Online sqlite3 backup + SHA-256 manifest
.\scripts\restore_mantle.ps1 -BackupDir backups\mantle_backup_<ts> -TargetDatabasePath apps\data\mantle.db -Force
```

---

## 10. Verification & Evidence Commands

```powershell
# Backend static, unit, E2E & repeatability verification
python -m pytest --collect-only -q
python -m compileall -q apps scripts
python -m mypy --explicit-package-bases apps/api scripts
python -m pytest -q -ra
python scripts\run_repeatability.py --repetitions 3
python scripts\verify_evidence.py path\to\mantle-evidence-<execution_id>.json

# Frontend verification
npm --prefix apps\web run typecheck
npm --prefix apps\web run lint
npm --prefix apps\web test -- --watchAll=false
npm --prefix apps\web run build
```

Supporting documentation: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ENTERPRISE_DEPLOYMENT.md](docs/ENTERPRISE_DEPLOYMENT.md), [docs/DEMO_RUNBOOK.md](docs/DEMO_RUNBOOK.md), [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md), [docs/THIRD_PARTY_COMPONENTS.md](docs/THIRD_PARTY_COMPONENTS.md), [docs/THIRD_PARTY_TARGET_CONFIGURATION.md](docs/THIRD_PARTY_TARGET_CONFIGURATION.md), and [docs/UI_UX_DESIGN_SYSTEM.md](docs/UI_UX_DESIGN_SYSTEM.md).
