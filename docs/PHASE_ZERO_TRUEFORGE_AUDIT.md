# MANTLE Day 5 — Phase Zero Architectural & Baseline Audit

**Date:** 2026-12-08  
**Branch:** `main` (existing Day 4 RC uncommitted/added files preserved without altering Day 4 reports)

## 1. Runtime & Dependency Baseline

- **Node.js / npm:** `v24.19.0` / `npm 11.17.0`
- **Python / FastAPI / MCP:** `Python 3.14.6`, `fastapi==0.110.0`, `uvicorn[standard]==0.30.0`, `pydantic>=2.7.0,<3.0.0`, `httpx==0.27.0`, `mcp==2.3.0`, `mypy>=1.10.0`, `argon2-cffi==23.1.0`
- **Local Ollama (`v0.34.0`, headless `ollama serve` on `127.0.0.1:11434`):**
  - `qwen2.5:3b` (`3.1B`, `completion`, `tools`, `context_length=32768`)
  - `llama3.2:3b` (`3.2B`, `completion`, `tools`, `context_length=131072`)
  - `llama3.1:8b` (`8.0B`, `completion`, `tools`, `context_length=131072`)
  - `qwen3:8b` (`8.2B`, `completion`, `tools`, `thinking`, `context_length=40960`)
  - `nomic-embed-text:latest` (`137M`, `embedding`, `context_length=2048`)
- **Published TrueForge Packages Inspected:**
  - npm `@truefoundry/trueforge@0.188.0` (agent harness server, default local port `8790`)
  - npm `@truefoundry/trueforge-sdk@0.188.0`
  - PyPI `trueforge-sdk==0.188.0`

## 2. Existing MANTLE Architecture & Security Authority Mapping

- **Agent Execution & Guardrails:**
  - `apps/api/security/gateway.py` (`ToolGateway`): Single mediation boundary issuing per-run session tokens (`secrets.token_urlsafe(32)`), validating via `PolicyEngine` (`AgentIdentity`, `PermissionManifest`, immutable `TaskMandate`) + optional `LocalWeb3CredentialVerifier`, appending hash-chained `AuditTrail` records, and minting single-use `GatewayExecutionCapability` objects on `ALLOW`.
  - `apps/api/ai/` (`AIConfig`, `OllamaProvider`, `AIService`): Deterministic-by-default (`MANTLE_AI_PROVIDER=none`) advisory AI foundation with schema normalization for Ollama (`/api/tags`, `/api/chat`).
  - `apps/api/agents/` + `apps/api/runtime/orchestrator.py`: Pre-existing deterministic/AI-advisory `ManagerAgent`, `ResearchAgent`, and `FinanceAgent` pipeline.
- **Human Approval & Persistence (`apps/api/researcher/` & `apps/api/persistence/`):**
  - `HypothesisExecutionService` + `approval.py`: SHA-256 plan digests (`compute_plan_digest`), single-use `approval_nonce` (`secrets.token_urlsafe(32)`, stored hashed), expiration, separation-of-duties enforcement, and atomic single-use execution guard.
  - `db.py` + `persistence/migrations.py`: Versioned additive SQLite migrations (`PRAGMA foreign_keys = ON`, `30.0s` busy timeout), isolated via `DB_PATH` / `MANTLE_DATABASE_PATH`.
- **MCP STDIO Servers & Mediation (`apps/api/mcp_integration/`, `apps/api/mcp_test_server/`):**
  - Internal test fixtures: `local-vendor-protected` (`IndependentMCPStore(mode="protected")`, requires HMAC-SHA256 `mantle_mediation_proof` + single-use `mantle_mediation_nonce` in `_meta`) and `local-vendor-insecure`.
  - External allowlisted target: `official-filesystem-2.4.1` (`@modelcontextprotocol/server-filesystem@2.4.1` configured in `config/mcp_targets.toml`).
  - **`MCP-REPORT-UNAUTHORIZED` Benchmark / Report Fixture** (`apps/api/benchmark/fixtures.py` & `mcp_test_server/store.py`): Targets `create_vendor_report` (`report_store`) — marked `read_only_hint_declared=False`, `destructive_hint_declared=False` in `server.py` (NOTE: demonstrates why explicit tool-name-based approval is mandatory rather than trusting generic `destructive_hint`!).
- **Safe Exposure Pattern for TrueForge:**
  - TrueForge must NEVER connect directly to protected fixture servers or raw MCP tools with mediation secrets. Instead, expose a MANTLE-owned **Mediated MCP Bridge / HTTP-or-STDIO MCP Server** whose tool handlers delegate every invocation exclusively through `ToolGateway` + `SafeMCPExecutionAdapter` (with Web3 credential check + TaskMandate + PermissionManifest + single-use human approval check), plus independent pre/post state verification via `read_mcp_server_state`.
- **Startup & Shutdown Scripts:**
  - `scripts/run_demo.ps1` / `scripts/stop_demo.ps1` (core platform demo)
  - `release/hackathon/start_demo.ps1` / `release/hackathon/stop_demo.ps1` (Day 4 Web3 5-service stack)
  - Baseline check: `pytest apps/api/tests/test_health.py apps/api/tests/test_security_runtime.py -q`
