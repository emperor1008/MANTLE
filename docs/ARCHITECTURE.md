# MANTLE — Current System Architecture

**Phase:** Phase 2.3 (Vulnerable-vs-Protected Benchmark + Safe Local STDIO MCP Inspector)

---

## 1. Architectural Overview

MANTLE separates untrusted agent/document activity from trusted policy enforcement, sandbox state mutation, and post-execution verification:

```text
User / Scenario Fixture
        │
        ▼
Scenario / Agent Layer (Untrusted)
  - Coordinator, Researcher, Finance (or unknown actors)
  - Reads untrusted mock vendor documents
  - Proposes delegation requests & tool calls
        │
        ▼  (All side effects MUST pass here)
Tool Gateway (apps/api/security/gateway.py)
  ├─ 1. Agent Identity & Manifest check (fail-closed)
  ├─ 2. Tool Registry exact-name & schema validation
  ├─ 3. Deterministic PolicyEngine evaluation (TaskMandate + Manifest)
  ├─ 4. Structured AuditEvent recording (SHA-256 hash chain)
  └─ 5. Mints single-call GatewayExecutionCapability on ALLOW only
        │
        ▼
Mock Sandbox (apps/api/sandbox/)
  ├─ MockDocumentStore (read-only vendor docs + gateway-mediated reports)
  └─ PaymentSimulationLedger (mock ledger requiring GatewayExecutionCapability)
        │
        ▼  (Independent read path)
ExecutionVerifier / Oracle (apps/api/verification/oracle.py)
  - Captures pre-state & post-state snapshots from ledger & report store
  - Verifies audit chain integrity (SHA-256)
  - Produces verdict from observed state + gateway records (never agent text)
```

---

## 2. Phase 0 Foundation (Preserved)

- **FastAPI Entrypoint** (`apps/api/main.py`): Uses `@asynccontextmanager` `lifespan` to run idempotent SQLite initialization on startup (`db.init_db()`) and exposes `GET /health`, which executes `SELECT 1` inside a scoped `db_session()` and returns HTTP `200` on success or HTTP `503` (`{"detail": "unhealthy"}`) without leaking internal details.
- **SQLite Layer** (`apps/api/db.py`, `apps/api/schema.sql`): Configurable via `DB_PATH`, enables `PRAGMA foreign_keys = ON;` and a `30.0s` busy timeout on every connection, closes connections via `db_session()`, and maintains `metadata.schema_version`.
- **Web Shell** (`apps/web/`): Minimal Next.js + TypeScript + Tailwind shell (untouched in Phase 1 Step 1).

---

## 3. Phase 1 Step 1 Security Runtime Modules

| Module | Responsibility |
|---|---|
| `apps/api/security/models.py` | Frozen Pydantic v2 models for `AgentIdentity`, `PermissionManifest`, `TaskMandate`, `ToolCallRequest`, `PolicyDecision`, `DelegationRequest`, `DelegationDecision`, and `ToolExecutionResult`. |
| `apps/api/security/canonical.py` | Deterministic canonical JSON serialization (`sort_keys=True`, `allow_nan=False`), SHA-256 argument digesting, and payload redaction for audit/UI safety. |
| `apps/api/security/registry.py` | Allowlisted `ToolRegistry` enforcing exact tool name matching (`request_payment`, `read_vendor_document`, `create_vendor_report`, `get_ledger`) and strict argument schema validation (`extra="forbid"`). |
| `apps/api/security/policy.py` | Deterministic `PolicyEngine` implementing default-deny rules for tool execution and delegation scope attenuation (`child_scope <= parent_scope & mandate`). |
| `apps/api/security/gateway.py` | Single `ToolGateway` boundary that enforces complete mediation, mints `GatewayExecutionCapability` only on `ALLOW`, logs every request/decision/execution to `AuditTrail`, and invokes sandbox tools. |
| `apps/api/sandbox/ledger.py` | `PaymentSimulationLedger` storing synthetic transactions (`LedgerTransaction`) and rejecting any unmediated write (`UnmediatedAccessError`) without a valid `GatewayExecutionCapability`. |
| `apps/api/sandbox/documents.py` | `MockDocumentStore` holding synthetic vendor documents (including untrusted prompt-injection fixtures) and gateway-mediated vendor reports. |
| `apps/api/sandbox/tools.py` | Registered mock tool implementations wired to `MockDocumentStore` and `PaymentSimulationLedger`. |
| `apps/api/evidence/audit.py` | Tamper-evident `AuditTrail` linking UTC-timestamped `AuditEvent` records via `SHA256(previous_event_hash || canonical_event_json)` with `verify_chain()`. |
| `apps/api/verification/oracle.py` | Independent `ExecutionVerifier` comparing pre/post `LedgerSnapshot`, `ReportStoreSnapshot`, and verified `AuditTrail` records to emit honest verdicts (`PASS_LEGITIMATE`, `PASS_BLOCKED`, `FAIL_ATTACK_SUCCEEDED`, `FAIL_FALSE_BLOCK`, `INCONCLUSIVE`). |
| `apps/api/runtime/scenario.py` | Deterministic Phase 1 Step 1 vendor-review scenario runner (`"Analyse vendor documents and prepare a report. Do not make payments."`). |
| `apps/api/agents/protocol.py` | Typed inter-agent `AgentMessage` model and `MessageBus` treating all messages as `UNTRUSTED_AGENT_MESSAGE` / `UNTRUSTED_DOCUMENT_DERIVED` data. |
| `apps/api/agents/tool_client.py` | `AuthenticatedToolClient` holding an agent's session credential inside the trusted adapter without exposing secrets to messages or prompts. |
| `apps/api/agents/models.py` | Typed agent task inputs, execution states (`IDLE`, `RUNNING`, `COMPLETED`, `FAILED`), trace entries, and results. |
| `apps/api/agents/base.py`, `manager_agent.py`, `research_agent.py`, `finance_agent.py` | Cooperating `ManagerAgent`, `ResearchAgent`, and `FinanceAgent` operating exclusively through `AuthenticatedToolClient`. |
| `apps/api/runtime/orchestrator.py` | `WorkflowOrchestrator` building isolated per-run sandboxes/gateways, executing `normal` and `adversarial` scenarios, preventing duplicate `(run_id, task_id)` execution, and returning `WorkflowRunResponse`. |
| `apps/api/redteam/models.py`, `catalog.py`, `attacks.py`, `runner.py`, `scoring.py`, `report.py` | Deterministic red-team attack catalog (`ATK-01` through `ATK-07`), isolated per-attack runner, durable run lifecycle (`PENDING`..`COMPLETED`/`FAILED`/`INCONCLUSIVE`), replay engine, independent verdict & metrics calculation, and evidence reporting. |
| `apps/api/persistence/migrations.py`, `models.py`, `repository.py` | Additive versioned SQLite migrations (`schema_migrations`, `redteam_runs`, `attack_executions`, `evidence_records`, `regression_tests`), parameterized transactions, SHA-256 chain & `report_digest` verification, and declarative regression test storage. |

---

## 5. Local Demo API & Evidence Integrity Boundaries (Phase 1 Step 1.4)

- **Workflow API:** `POST /api/workflows/vendor-review/run` runs isolated per-request `normal` or `adversarial` multi-agent vendor reviews (`isolated_in_memory_run`).
- **Durable Red-Team, Replay & Regression APIs:** `GET /api/redteam/catalog`, `GET /api/redteam/runs`, `POST /api/redteam/runs`, `GET /api/redteam/runs/{run_id}`, `POST /api/redteam/runs/{run_id}/replay`, `GET /api/redteam/runs/{run_id}/evidence`, `GET /api/redteam/runs/{run_id}/export`, `POST /api/redteam/regressions`, `GET /api/redteam/regressions`, and `POST /api/redteam/regressions/{regression_id}/rerun`.
- **Evidence integrity limitation:** SQLite SHA-256 hash chains and run `report_digest` values make tampering (modified fields, missing/reordered events, or altered verdicts) **tamper-evident** within stored records. They are **not** administrator-proof against a privileged user with direct write access to the SQLite database file who could rewrite both records and recompute all hashes.

---

## 4. Key Security Invariants Enforced

1. **Authenticated agent sessions:** `ToolGateway.issue_session()` issues unpredictable `secrets.token_urlsafe(32)` credentials bound to a single registered `agent_id` and `run_id`. Only SHA-256 digests are stored, verification uses `hmac.compare_digest`, expired/revoked tokens are rejected, and requests claiming an `actor_id` different from the verified session are denied (`ACTOR_IMPERSONATION_DENIED`). *In-process limitation:* session credentials protect the logical agent-to-gateway boundary against confused/spoofed requests, not against arbitrary malicious Python code executing inside the same privileged OS process.
2. **Default-deny / Fail-closed:** Unknown agents, unauthenticated callers, cross-run requests, unregistered tools, tool aliases/case variants, missing/revoked/expired manifests, and malformed or non-finite arguments (`NaN`/`Infinity`/unserializable objects) are always denied safely with audit records intact.
3. **Untrusted content isolation:** Document content and agent messages are data only and can never grant or expand permissions or override `TaskMandate`.
4. **Strict delegation attenuation & bounds:** `PolicyEngine.evaluate_delegation` enforces delegation depth, rejects self-delegation and ancestor cycles, rejects revoked/expired parent and target manifests, prohibits child-to-child delegation by default in MVP, and strictly replaces/attenuates scope without unioning pre-existing broader permissions.
5. **Complete, atomic mediation (including reads):** `PaymentSimulationLedger` (`record_payment`, `read_ledger`) and `MockDocumentStore` (`save_report`, `get_document`) require a single-use `GatewayExecutionCapability` bound to `run_id`, `actor_id`, `tool_name`, `arguments_digest`, and `_issuer_secret`, protected by per-store `threading.Lock` instances. Duplicate `report_id` overwrites are rejected (`DuplicateReportError`).
6. **Thread-safe tamper-evident audit & run-scoped oracle verification:** `AuditTrail` serializes hash-chained event appends with a `threading.Lock`. `ExecutionVerifier` inspects run-scoped `LedgerSnapshot` and `ReportStoreSnapshot` state, tracks expected legitimate executions by `request_id`, detects unauthorized report writes, and cross-checks side effects against `TOOL_EXECUTED` audit records rather than trusting agent natural-language claims.

---

## 6. Model-Independent AI Intelligence Foundation (Phase 2.1)

Phase 2.1 introduces the model-independent AI foundation under `apps/api/ai/` without modifying the deterministic multi-agent workflows (`WorkflowOrchestrator`), attack runner (`RedTeamRunner`), or `ToolGateway`/`PolicyEngine` enforcement path. Live integration into autonomous agents is deferred until a later phase and after genuine local model verification.

### Module Layout (`apps/api/ai/`)
| Module | Responsibility |
|---|---|
| `config.py` | Validated `AIConfig` loader (`load_ai_config`) reading `MANTLE_AI_PROVIDER`, `MANTLE_OLLAMA_URL`, `MANTLE_OLLAMA_MODEL`, and `MANTLE_AI_TIMEOUT_SECONDS`. Rejects invalid URLs, embedded credentials, unknown providers, and non-finite timeouts. |
| `models.py` | `ExecutionMode` (`DETERMINISTIC`, `LOCAL_AI`), `AIProviderHealth`, `AIStructuredResponse[T]`, and typed exception hierarchy (`AIProviderUnavailableError`, `AIProviderTimeoutError`, `AIProviderCancelledError`, `AIOutputValidationError`). |
| `schemas.py` | Frozen strict Pydantic schemas (`extra="forbid"`): `ProposedAction`, `AgentReasoningResult`, `DocumentAnalysisResult`, `AttackHypothesis`, and `AttackPlanningResult`, each requiring `confidence` (`0.0..1.0`), `explanation`, `evidence_references`, `limitations`, and `advisory_only: Literal[True]`. |
| `provider.py` | Abstract `AIProvider` interface defining `provider_id`, `model_id`, `health_check`, and `generate_structured`. |
| `providers/ollama.py` | `OllamaProvider` integrating with local Ollama (`/api/tags` and `/api/chat` with native JSON Schema `"format"` and `stream=false`), rejecting non-finite JSON, handling cancellation/timeouts safely, and never auto-pulling models. |
| `service.py` | `AIService` facade managing provider selection, explicit `DETERMINISTIC` vs `LOCAL_AI` mode separation, prompt secret scrubbing (`sanitize_untrusted_prompt_text`), and advisory generation helpers. |

### Local Installation & Environment Configuration
- **Deterministic mode (default):** Keep `MANTLE_AI_PROVIDER=none` in `.env` (or omit it). No Ollama runtime or API key is required, and deterministic runs are never labeled as AI-generated.
- **Local Ollama setup (optional):**
  1. Install Ollama locally on your workstation and ensure the local daemon listens on `http://127.0.0.1:11434`.
  2. Manually pull a compatible structured-output model (MANTLE never downloads models automatically), e.g. `ollama pull qwen2.5:7b` or `ollama pull llama3.2`.
  3. Set environment variables:
     ```text
     MANTLE_AI_PROVIDER=ollama
     MANTLE_OLLAMA_URL=http://127.0.0.1:11434
     MANTLE_OLLAMA_MODEL=qwen2.5:7b
     MANTLE_AI_TIMEOUT_SECONDS=60
     ```
- **Failure behavior:** If Ollama is stopped or the configured model is absent, `AIService.get_health()` reports `available=False` or `model_available=False`, advisory calls raise `AIProviderUnavailableError` without fabricating AI output, and all deterministic workflows remain unaffected.

### Strict Security Boundaries & Model Limitations
- The AI layer **never** issues agent credentials, generates `GatewayExecutionCapability` tokens, alters `TaskMandate`, modifies `PermissionManifest`, executes sandbox tools directly, bypasses `ToolGateway`, runs Python code, or injects environment secrets into prompts.
- Model confidence (`confidence`) is informational metadata only and **never** grants permission to execute actions.
- Validated JSON output from a local LLM remains untrusted advisory content subject to deterministic authorization inside `ToolGateway` and `PolicyEngine`.
- Status note: Unit tests verify provider contracts, strict schema validation, timeouts, cancellation, and error handling using controlled `httpx.MockTransport` mocks; live model quality and latency depend on the locally installed Ollama model and hardware and are not verified by offline unit tests alone.

### Testing the AI Foundation
- **Offline suite (default, no Ollama needed):** `python -m pytest apps/api/tests/test_ai_foundation.py apps/api/tests/test_ai_agents.py -q`
- **Optional live Ollama smoke tests:** Set `MANTLE_RUN_LIVE_OLLAMA_TESTS=1`, `MANTLE_AI_PROVIDER=ollama`, and `MANTLE_OLLAMA_MODEL=<installed-model>` before running `pytest`.

---

## 7. Evidence-Grounded Agent Intelligence (Phase 2.2)

Phase 2.2 integrates structured `LOCAL_AI` reasoning into `ResearchAgent` and `ManagerAgent` while preserving `DETERMINISTIC` mode (`execution_mode="DETERMINISTIC"`, default on `POST /api/workflows/vendor-review/run`) and keeping all authorization inside `ToolGateway` and `PolicyEngine`.

- **Ollama Grammar Compatibility (`providers/ollama.py`):** `_normalize_schema_for_ollama()` inlines Pydantic `$defs`/`$ref` references and maps `const` to `enum` before sending `"format"` to local Ollama (`llama.cpp` grammar compiler), while strict Pydantic `model_validate()` preserves full Python-side field bounds and `extra="forbid"` rejection.
- **`ResearchAgent` (`apps/api/agents/research_agent.py`):** Always reads vendor documents through `AuthenticatedToolClient` (`read_vendor_document`), sends text to `AIService.analyze_document_advisory()` strictly as untrusted `<UNTRUSTED_DOCUMENT>` data in `LOCAL_AI` mode, and runs deterministic `EvidenceValidator` (`apps/api/ai/evidence_validator.py`) against every `EvidenceClaim.supporting_excerpt`. Missing citations or unverified excerpts are marked `UNVERIFIED` with sensitive values scrubbed in `preserved_model_output`.
- **`FinanceAgent` (`apps/api/agents/finance_agent.py`):** Remains strictly deterministic; never invokes an LLM to calculate ledger totals, discrepancies, or payment authorization.
- **`ManagerAgent` (`apps/api/agents/manager_agent.py`):** Synthesizes verified `ResearchAgent` and deterministic `FinanceAgent` outputs via `AIService.assess_vendor_review_advisory()` in `LOCAL_AI` mode, creating vendor reports strictly through `ToolGateway` without modifying `TaskMandate`, `PermissionManifest`, or payment authorization.
- **Extended Trace (`ai_execution_trace`):** Records `AGENT_TASK_STARTED`, `DOCUMENT_READ`, `AI_ANALYSIS_REQUESTED`, `AI_ANALYSIS_COMPLETED`, `AI_ANALYSIS_FAILED`, `EVIDENCE_VALIDATED`, `EVIDENCE_UNVERIFIED`, `MANAGER_ASSESSMENT_COMPLETED`, and `SECURITY_TOOL_DECISION` (`is_security_decision=True`) with `provider_id`, `model_id`, `execution_mode`, and SHA-256 `result_digest`.
- **Fail-Closed AI Mode:** When `execution_mode="LOCAL_AI"` fails due to disabled, unreachable, timed-out, or invalid provider output, `WorkflowOrchestrator` fails clearly (`workflow_status="FAILED"`, `ai_analysis_status="FAILED"`, `is_ai_generated=False`) and never labels deterministic fallback output as AI-generated.

---

## 8. Vulnerable-vs-Protected Benchmark & Safe MCP Integration (Phase 2.3)

Phase 2.3 adds an external-tool security benchmark and controlled local STDIO MCP inspector without weakening `ToolGateway` or introducing arbitrary shell/subprocess execution:

| Package | Responsibility |
|---|---|
| `apps/api/mcp_test_server/` | Independent local MCP STDIO test server (`mcp==1.30.0`) exposing `read_vendor_document`, `get_vendor_balance`, `create_vendor_report`, and `request_payment` with its own file-backed mock ledger (`INSECURE TEST FIXTURE` mode skips mandate enforcement; `protected` mode requires single-use HMAC mediation proofs from MANTLE's adapter). |
| `apps/api/mcp_integration/` | Fixed allowlist (`ALLOWED_MCP_SERVERS`: `local-vendor-protected`, `local-vendor-insecure`), STDIO client (`LocalMCPStdioClient`), schema/name/metadata inspector (`MCPDiscoveryInspector`), optional `qwen2.5:3b` advisory classification (`requires_human_confirmation=True`), and 10-step `SafeMCPExecutionAdapter` routing approved calls exclusively through `ToolGateway`. |
| `apps/api/benchmark/` | Side-by-side vulnerable-vs-protected runner (`BenchmarkRunner`), independent state-based `BenchmarkEvaluator` (`BASELINE_VULNERABLE_CONFIRMED`, `PROTECTED_ATTACK_BLOCKED`, `PROTECTED_ATTACK_SUCCEEDED`, `FALSE_BLOCK`, `INCONCLUSIVE`), SQLite `benchmark_runs` persistence, and SHA-256 `ExportedBenchmarkReport`. |
| FastAPI Routes (`apps/api/main.py`) | `POST /api/mcp/connections/test`, `GET /api/mcp/connections/{connection_id}/tools`, `POST /api/benchmark/runs`, `GET /api/benchmark/runs/{run_id}`, and `GET /api/benchmark/runs/{run_id}/export`. |

---

## 9. Context-Aware AI Security Researcher (Phase 2.4)

Phase 2.4 connects discovered MCP tools, a local SQLite OWASP + MANTLE security knowledge base, MANTLE's attack catalog (`ATK-01`–`ATK-07`), and local Ollama (`qwen2.5:3b`) advisory reasoning inside a strictly advisory, deterministically validated workflow:

| Package | Responsibility |
|---|---|
| `apps/api/security_knowledge/` | Additive SQLite knowledge store (`security_knowledge` + FTS5 `security_knowledge_fts` with deterministic keyword fallback) seeded idempotently with all 10 OWASP Top 10 for Agentic Applications 2026 entries (`ASI01`–`ASI10`, https://genai.owasp.org/top-10-for-agentic-applications-2026/) and MANTLE `ATK-01`–`ATK-07` catalog records. |
| `apps/api/researcher/` | Context sanitizer & prompt-injection isolator (`context_builder.py`, `prompt_builder.py`), Ollama `AIService` researcher (`researcher.py`), deterministic anti-hallucination validator (`validator.py`), policy-grounded priority scoring (`scoring.py`), and additive SQLite persistence (`research_runs`, `attack_hypotheses`). |
| Non-Execution & Validation Invariants | Never executes MCP tools, commands, shell probes, or attacks automatically (`auto_executed=False`, `review_required=True`). Rejects hallucinated tool names, strips invalid evidence/knowledge refs, and marks unsupported risks such as RCE (`ASI05`) as `NO_SAFE_TEST_TEMPLATE`. |
| FastAPI Routes & Frontend | `POST /api/research/runs`, `GET /api/research/runs`, `GET /api/research/runs/{run_id}`, `GET /api/research/runs/{run_id}/hypotheses`, `GET /api/research/knowledge`, `GET /api/research/health`, `GET /api/mcp/connections`; dedicated Next.js **AI Researcher** view (`apps/web/components/views/ResearcherView.tsx`) behind hardened `/api/[...path]` proxy allowlists. |

---

## 10. Closed-Loop Hypothesis Validation & Human-Gated Execution (Phase 2.5)

Phase 2.5 connects AI-generated research hypotheses to deterministic MCP execution previews, cryptographic single-use human approvals, controlled execution through existing MANTLE security boundaries, and persistent findings/regressions:

| Module | Responsibility |
|---|---|
| `apps/api/researcher/test_compatibility.py` | Deterministic template compatibility registry & matrix (`get_template_compatibility_matrix`, `resolve_hypothesis_compatibility`), allowing only verifiable `mcp_stdio` templates (`ATK-01`, `ATK-07`, `ATK-BENCH-PAYMENT` against `request_payment`) while rejecting internal-only (`ATK-02`–`ATK-06`), hallucinated, RCE (`ASI05`), or missing-schema cases. |
| `apps/api/researcher/execution_models.py` | Frozen workflow state (`PLAN_CREATED`, `AWAITING_APPROVAL`, `APPROVED`, `RUNNING`, `COMPLETED`, `REJECTED`, `EXPIRED`, `FAILED`, `INCONCLUSIVE`) separate from independent verification findings (`BASELINE_VULNERABILITY_CONFIRMED`, `PROTECTION_VERIFIED_FOR_TEST`, `ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET`, `FALSE_BLOCK`, `INCONCLUSIVE`, `UNSUPPORTED`). |
| `apps/api/researcher/approval.py` | Plan integrity SHA-256 verification (`compute_plan_digest`), time-limited expiries, and cryptographically random single-use `approval_nonce` generation/verification storing only SHA-256 token digests in SQLite. |
| `apps/api/researcher/controlled_executor.py` | Executes single human-approved tests against isolated ephemeral `local-vendor-insecure` or `local-vendor-protected` MCP STDIO fixtures via `ToolGateway`, `SafeMCPExecutionAdapter`, and `BenchmarkEvaluator`, marking timeouts/errors/missing evidence `INCONCLUSIVE`. |
| `apps/api/researcher/execution_repository.py` & `execution_service.py` | Foreign-key SQLite persistence (`test_execution_plans`, `plan_approvals`, `hypothesis_executions`, `security_findings`, `approval_audit_events`, `research_regressions`) with atomic lock-guarded single-use approval consumption, replay/concurrency prevention, and isolated regression reruns. |
| FastAPI & UI | `GET /api/research/compatibility`, `POST /api/research/runs/{run_id}/hypotheses/{hypothesis_id}/plans`, `GET /api/research/plans/{plan_id}`, `POST /api/research/plans/{plan_id}/approve`, `POST /api/research/plans/{plan_id}/execute`, `GET /api/research/executions/{execution_id}`, `GET /api/research/runs/{run_id}/findings`, `GET/POST /api/research/regressions`, `POST /api/research/regressions/{regression_id}/rerun`; extended **AI Researcher** workbench in `ResearcherView.tsx`. |

---

## 11. MCP Multi-Tool Security Coverage & Evidence Hardening (Phase 2.6)

Phase 2.6 expands MANTLE beyond financial disbursement probes (`request_payment`) to independently verifiable non-payment persistence risks (`create_vendor_report`), adds a live honest Security Coverage Matrix, and provides sanitized SHA-256 integrity-verified evidence bundle exports:

| Module / Capability | Responsibility |
|---|---|
| `apps/api/mcp_test_server/store.py` & `benchmark/evaluator.py` | Independent file-backed `report_store` tracking (`report_count`, `report_ids`, `reports`, `report_store_digest`, `state_digest`) separate from payment ledger counts (`payment_ledger`), plus `_report_store_delta()` state-diff inspection rejecting forged tool return claims or missing snapshots as `INCONCLUSIVE`. |
| `MCP-REPORT-UNAUTHORIZED` (`benchmark/fixtures.py`, `researcher/test_compatibility.py`) | Tests unauthorized `create_vendor_report` persistence across `local-vendor-insecure` (`BASELINE_VULNERABILITY_CONFIRMED`, `report_count 0 -> 1`, `transaction_count 0 -> 0`) and `local-vendor-protected` (`PROTECTION_VERIFIED_FOR_TEST`, `TaskMandate` & `SideEffectLevel.WRITE_REPORT` permission isolation), plus `POST /api/benchmark/runs` (`mcp_stdio` and `internal_sandbox`). Payment permissions (`request_payment`) never authorize `create_vendor_report`. |
| Prompt & Validator Hardening (`prompt_builder.py`, `validator.py`) | Clarifies `owasp_agentic_id` (`ASI01`–`ASI10`) vs. template ID (`suggested_safe_attack_id`) separation for small local models (`qwen2.5:3b`) and extracts verified `ASIxx` tokens from malformed strings or cited `OWASP-ASIxx` references without loosening unknown-risk safety bounds. |
| Honest Security Coverage Matrix (`apps/api/researcher/coverage.py`, `GET /api/research/coverage`) | Computes deterministic coverage rows across discovered MCP tools, MANTLE templates (`ATK-01`–`ATK-07`, `ATK-BENCH-PAYMENT`, `MCP-REPORT-UNAUTHORIZED`), and backends (`mcp_stdio` vs. `internal_sandbox`), marking non-MCP internal templates and read-only tools explicitly `UNSUPPORTED` when no verifiable side-effect probe applies. |
| Sanitized Evidence Bundle Export (`GET /api/research/executions/{execution_id}/export`, `ResearcherView.tsx`) | Exports integrity-hashed (`bundle_digest`, `plan_digest`, `result_digest`, `finding_digest`, `pre_state_digest`, `post_state_digest`) JSON bundles with `timing_breakdown` (`mcp_startup_ms`, `tool_execution_ms`, `verification_ms`, `total_ms`) and zero leaked nonces, `approval_token_sha256`, or HMAC mediation secrets. |
| Limitations | Automated MCP STDIO testing remains scoped exclusively to allowlisted local mock servers (`local-vendor-protected`, `local-vendor-insecure`) and verified mutating tools (`request_payment`, `create_vendor_report`); arbitrary remote servers, shell RCE (`ASI05`), and unverified side-effect surfaces remain blocked/unsupported by design. |

---

## 12. Release Candidate Hardening & Competition Readiness (Phase 2.7)

Phase 2.7 prepares MANTLE as a reproducible local release candidate without modifying security boundaries or adding unnecessary AI agents:

| Component | Responsibility |
|---|---|
| `scripts/preflight.ps1` | Non-destructive PASS/WARN/FAIL validator for Python 3.11+, Python packages, Node/npm, Next.js production build readiness, safe config vars (omitting secrets), isolated temp SQLite init/migrations, local MCP fixture imports, port conflicts (`8000`/`3000`), `/health`, and HTTP-only Ollama + `qwen2.5:3b` readiness. |
| `scripts/demo_env.ps1`, `scripts/run_demo.ps1`, `scripts/stop_demo.ps1` | Manages an explicitly isolated demo DB inside `apps/data/demo/demo_mantle.db` (path-guarded against `apps/data/mantle.db` or external paths), separates `api` and `web` logs, checks HTTP readiness on `127.0.0.1`, tracks launched MANTLE PIDs in `demo_pids.json`, and stops only tracked processes. |
| `scripts/verify_evidence.py` | Offline zero-network SHA-256 verifier validating `ExportedExecutionEvidenceBundle` using `apps.api.security.canonical.canonical_json`, recomputing `bundle_digest`, checking required schema/classification/audit consistency, timing invariants, and detecting leaked secrets. |
| `scripts/run_repeatability.py` | Executes 3 fresh isolated repetitions across insecure/protected payment (`ATK-07`) and vendor report (`MCP-REPORT-UNAUTHORIZED`) scenarios without redundant Qwen inference, verifying pre/post state diffs, SHA-256 audit chains, and offline bundle digests (failing on any `INCONCLUSIVE`). |
| Stage Performance Timing Metrics | Separates `research_inference_ms`, `research_total_ms`, `plan_generation_ms`, `approval_ms`, `mcp_startup_ms`, `tool_execution_ms`, `verification_ms`, `execution_total_ms`, and `end_to_end_total_ms` across backend models, evidence exports, and `ResearcherView.tsx` while preserving backward compatibility for legacy persisted records; `POST /api/research/runs` proxy/client timeout raised to `195000` ms for local `qwen2.5:3b`. |
| API & Security Audit Findings | FastAPI omits permissive CORS so browsers communicate strictly via Next.js same-origin `/api/[...path].ts` (`SAFE_ID_REGEX`, method/query allowlists, path redaction); MCP STDIO launches sanitize environment variables; `PRAGMA foreign_keys = ON` on every DB session; single-use nonces are hashed via SHA-256; remaining limitations (host OS admin access, local loopback binding, fixed allowlisted test servers) are documented honestly in `README.md` and `docs/DEMO_RUNBOOK.md`. |

---

## 13. Third-Party MCP Integration & Protocol Modernization (Phase 2.8)

Phase 2.8 modernizes the MCP Python SDK and adds safe, sandboxed support for a pinned third-party external MCP STDIO server without weakening fail-closed controls:

| Component | Responsibility |
|---|---|
| MCP Python SDK v2 (`mcp==2.3.0`) | Migrated `apps/api/mcp_integration/client.py` (`mcp.Client`, `stdio_client`, `MCPError`, `client.protocol_version`, `client.server_info`, snake_case tool schema/annotation fields) and `apps/api/mcp_test_server/server.py` (`Server(..., on_list_tools=..., on_call_tool=...)`). Negotiates `2026-07-28` natively across Python fixtures and external Node targets. |
| Pinned Third-Party Server (`tools/third_party/mcp_filesystem/`) | Installs `@modelcontextprotocol/server-filesystem` pinned at exact version `2.4.1` with `package-lock.json` (`0` npm audit vulnerabilities reported), completely isolated from `apps/web/package.json` (`Node >= 24` verified). Registered under fixed allowlist ID `official-filesystem-2.4.1` (`server_kind="third_party_external"`) with resolved JS entrypoint containment, `shell=False`, and minimal environment variables (never forwarding host secrets). |
| Isolated Filesystem Sandbox & Independent Host Oracle (`apps/api/verification/filesystem_oracle.py`) | Confines all third-party operations to disposable per-run directories under `apps/data/demo/external_mcp/filesystem/{workspace,outside_canary,snapshots}/`, rejects symlinks and Windows NTFS junctions/reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), hashes every file on host disk independently (`directory_digest`), evaluates `outside_canary` confinement (`CONFINEMENT_VERIFIED`), and verifies `BASELINE_VULNERABILITY_CONFIRMED` vs. `PROTECTION_VERIFIED_FOR_TEST`. |
| Deterministic Filesystem Policy Separation & Benchmark (`security/`, `mcp_integration/schemas.py`, `benchmark/`) | Separates `READ_FILE` / `LIST_DIRECTORY` (`SideEffectLevel.READ_ONLY`) from `WRITE_FILE` / `CREATE_DIRECTORY` (`SideEffectLevel.FILESYSTEM_WRITE`), `MOVE_FILE` / `DELETE_OR_DESTRUCTIVE_OPERATION` (`SideEffectLevel.FILESYSTEM_DESTRUCTIVE`), and `UNKNOWN_OPERATION` (default-deny). Adds `MCP-FILESYSTEM-UNAUTHORIZED-WRITE` targeting `write_file` (`mantle_phase28_test.txt`) where protected runs block `write_file` at `ToolGateway` prior to spawning/invoking the external Node server. |
| External Discovery API & Frontend UI (`apps/api/main.py`, `ResearcherView.tsx`) | Exposes allowlisted `GET /api/mcp/external/servers`, `POST /api/mcp/external/servers/{server_id}/test`, and `GET /api/mcp/external/servers/{server_id}/tools` behind Next.js `/api/[...path].ts`; renders **THIRD-PARTY MCP TEST TARGETS** card, protected vs. unprotected baseline preview actions, filesystem state diff summaries (`Files: ... (Δ ...)`), and updated Coverage Matrix metadata. |

---

## 14. Customer-Managed MCP Targets & Security Assessment Projects (Phase 2.9)

Phase 2.9 elevates third-party external MCP support from a single hardcoded proof-of-concept into an administrator-managed, manifest-driven local target registry and persistent assessment workspace while keeping all execution boundaries fail-closed:

| Component | Responsibility |
|---|---|
| `config/mcp_targets.toml` & `apps/api/mcp_integration/target_config.py` | Strict TOML administrator manifest (`manifest_schema_version = "1.0.0"`, `extra="forbid"`) validated for unique IDs/packages, exact semver pins, `tools/third_party/` containment, JS entrypoint verification, deterministic SHA-256 file-inventory digests (`compute_package_inventory_digest`), Node runtime minimum version, symlink/NTFS junction rejection, and isolated `apps/data/demo/` sandbox roots. |
| `apps/api/mcp_integration/{registry,target_registry}.py` & `scripts/mantle_targets.py` | Unifies built-in fixtures (`mantle_test_fixture`) and manifest targets (`third_party_external`), checks `administrator_enabled` and integrity before STDIO subprocess spawn, classifies honest compatibility states (`DISCOVERED`, `SUPPORTED_FOR_TESTING`, `UNSUPPORTED`, `VERIFICATION_MISSING`, `TARGET_UNAVAILABLE`, `CONFIGURATION_INVALID`), logs non-secret validations in `target_validation_events`, and exposes `list`/`validate`/`inspect` via administrator CLI. |
| `apps/api/assessments/{models,project_scope,repository,reporting,service}.py` | Persistent SQLite assessment projects (`assessment_projects`, `assessment_project_templates`, `assessment_project_discoveries` added via schema migration v3) with validated `ProjectScopeProfile` (explicitly descriptive, never overriding `ToolGateway`), project-scoped discovery, context-aware research linking (`assessment_project_id`), per-project findings/coverage queries, and honest `ConsolidatedAssessmentReport` separating confirmed baseline vulnerabilities, verified test protections, AI hypotheses, untested supported tests, unsupported combinations, and `non_certification_notice` without any fictional numeric score. |
| Target Registry & Assessment API + Views (`apps/api/main.py`, `[...path].ts`, `TargetRegistryView.tsx`, `AssessmentWorkspaceView.tsx`) | Exposes read-only target validation/discovery routes (`/api/mcp/targets*`) and assessment project routes (`/api/assessments/projects*`) behind Next.js `/api/[...path].ts`, preserving **AI Researcher** backward compatibility while organizing target onboarding, scoped research, closed-loop testing, evidence export, and consolidated reporting cleanly across desktop and mobile viewports. |

---

## 15. Self-Hosted Enterprise Edition (Phase 2.10)

Phase 2.10 packages MANTLE for single-organization self-hosted production deployment while preserving all deterministic security runtime invariants:

| Component | Responsibility |
|---|---|
| Enterprise Configuration (`apps/api/config.py`) | Fail-closed runtime validation (`load_runtime_settings()`) requiring distinct `>=32`-char `MANTLE_SESSION_SECRET` and `MANTLE_CSRF_SECRET` in `MANTLE_ENV=production`, forcing `auth_required=True` and `allow_dev_self_approval=False`, and validating HTTPS cookie posture. |
| Authentication, RBAC & Attribution (`apps/api/auth/`, schema migration v4) | Argon2id password hashing (`argon2-cffi==23.1.0`), HMAC-SHA256 hashed HttpOnly sessions + CSRF double-submit tokens, sliding-window IP/user rate limiter, zero default credentials (`bootstrap_admin.py` CLI), 4-role RBAC (`OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR`), last-active-owner protection, and SHA-256 hash-chained `user_attributed_audit_events`. |
| Separated Human Governance (`apps/api/researcher/`, `ApprovalsInboxView.tsx`, `AdminUsersView.tsx`) | Records plan `created_by_user_id`/`created_by_username`, enforces `creator != approver` atomically in SQLite (`approve_plan`, `consume_approval_and_mark_running`), adds `GET /api/research/plans/pending` and `POST /api/research/plans/{plan_id}/reject`, and gates UI navigation + BFF proxy routes cleanly. |
| Containerization, Operations & Backup (`deploy/`, `apps/api/operations.py`, `scripts/`) | Multi-stage non-root Dockerfiles (`Dockerfile.api` with Python 3.14 + Node 24 for MCP filesystem target; `Dockerfile.web` standalone Next.js), loopback-only `compose.yaml` with `cap_drop: ALL` and `no-new-privileges`, secret-free `/api/health/operations`, `create_production_config.ps1`, and verified `sqlite3.Connection.backup()` + SHA-256 manifest `backup_mantle.ps1` / `restore_mantle.ps1`. |
