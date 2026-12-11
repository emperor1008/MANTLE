# MANTLE Day 5 — TrueForge Autonomous Core Integration

## 1. Architecture Summary

MANTLE Day 5 integrates the real local TrueForge agent runtime (`@truefoundry/trueforge@0.188.0` on Node.js `v24.19.0`) and Python SDK (`trueforge-sdk==0.188.0`) as an orchestrated execution engine **strictly subordinated to MANTLE's security authority**.

- **MANTLE Security Authority (`apps/api/trueforge_core/mcp_facade.py`)**:
  - TrueForge **never** connects directly to raw MCP servers or executes host commands.
  - All TrueForge agent and subagent tool calls traverse MANTLE's loopback Streamable-HTTP bridge (`POST /api/trueforge/mcp`) authenticated via per-investigation bearer tokens.
  - Every tool invocation is enforced by:
    1. Explicit literal tool-name gating (`SENSITIVE_APPROVAL_REQUIRED_TOOLS = {"mantle_create_vendor_report", "mantle_request_payment"}`) backed by single-use, argument-digest-bound SQLite approvals (`trueforge_human_approvals`).
    2. MANTLE `ToolGateway`, `PolicyEngine`, `TaskMandate(payments_authorized=False)`, and optional Web3 Ed25519/chain `CredentialVerifier` (`WEB3_CREDENTIAL_REVOKED` / `WEB3_CREDENTIAL_EXPIRED`).
    3. `SafeMCPExecutionAdapter` driving an isolated `local-vendor-protected` STDIO subprocess (`IndependentMCPStore(mode="protected")`).
    4. Independent pre/post state verification (`read_mcp_server_state`) and canonical audit hash-chain (`verify_chain()`).

- **TrueForge Runtime Orchestration (`apps/api/trueforge_core/adapter.py`, `workflow.py`)**:
  - **Lead Agent (`mantle-ops-lead-*`)**: Created dynamically via TrueForge `/api/v1/agents` + `SessionAgentNameRef`.
  - **Subagent Delegation**: Enabled via `DynamicSubAgentsConfig(enabled=True)` using TrueForge's native `create_sub_agent` tool (`thread.created` / `thread.done`), delegating to **Security Triage Agent**, **MCP Permission Analyst**, and **Remediation Planner**.
  - **Pause / Resume & Cursor Reconnect**: Upon `tool.approval_required`, `MantleTrueForgeAdapter` persists the pending approval + `last_event_id`, closes the paused-keepalive SSE stream cleanly, awaits operator decision (`POST /approve` or `POST /deny`), posts `UserToolApprovalInputEvent`, and resumes via `subscribe_to_turn(..., after_event_id=...)`.

## 2. Installed Versions & Environment

- `@truefoundry/trueforge`: `0.188.0` (`apps/trueforge/package.json`)
- `@truefoundry/trueforge-sdk`: `0.188.0`
- `trueforge-sdk` (Python): `0.188.0` (`apps/api/requirements-trueforge.txt`)
- Local LLM runtime: Ollama (`127.0.0.1:11434/v1`) with `OLLAMA_CONTEXT_LENGTH=16384`.
  - Default model: `qwen2.5:3b` (`MANTLE_TRUEFORGE_MODEL`, verified fastest and most reliable local tool-caller with `create_sub_agent` and MANTLE MCP tools).
  - Configurable alternatives pulled locally: `llama3.1:8b`, `qwen3:8b`.

## 3. Honest Capability Verification Matrix

| Capability | Classification | Evidence & Mechanism |
| --- | --- | --- |
| **Tool approval** | `IMPLEMENTED_AND_PROVEN` | TrueForge `require_approval_for_tools` pauses on explicit literal names (`mantle_create_vendor_report`, `mantle_request_payment`). MANTLE `trueforge_human_approvals` enforces single-use consumption + canonical `arguments_digest` match; tampered/replayed/unapproved writes fail closed with `UNAPPROVED_SENSITIVE_TOOL`. |
| **Subagents** | `IMPLEMENTED_AND_PROVEN` | TrueForge `DynamicSubAgentsConfig` spawns isolated `thread.created` -> `thread.done` child threads for `Security Triage Agent`, `MCP Permission Analyst`, and `Remediation Planner`; Lead consumes summaries before proposing actions. |
| **Memory** | `IMPLEMENTED_SCOPED_MANTLE` | TrueForge's native Zep memory requires a paid external API (`memory: null`). MANTLE implements persistent cross-session SQLite memory (`mantle_incident_memory` via `IncidentMemoryService`) with secret scrubbing (`[REDACTED]`) exposed via mediated MCP tools and context injection. |
| **Context engineering** | `IMPLEMENTED_AND_PROVEN` | `CompactionConfig(enabled=True)`, `LargeToolResponseConfig(enabled=True)`, `truncate_large_tool_result`, versioned `skills/security/*/SKILL.md` procedures, and cross-session memory injection (`build_focused_investigation_prompt`). `preload=True` is set on `McpServer` because local 3B/8B Ollama models reliably miss deferred write/fixture schemas. |
| **MCP tools and skills** | `IMPLEMENTED_AND_PROVEN` | All MCP calls execute via Streamable-HTTP `/api/trueforge/mcp` -> `ToolGateway` -> `SafeMCPExecutionAdapter` -> `local-vendor-protected`. Versioned `skills/security/*/SKILL.md` runbooks guide triage, permission audit, and approval gating. |
| **Sandbox execution** | `UNAVAILABLE_FAIL_CLOSED` | TrueForge `LocalSandboxProvider` explicitly rejects Windows (`supports macOS and Linux only (got win32)`), and Daytona requires paid cloud APIs. Reported transparently via `/api/trueforge/status` (`fail_closed: true`) and `/api/trueforge/capabilities`. Host shell execution remains disabled. |

## 4. Startup, Shutdown & Verification Commands

```powershell
# 1. Start local TrueForge runtime (127.0.0.1:8790) + isolated Ollama daemon (127.0.0.1:11434)
powershell -ExecutionPolicy Bypass -File .\scripts\start_trueforge.ps1 -ResetState

# 2. Stop local TrueForge + Ollama daemons cleanly
powershell -ExecutionPolicy Bypass -File .\scripts\stop_trueforge.ps1

# 3. Typecheck & run deterministic Day 5 integration suite (uses real @truefoundry/trueforge@0.188.0)
python -m mypy apps/api
python -m pytest apps/api/tests/test_trueforge_day5.py -v

# 4. Run full backend regression suite
python -m pytest apps/api/tests -q
```
