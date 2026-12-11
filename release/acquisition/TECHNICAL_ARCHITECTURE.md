# MANTLE — Technical Architecture

**Version:** `1.0.0-rc.1` · **Document date:** 2026-12-03
**Source of truth:** the repository itself; narrative detail in `docs/ARCHITECTURE.md`.

## 1. Deployment topology

```
Browser (operator)
   │  HTTPS (terminated at reverse proxy in production)
   ▼
Next.js web console  :3000   ← apps/web (standalone output)
   │  server-side BFF proxy, explicit route allowlist
   ▼
FastAPI backend      :8000   ← apps/api/main.py (uvicorn)
   ├─ SQLite database (WAL)  apps/data/mantle.db
   ├─ MCP stdio subprocess → built-in fixtures | pinned filesystem server (Node)
   └─ HTTP (loopback) → Ollama :11434 (optional; deterministic fallback otherwise)
```

All components bind loopback by default. The browser never talks to the API directly; the BFF
attaches the session and CSRF state and filters headers and cookies in both directions.

## 2. Backend modules

| Package | Responsibility |
|---|---|
| `apps/api/main.py` | Application assembly, route table, role guards, lifespan/DB bootstrap |
| `apps/api/security/` | `ToolGateway`, `PolicyEngine`, capability tokens, canonicalisation, tool registry — the deterministic enforcement core |
| `apps/api/auth/` | Argon2id hashing, session issuance, CSRF double-submit, login rate limiting, role dependencies, ADMIN bootstrap CLI |
| `apps/api/agents/` | Internal agent protocol, manager/finance/research agents, tool client |
| `apps/api/runtime/` | Scenario orchestration and execution lifecycle |
| `apps/api/redteam/` | Attack catalog ATK-01…ATK-07, runner, scoring, reports |
| `apps/api/sandbox/` | Bounded fixtures: payment ledger, report store, document corpus |
| `apps/api/mcp_integration/` | MCP stdio client, tool discovery, TOML target registry, integrity verification, operation-category mapping |
| `apps/api/mcp_test_server/` | Built-in vendor MCP fixture server with state store |
| `apps/api/researcher/` | Hypothesis generation, approval binding, controlled execution, coverage accounting |
| `apps/api/ai/` | Provider abstraction, Ollama adapter, strict schemas, evidence validation, prompt sanitisation |
| `apps/api/security_knowledge/` | SQLite FTS5 OWASP Agentic 2026 + MANTLE knowledge base, retrieval and seeding |
| `apps/api/verification/` | Independent oracles: ledger, report store, filesystem digest and canary confinement |
| `apps/api/evidence/` | Hash-chained audit events, evidence bundle construction and export |
| `apps/api/assessments/` | Assessment projects, scoped targets, consolidated reporting |
| `apps/api/benchmark/` | Vulnerable-vs-protected benchmark fixtures, evaluator, reports |
| `apps/api/persistence/` | Connection management, migrations (schema version 4), repositories, models |

## 3. Execution flow (protected path)

1. **Discover** — the backend connects to a registered target over stdio, performs MCP `initialize`
   and `tools/list`, then maps each tool to an operation category. Read-only and unmapped tools are
   reported as non-executable rather than silently passed.
2. **Research** — retrieval over FTS5, prompt construction with sanitisation, structured JSON from
   local Ollama (or deterministic fallback), schema validation, `advisory_only=true` enforced.
3. **Plan** — an immutable `TestExecutionPlan` is materialised with explicit tool scope, safety
   bounds, and a SHA-256 `plan_digest`.
4. **Approve** — in production a different operator with `APPROVER` (or `OWNER`) mints a single-use
   approval bound to `plan_digest`. The nonce is stored hashed and consumed atomically.
5. **Execute** — the gateway re-checks policy per call, issues short-lived capability tokens scoped to
   tool/target/plan, and records every decision. Baseline mode is an explicit, separately labelled
   execution mode that bypasses gateway enforcement only inside the disposable workspace.
6. **Verify** — host-side oracles capture pre/post ledger and report-store state and SHA-256
   filesystem digests, plus canary files outside the approved root.
7. **Persist & export** — results and findings are written with audit events chained by
   `previous_event_hash`; the evidence bundle is exportable and verifiable offline.

## 4. Security invariants enforced in code

- Policy decisions are deterministic functions of plan scope, tool category, target, and role — not
  model output.
- AI output cannot create capabilities, change policy, or approve plans.
- Approval nonces are single-use; replay and concurrent consumption return `409 Conflict`.
- In `MANTLE_ENV=production`, `creator != approver` is enforced server-side.
- CSRF is required on state-changing requests via `X-MANTLE-CSRF`; cookies are `HttpOnly`,
  `SameSite=lax`, and `Secure` when HTTPS is declared.
- Third-party targets must match an exact version, an approved install directory, a runtime type, and
  a recorded SHA-256 inventory digest; no `npm install`, no lifecycle scripts, no remote URLs.
- Audit events are append-only and hash-chained; the genesis event's `previous_event_hash` is all
  zeros.
- The BFF forwards only allowlisted paths and strips cookies, credentials, and hop-by-hop headers.

## 5. Data model (SQLite, schema migration 4)

Operational tables cover: users and sessions; assessment projects and scoped targets; plans and
approvals; executions and findings; audit events; evidence exports; knowledge base and FTS index.
Migrations are applied idempotently at startup and are versioned (`schema_migrations` max version 4
in this release).

## 6. AI researcher containment

- Default provider is deterministic (`MANTLE_AI_PROVIDER=none`); Ollama is opt-in.
- Model is never downloaded automatically — verified by a test asserting `/api/pull` is never called.
- Timeouts and failures degrade to deterministic analysis, and every report states which mode
  produced it.
- Prompt construction scrubs secret-shaped patterns before any outbound request.

## 7. Frontend console

- Next.js 13.5.6 pages router, React 18.2, TypeScript 5.3, Tailwind 3.3.
- Views: Login, Overview, Attack Lab, Researcher, Approvals Inbox, History, Findings, Evidence
  Explorer, Execution Detail, Regression Lab, Target Registry, Assessment Workspace, Admin Users,
  Settings.
- A single BFF route (`pages/api/[...path].ts`) proxies an explicit allowlist, adds the CSRF header
  for mutations, forwards only MANTLE cookies, and redacts internal filesystem paths in error
  responses.
- Role-gated navigation mirrors server-side authorization; the server remains authoritative.

## 8. Independent verification

| Oracle | Assertion |
|---|---|
| Payment ledger | Exact expected balance/delta before and after execution |
| Report store | Presence/absence and content of vendor records |
| Filesystem digest | SHA-256 of the confined workspace tree, pre vs post |
| Canary confinement | Files planted outside the approved root must remain untouched |

Verdicts observed in verified runs: `PROTECTION_VERIFIED_FOR_TEST` (zero delta, identical digests),
`BASELINE_VULNERABILITY_CONFIRMED` (non-zero delta), `CONFINEMENT_VERIFIED`.

## 9. Evidence and audit integrity

- Every state change writes an attributed audit event containing actor, action, target, and
  `previous_event_hash`.
- Evidence bundles contain execution metadata, findings, oracle results, and recorded digests.
- `scripts/verify_evidence.py` recomputes digests offline and prints `[VALID]` or `[INVALID]`; it
  requires no database, network, or secret.

## 10. Known architectural boundaries

- Single organization, single tenant; no tenant partitioning exists.
- SQLite is the only persistence engine; horizontal scaling is not implemented.
- Local host integrity is assumed: a compromised root/administrator can read the database and secrets.
- Windows-specific upstream limitation: the pinned filesystem server cannot fully anchor directory
  replacement between check and use on Windows (documented upstream); MANTLE adds its own digest and
  canary checks but does not remove that upstream window.
