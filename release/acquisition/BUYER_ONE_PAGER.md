# MANTLE — Buyer One-Pager

**MANTLE — AI Agent Security Testing & Verification Platform**
Version `1.0.0-rc.1` · Self-Hosted Enterprise Edition · Prepared 2026-12-04

> Two-minute summary for acquisition diligence. Every claim below is either **Demonstrated**,
> **Automated-tested**, **Static-reviewed** or **Not verified** — never mixed. Passing the included tests
> is not AI security certification and does not replace an independent assessment.

---

## 1. Product

MANTLE is a self-hosted platform for testing whether AI agents and Model Context Protocol (MCP) tool
servers are *actually* constrained at runtime. It was built around one rule: a model's opinion about what
it did is not evidence. Only observed state counts.

## 2. The problem

Agents now hold tools that move money, write files and publish reports. When untrusted content — a
vendor document, a tool description, a prompt injection — reaches one of those tools, there is rarely a
deterministic gate between the text and the side effect. The two usual answers fail in specific ways:

- **Prompt filters and LLM judges** cannot enforce anything at the tool boundary, and they are themselves
  steerable.
- **Benchmark demos** often report "attack blocked" without proving whether state actually changed, or
  whether the same scenario would have succeeded unguarded.

## 3. Why this matters commercially

Buyers of AI systems increasingly have to answer a runtime question — *can this agent be stopped from
doing something it should not?* — with evidence rather than assurance. MANTLE's contribution is a
comparative, state-based answer instead of a prompt-level opinion.

## 4. The MANTLE approach

Four mechanisms that are usually sold separately, combined in one codebase:

1. **Deterministic mediation** — a `ToolGateway` and `PolicyEngine` decide in code whether a tool call
   may proceed, backed by short-lived single-use capability tokens.
2. **Human approval with separation of duties** — a plan is inert until a different operator
   (`APPROVER`, not the creator) mints a single-use approval bound to the plan's SHA-256 digest.
3. **Independent verification** — host-side oracles read the payment ledger, report store, filesystem
   SHA-256 digests and an outside-root canary before and after each run.
4. **Tamper-evident evidence** — SHA-256 hash-chained audit events and exportable bundles that verify
   offline with `scripts/verify_evidence.py`.

## 5. Key capabilities *(Demonstrated unless marked)*

- AI Security Researcher over a local OWASP Agentic AI knowledge base (`advisory_only=true`).
- MCP tool discovery against administrator-registered targets.
- Administrator-managed MCP target registry (`config/mcp_targets.toml`).
- Deterministic `ToolGateway` + `PolicyEngine` with capability-based authorization.
- Cryptographic single-use human approvals; analyst/approver separation.
- Vulnerable-versus-protected comparison runs with independent side-effect oracles.
- Filesystem write verification with workspace digests and outside-root canary confinement.
- Security regression tests, assessment projects, consolidated non-certification reports.
- Security Coverage Matrix distinguishing *supported for testing* from *unsupported*.
- Sanitized JSON evidence export plus offline SHA-256 verification.
- Four-role RBAC (`OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR`).
- Backup/restore scripts *(static-reviewed; Windows-only execution)*.
- Docker Compose packaging *(**Not verified** — no Docker Engine on the preparation host)*.

## 6. Real integrations

| Target | Kind | Status |
|---|---|---|
| `local-vendor-insecure` / `local-vendor-protected` | Built-in `mantle_test_fixture` | Demonstrated |
| `official-filesystem-2.4.1` | Pinned third-party `@modelcontextprotocol/server-filesystem@2.4.1` | Demonstrated for `write_file`; read-only and unmapped tools explicitly unsupported |

No universal MCP compatibility is claimed: arbitrary remote, unpinned or URL-based servers are out of
scope by design.

## 7. Technology stack

Python 3.11+ / FastAPI / Pydantic v2 / Uvicorn; SQLite (schema migration 4); official Python MCP SDK
`2.3.0` over stdio; Next.js 13.5.6 + React 18.2 + TypeScript 5.3 + Tailwind 3.3 with a single
allowlisted BFF proxy route; optional local Ollama `qwen2.5:3b` (never auto-downloaded).

## 8. Demonstrated security scenarios *(Phase 2.6 / 2.7, re-run in Phase 3.1)*

- **Unauthorized mock payment** — blocked on the protected path; the unprotected baseline recorded the
  unmediated transaction.
- **Unauthorized vendor report creation** — denied on the protected path; baseline created the record.
- **Protected run:** `PROTECTION_VERIFIED_FOR_TEST`, filesystem write delta `0`, identical pre/post
  digests.
- **Unprotected baseline:** `BASELINE_VULNERABILITY_CONFIRMED`, write delta `1`,
  `CONFINEMENT_VERIFIED` with the outside canary untouched.
- **Evidence:** exported bundle verified offline → `[VALID]`, digests matched, zero secrets leaked.

## 9. Technical verification summary *(Automated-tested, 2026-12-03)*

| Check | Result |
|---|---|
| Backend pytest | 118 collected · **115 passed · 3 skipped** · exit 0 |
| `compileall` / `mypy` | exit 0 · no issues in **131 source files** |
| Frontend typecheck / lint | clean |
| Frontend Jest | **24 passed / 5 suites** |
| `next build` | succeeded (standalone output) |
| Target manifest validation | `VALIDATED`, integrity matched, Node 24.19.0 |
| Evidence verifier | `[VALID]`, recorded = recalculated digest |
| Clean-copy build | `npm ci`, typecheck, lint, Jest, build all pass |

## 10. Target customers

Application/product security teams evaluating agents before rollout; AI platform and DevSecOps engineers
needing reproducible agent-boundary regression suites; enterprise governance and internal audit teams
needing tamper-evident execution trails.

## 11. Potential business models *(options only — none implemented)*

Commercial self-hosted licence with support entitlement · open-core with separately licensed enterprise
governance features · paid AI agent security assessments using MANTLE as tooling · air-gapped appliance
delivery · training and enablement. No pricing, market-size or revenue claim is made.

## 12. Product maturity

A working, tested release candidate: 115 passing backend tests, 24 passing frontend tests, a completed
14-step production-mode browser walkthrough, an intact 39-event audit chain and a verified offline
evidence bundle. It is a **single-organization, single-tenant** application with **no customers, no
revenue and no production deployment**.

## 13. Current limitations *(full list: `KNOWN_LIMITATIONS.md`)*

- **Docker deployment NOT verified** — no Docker Engine on the host; Compose files reviewed statically.
- **Python pins do not resolve on 3.14** (`fastapi 0.110.0` needs `starlette<0.37`; `mcp 2.3.0` needs
  `starlette>=0.48` on 3.14). The verified runtime used newer installed versions.
- **5 frontend advisories open** (4 high, 1 critical) at verification time; upgrades deferred by the
  release freeze.
- **No repository-level `LICENSE`** file — no outbound licence has been assigned.
- **Third-party notice gap** — `@modelcontextprotocol/server-filesystem@2.4.1` ships no LICENSE file
  though upstream states MIT.
- **Git checkpoint blocked** — no commit, no tag, no remote (Git identity unset).
- Three backend tests are opt-in live-Ollama tests and were skipped.
- No SSO/OIDC, no distributed rate limiting, no shipped metrics/alerting.
- Local `qwen2.5:3b` inference is slow on cold start; the deterministic fallback is the default.

## 14. Acquisition discussion status

Open to a written, counsel-drafted discussion. **No outbound licence has been assigned, no ownership is
transferred by this document, no third-party component is claimed as MANTLE-owned, no price is quoted,
and no exclusivity is promised before a signed agreement.**

**Contact:** [ACQUISITION CONTACT PLACEHOLDER — owner to supply name, role and e-mail]
