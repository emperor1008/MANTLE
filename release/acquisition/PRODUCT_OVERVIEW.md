# MANTLE — Product Overview

**Product:** MANTLE — Agentic AI & MCP Security Verification Platform
**Edition:** Self-Hosted Enterprise Edition
**Version:** `1.0.0-rc.1`
**Document date:** 2026-12-03

> Non-certification notice: MANTLE evaluates bounded security scenarios and configured MCP test
> targets under controlled conditions. Passing the included deterministic tests is not universal AI
> safety certification and does not replace an independent security assessment.

## 1. What MANTLE does

MANTLE is a self-hosted platform for testing whether AI agents and Model Context Protocol (MCP) tool
servers are actually constrained at runtime. It combines four things that are usually demonstrated
separately:

1. **Deterministic mediation** — a `ToolGateway` and `PolicyEngine` that decide, in code, whether a
   tool call may proceed, backed by short-lived single-use capability tokens.
2. **Human approval with separation of duties** — execution plans are immaterial until an
   `APPROVER` (who is not the plan's creator) mints a single-use, `plan_digest`-bound approval.
3. **Independent verification** — host-side oracles read payment ledgers, report stores, and
   filesystem state before and after a run, so the result is proven by observed state rather than by
   what a model says it did.
4. **Tamper-evident evidence** — SHA-256 hash-chained audit events and exportable evidence bundles
   that a third party can verify offline.

## 2. The problem it addresses

Agentic systems fail in a specific way: untrusted content (documents, tool descriptions, prompt
injections) influences high-impact tools without a deterministic gate in between. Two common
responses fall short:

- **Prompt-only filters and LLM judges** cannot enforce anything at the tool boundary and are
  themselves steerable.
- **Benchmark demos** often report that an attack was "blocked" without proving whether state
  changed, or whether the same scenario would have succeeded against an unguarded baseline.

MANTLE's answer is comparative and state-based: run the same bounded plan against a protected target
and an explicit unprotected baseline, then verify with an independent oracle whether side effects
occurred. The protected run should show `PROTECTION_VERIFIED_FOR_TEST` with a zero state delta; the
baseline should show `BASELINE_VULNERABILITY_CONFIRMED` with a non-zero delta and
`CONFINEMENT_VERIFIED`.

## 3. Intended customers

- **Application and product security teams** evaluating AI agents or MCP servers before rollout.
- **AI platform and DevSecOps engineers** who need reproducible regression suites for agent tool
  boundaries, auditable RBAC, and separated approval gates.
- **Enterprise governance and internal audit teams** requiring tamper-evident execution trails,
  non-certification coverage reporting, and offline-verifiable evidence.

MANTLE is delivered as self-hosted software for a single organization. It is explicitly **not** a
multi-tenant public SaaS, and the repository contains no registration, billing, or tenant-isolation
implementation.

## 4. Security architecture in brief

| Control | Implementation |
|---|---|
| Authorization at the tool boundary | Deterministic `ToolGateway` + `PolicyEngine`, explicit allowlisted operation categories |
| Capability scoping | Short-lived single-use capability tokens bound to tool, target, and plan |
| Human gate | Single-use SHA-256 approval grants with nonce consumed atomically in SQLite; creator ≠ approver in production mode |
| Identity | Argon2id password hashing, HttpOnly `SameSite=lax` sessions, `X-MANTLE-CSRF` double-submit header, login rate limiting |
| Roles | Four-role single-organization RBAC: `OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR` |
| Independent verification | Host-side oracles for ledger, report store, filesystem digests, and canary confinement |
| Audit integrity | SHA-256 previous-hash chain over attributed audit events; offline verifier CLI |
| AI containment | Researcher output is `advisory_only=true`, cannot mint capabilities, cannot bypass the gateway; deterministic fallback when Ollama is unavailable |
| Third-party targets | Administrator-managed TOML registry, exact version pins, SHA-256 package inventory digest, stdio-only, no `npm install` or remote URLs at runtime |

## 5. Demonstrated use cases (verified in Phase 3.1)

- Bootstrap of the first `OWNER` with zero default credentials.
- Provisioning of all four roles and verification of role-gated navigation and API authorization.
- MCP tool discovery against built-in fixtures and a pinned third-party filesystem server.
- AI Security Researcher producing a grounded, schema-validated hypothesis (live local Ollama or
  deterministic fallback, labelled accordingly).
- Creation of a bounded `TestExecutionPlan`, approval by a different operator, and single-use
  execution.
- Protected run: `PROTECTION_VERIFIED_FOR_TEST`, zero filesystem write delta, identical pre/post
  digests.
- Unprotected baseline: `BASELINE_VULNERABILITY_CONFIRMED`, one write delta,
  `CONFINEMENT_VERIFIED`.
- `AUDITOR` read-only inspection of results and audit trail.
- Evidence export and offline verification with `scripts/verify_evidence.py` → `[VALID]`.

## 6. Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11+ (verified on 3.14.6), FastAPI, Pydantic v2, Uvicorn |
| Persistence | SQLite (WAL-capable), schema migration version 4 |
| Agent/MCP plumbing | Official Python MCP SDK `2.3.0`, stdio transport |
| Third-party target | `@modelcontextprotocol/server-filesystem@2.4.1` on Node.js 24+ |
| Local AI (optional) | Ollama with `qwen2.5:3b`; deterministic offline fallback is the default posture |
| Frontend | Next.js 13.5.6 (pages router), React 18.2, Tailwind 3.3, TypeScript 5.3, standalone output |
| Frontend/backend link | Next.js BFF proxy at `/api/[...path]` with an explicit route allowlist and header filtering |
| Packaging | Docker Compose + separate API/web Dockerfiles (present, **not executed** in this environment) |
| Quality gates | pytest (118 collected), mypy (131 files), Jest (5 suites / 24 tests), ESLint, `tsc --noEmit` |

## 7. Possible business models (options, not commitments)

The repository supports, but does not implement, several commercial shapes. None of these is
built today; they are listed for diligence discussion only:

- **Commercial self-hosted licence** for enterprise deployment, with support and update entitlement.
- **Open-core**: publish a bounded core and license enterprise governance features separately.
- **Assessment services**: paid security evaluation of a customer's agents/MCP servers using MANTLE
  as the tooling, with evidence bundles as deliverables.
- **Appliance/air-gapped delivery**: pre-built images for environments with no internet access.
- **Training and enablement** around agentic AI runtime security.

Pricing, licensing terms, and go-to-market claims require owner and counsel decisions. This document
makes no revenue, market-size, or competitive claim.

## 8. What MANTLE explicitly does not do

- No arbitrary remote or unpinned MCP servers, no URL-based connections.
- No automatic `npm install`, package download, or lifecycle script execution.
- No unmediated arbitrary shell/RCE probing.
- No cloud AI APIs; local Ollama only, optional.
- No multi-tenant SaaS registration or billing.
- No universal security certification guarantee.
- No defence against a compromised local OS root/administrator.
