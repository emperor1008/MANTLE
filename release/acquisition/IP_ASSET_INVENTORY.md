# MANTLE — Intellectual Property & Asset Inventory

**Product:** MANTLE — Agentic AI & MCP Security Verification Platform
**Version:** `1.0.0-rc.1` (Self-Hosted Enterprise Edition)
**Inventory date:** 2026-12-03
**Prepared for:** acquisition / technical diligence

> [!IMPORTANT]
> This is a **technical diligence inventory, not a legal opinion**. It records what exists in the
> repository, where it came from, and what still needs owner or counsel confirmation. It does not
> assert ownership, chain of title, registrability, or freedom to operate. Items marked
> `OWNER_CONFIRMATION_REQUIRED` must not be represented as transferable until confirmed.

## Status vocabulary

| Status | Meaning |
|---|---|
| `PROJECT_CREATED` | Created within this project's development history; no third-party authorship identified in-repo. |
| `THIRD_PARTY_LICENSE` | Supplied by a third party under its own licence; MANTLE does not own it. |
| `OWNER_CONFIRMATION_REQUIRED` | Origin/authorship/assignment is not documented in the repository. |
| `TRANSFERABILITY_REVIEW_REQUIRED` | May be transferable, but scope or encumbrance needs review before inclusion. |
| `EXCLUDED_FROM_TRANSFER` | Should not be included in a transfer package. |
| `VERIFIED_BY_PROVIDED_DOCUMENTATION` | Status is supported by a document present in the repository (not by independent legal verification). |

## 1. Original application code

| Asset | Reference | Origin | Known author | Third-party involvement | Status |
|---|---|---|---|---|---|
| Backend service (FastAPI app, routing, version) | `apps/api/main.py`, `apps/api/version.py`, `apps/api/config.py`, `apps/api/db.py`, `apps/api/operations.py`, `apps/api/schema.sql` | Project-authored | Not documented in repository | FastAPI/Pydantic/uvicorn are third-party dependencies | `PROJECT_CREATED` |
| Deterministic security runtime (ToolGateway, PolicyEngine, capability tokens, canonicalisation, registry) | `apps/api/security/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Multi-agent runtime & attack scenarios ATK-01…ATK-07 | `apps/api/agents/`, `apps/api/redteam/`, `apps/api/runtime/`, `apps/api/sandbox/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Authentication & authorization (Argon2id, sessions, CSRF, rate limiting, four-role RBAC) | `apps/api/auth/` | Project-authored | Not documented | `argon2-cffi` is third-party | `PROJECT_CREATED` |
| AI Security Researcher (retrieval, prompt building, validation, scoring, advisory-only output) | `apps/api/researcher/`, `apps/api/ai/`, `apps/api/security_knowledge/` | Project-authored | Not documented | Local Ollama runtime and Qwen weights are third-party | `PROJECT_CREATED` |
| MCP integration layer (client, discovery, target registry, TOML config) | `apps/api/mcp_integration/`, `config/mcp_targets.toml` | Project-authored | Not documented | Python `mcp` SDK; third-party filesystem server | `PROJECT_CREATED` |
| MCP test fixture server (vendor payment/report tools) | `apps/api/mcp_test_server/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Independent verification oracles | `apps/api/verification/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Evidence persistence, hash-chained audit, export | `apps/api/evidence/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Assessment projects & reporting | `apps/api/assessments/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Benchmark (vulnerable vs protected) | `apps/api/benchmark/` | Project-authored | Not documented | None identified | `PROJECT_CREATED` |
| Persistence, migrations, repositories | `apps/api/persistence/` | Project-authored | Not documented | SQLite (public domain) | `PROJECT_CREATED` |
| Backend test suite (18 modules, 118 collected tests) | `apps/api/tests/` | Project-authored | Not documented | pytest is third-party | `PROJECT_CREATED` |
| Frontend console (Next.js pages, components, lib, styles) | `apps/web/` | Project-authored | Not documented | Next.js/React/Tailwind are third-party | `PROJECT_CREATED` |
| BFF proxy with route allowlist and header/cookie filtering | `apps/web/pages/api/[...path].ts` | Project-authored | Not documented | Next.js API routes | `PROJECT_CREATED` |
| Frontend test suite (5 suites, 24 tests) | `apps/web/__tests__/` | Project-authored | Not documented | Jest/Testing Library are third-party | `PROJECT_CREATED` |
| Ops & release scripts | `scripts/` (`*.ps1`, `run_repeatability.py`, `verify_evidence.py`, `mantle_targets.py`) | Project-authored | Not documented | PowerShell, Python stdlib | `PROJECT_CREATED` |
| Deployment configuration | `deploy/compose.yaml`, `deploy/docker/Dockerfile.api`, `deploy/docker/Dockerfile.web`, `deploy/.dockerignore`, `deploy/.env.production.example`, `deploy/README.md` | Project-authored | Not documented | Debian/Node/Python base images are third-party | `PROJECT_CREATED` |
| Release metadata | `release/RELEASE_MANIFEST.json` | Project-authored | Not documented | None | `PROJECT_CREATED` |

**Code-scale reference:** 131 Python source files pass `mypy` under `--explicit-package-bases`; 223 files are staged in the local Git index at inventory time.

## 2. Documentation

| Asset | Reference | Status |
|---|---|---|
| Architecture description | `docs/ARCHITECTURE.md` | `PROJECT_CREATED` |
| Enterprise deployment guide | `docs/ENTERPRISE_DEPLOYMENT.md` | `PROJECT_CREATED` |
| Demo runbook | `docs/DEMO_RUNBOOK.md` | `PROJECT_CREATED` |
| Release checklist | `docs/RELEASE_CHECKLIST.md` | `PROJECT_CREATED` |
| Phase 3.1 readiness report | `docs/RELEASE_READINESS_PHASE3.1.md` | `PROJECT_CREATED` |
| Third-party component inventory | `docs/THIRD_PARTY_COMPONENTS.md` | `PROJECT_CREATED` (component facts inherited from upstream) |
| Third-party target configuration guide | `docs/THIRD_PARTY_TARGET_CONFIGURATION.md` | `PROJECT_CREATED` |
| UI/UX design system | `docs/UI_UX_DESIGN_SYSTEM.md` | `PROJECT_CREATED` |
| README / product description | `README.md` | `PROJECT_CREATED` |
| Acquisition documents | `release/acquisition/` | `PROJECT_CREATED` (Phase 3.2) |

## 3. Product branding and visual design

| Asset | Reference | Status |
|---|---|---|
| "MANTLE" product name and wordmark usage in UI/docs | Text throughout `apps/web/`, `README.md`, `docs/` | `OWNER_CONFIRMATION_REQUIRED` — no trademark search, registration, or assignment document exists in the repository |
| Shield emblem rendered in code (SVG component) | `apps/web/components/ui/ShieldEmblem.tsx` | `PROJECT_CREATED` (code-authored vector, no external image asset) |
| "Premium Emerald Intelligence" visual language, palette, typography, spacing rules | `docs/UI_UX_DESIGN_SYSTEM.md`, `apps/web/styles/globals.css`, `apps/web/tailwind.config.js` | `PROJECT_CREATED` |
| Logo image files, favicons, product screenshots, demo videos, slide decks | None found in repository | Not applicable — no such assets exist to transfer |
| Domain names and DNS accounts | No domain reference found anywhere in repository | `EXCLUDED_FROM_TRANSFER` — no domain is owned or implied by this repository |

## 4. Test fixtures and demo material

| Asset | Reference | Status |
|---|---|---|
| Synthetic red-team scenarios and fixtures | `apps/api/tests/`, `apps/api/benchmark/fixtures.py`, `apps/api/redteam/catalog.py` | `PROJECT_CREATED` |
| Synthetic credential strings used only to exercise auth tests and UI forms (e.g. `RCVerify!2026`, `RCRole!2026AB`, `AuditorStrong!2026`) | `apps/api/tests/`, `apps/web/__tests__/` | `PROJECT_CREATED` — test-only fixtures, not real accounts; `EXCLUDED_FROM_TRANSFER` as credentials |
| Deliberately fake token-shaped strings used to test secret scrubbing (e.g. `sk-1234…`) | `apps/api/tests/test_release_hardening.py` | `PROJECT_CREATED` — synthetic, intentionally invalid |
| Demo scripts and runbook | `scripts/run_demo.ps1`, `scripts/stop_demo.ps1`, `scripts/demo_env.ps1`, `docs/DEMO_RUNBOOK.md` | `PROJECT_CREATED` |
| Runtime demo databases, logs, PID files | `apps/data/demo/` (`demo_mantle.db`, `p31_e2e_mantle.db`, `p31_verify_mantle.db`, `demo_audit.log`, `demo_pids.json`, `logs/`, `external_mcp/`) | `EXCLUDED_FROM_TRANSFER` — generated runtime state, git-ignored, contains hashed test accounts |
| Generated demo credential files | Removed in Phase 3.2 (`apps/data/demo/p31_e2e.env`, `apps/data/demo/p31_verify.env`) | `EXCLUDED_FROM_TRANSFER` — deleted, unreferenced, not reproducible artifacts |

## 5. Third-party components (not owned by MANTLE)

| Component | Version | Licence | Status |
|---|---|---|---|
| Python MCP SDK (`mcp`) | 2.3.0 | MIT | `THIRD_PARTY_LICENSE` |
| `@modelcontextprotocol/server-filesystem` | 2.4.1 | MIT per upstream README; **no LICENSE file shipped in the npm tarball** | `THIRD_PARTY_LICENSE` + `TRANSFERABILITY_REVIEW_REQUIRED` (notice text must be included) |
| FastAPI, uvicorn, pydantic, httpx, pytest, mypy | pinned in `requirements.txt` | MIT / BSD-3-Clause | `THIRD_PARTY_LICENSE` |
| Next.js, React, Tailwind, PostCSS, autoprefixer, ESLint, Jest, Testing Library, TypeScript | pinned in `apps/web/package.json` | MIT / Apache-2.0 | `THIRD_PARTY_LICENSE` |
| Ollama runtime | host-installed, optional | MIT | `THIRD_PARTY_LICENSE` |
| Qwen2.5-3B model weights | `qwen2.5:3b`, never auto-downloaded | Apache-2.0 (upstream claim) | `THIRD_PARTY_LICENSE` + `TRANSFERABILITY_REVIEW_REQUIRED` — weights are not in the repository |
| SQLite | Python stdlib | Public domain | `THIRD_PARTY_LICENSE` |
| Docker base images | `python:3.14-slim-bookworm`, `node:24-bookworm-slim` | PSF / MIT + Debian package licences | `THIRD_PARTY_LICENSE` + `TRANSFERABILITY_REVIEW_REQUIRED` if images (not just Dockerfiles) are distributed |

## 6. AI-generated / AI-assisted contributions

Development of this repository involved substantial AI-assisted code generation across multiple
phases, as recorded in phase documentation (`docs/ARCHITECTURE.md`, `docs/RELEASE_READINESS_PHASE3.1.md`).
Machine assistance does not by itself establish or defeat ownership; the applicable provider terms
and the human review/assignment chain are **not documented in the repository**.

| Item | Status |
|---|---|
| Provenance record per file (which tool/model produced which lines) | Not available — `OWNER_CONFIRMATION_REQUIRED` |
| Human review and acceptance of AI-assisted output | Recorded only in phase-level narrative, not per-file — `OWNER_CONFIRMATION_REQUIRED` |
| Applicable AI-provider terms and their effect on assignment | Not in repository — `OWNER_CONFIRMATION_REQUIRED` (counsel question L-2) |

## 7. User-specific / environment-specific configuration

| Asset | Reference | Status |
|---|---|---|
| Local production environment file (when generated) | `deploy/.env.production` | `EXCLUDED_FROM_TRANSFER` — contains live secrets; git-ignored |
| Environment templates | `.env.example`, `deploy/.env.production.example` | `PROJECT_CREATED` — safe to transfer; **no secret values** (Phase 3.2 replaced placeholder values with explicit generator markers) |
| Local application database | `apps/data/mantle.db` | `EXCLUDED_FROM_TRANSFER` — local runtime state, git-ignored |
| Host machine paths, usernames | One synthetic test fixture path previously embedded a personal Windows username; neutralised to `C:\Users\example\…` in Phase 3.2 | `PROJECT_CREATED` after fix |
| Personal accounts, e-mail, GitHub/API credentials, session tokens | Not present in repository | `EXCLUDED_FROM_TRANSFER` |

## 8. Excluded from any transfer by default

- Personal accounts, e-mail addresses, GitHub/registry credentials, API keys, session tokens.
- `deploy/.env.production` and any other real secret file.
- All SQLite databases (`apps/data/*.db`, `apps/data/demo/*.db`) and their WAL/SHM files.
- Runtime logs, PID files, generated evidence exports and temporary archives.
- `node_modules/`, `.next/`, virtual environments, caches.
- Third-party code that MANTLE does not own (dependencies are redistributed under their own terms, or fetched by the recipient).

## 9. Items still requiring owner confirmation

1. Authorship and contributor assignment for all project files (no per-file provenance in repository).
2. Chain of title for AI-assisted contributions and the applicable provider terms.
3. Trademark status and any claim to the "MANTLE" name in relevant jurisdictions.
4. Whether any domain, e-mail account, or marketplace listing is to be included (none referenced in-repo).
5. Whether the MIT notice text for `@modelcontextprotocol/server-filesystem@2.4.1` will be shipped with distributions that include the pinned package.
6. Whether Docker base-image redistribution obligations apply to the intended delivery form.
7. Absence of a repository-level `LICENSE` file — an overall outbound licence requires owner decision and legal review (see `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md`).
