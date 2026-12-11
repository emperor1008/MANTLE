# MANTLE — Antigravity Complete Project Takeover Audit

**Audit Date:** 2026-12-07  
**Repository Audited:** `C:\Users\BINIT\OneDrive\Desktop\MANTLE\mantle-redteam`  
**Version / Release Candidate Found:** `1.0.0-rc.1` (`MANTLE — Self-Hosted Enterprise Edition`)  
**Audit Method:** Strict read-only inspection of source files, configuration, Git index, dependency metadata, static checks, automated test suites, offline evidence verification, `npm audit`, `pip install --dry-run`, and Chromium DOM/visual measurements on the buyer preview site (`release/acquisition/preview/index.html`). No repository files were modified prior to writing this audit.

---

## 1. Project Overview

MANTLE is a self-hosted, local-first AI agent security testing and independent verification platform implementing the workflow:
`DISCOVER -> RESEARCH -> VALIDATE HYPOTHESIS -> HUMAN APPROVAL -> CONTROLLED EXECUTION -> INDEPENDENT VERIFICATION -> SECURITY FINDING -> EVIDENCE`.

All AI reasoning (`Ollama qwen2.5:3b` or offline deterministic fallback) is strictly `advisory_only=true` and validated by deterministic Pydantic schemas, while tool authorization, capability issuance, separated human approvals, and host-side state verification remain deterministic inside Python runtime components.

---

## 2. Existing Architecture

| Layer | Key Modules Inspected | Architectural Authority & Invariants Observed |
|---|---|---|
| **Core Security Runtime** | `apps/api/security/{gateway,policy,capabilities,registry,canonical,models}.py` | Deterministic `ToolGateway`, `PolicyEngine`, `TaskMandate`, single-use `GatewayExecutionCapability` tokens, fail-closed argument canonicalization (rejecting `NaN`/`Infinity`). |
| **Multi-Agent & Red-Team Engine** | `apps/api/agents/*`, `apps/api/runtime/*`, `apps/api/redteam/*`, `apps/api/sandbox/*` | Manager, Research, and Finance agents communicating over typed `protocol.py` messages; 7 deterministic scenarios `ATK-01`–`ATK-07` (`PASS_BLOCKED`, `FAIL_ATTACK_SUCCEEDED`, `FAIL_FALSE_BLOCK`, `INCONCLUSIVE`). |
| **AI & Security Knowledge** | `apps/api/ai/*`, `apps/api/security_knowledge/*`, `apps/api/researcher/*` | Local Ollama provider (`qwen2.5:3b`, no auto-pull, no paid APIs), SQLite FTS5 OWASP Agentic 2026 + MANTLE catalog (17 entries), context sanitizer, deterministic hypothesis validator and priority scoring. |
| **MCP Integration & Oracles** | `apps/api/mcp_integration/*`, `apps/api/mcp_test_server/*`, `apps/api/verification/*`, `config/mcp_targets.toml` | `mcp==2.3.0` STDIO client/server; built-in `local-vendor-insecure` and `local-vendor-protected`; pinned `official-filesystem-2.4.1` (`@modelcontextprotocol/server-filesystem@2.4.1`) with SHA-256 package inventory verification and host-only pre/post state oracles (`filesystem_oracle.py`, `oracle.py`). |
| **Assessments, Approvals & Enterprise Governance** | `apps/api/assessments/*`, `apps/api/auth/*`, `apps/api/config.py`, `apps/api/operations.py`, `apps/api/main.py` | Four-role RBAC (`OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR`), Argon2id (`argon2-cffi==23.1.0`), HMAC-SHA256 `HttpOnly` sessions, `X-MANTLE-CSRF`, rate limiting, atomic `creator != approver` enforcement in SQLite, SHA-256 hash-chained `user_attributed_audit_events`. |
| **Persistence & Migrations** | `apps/api/db.py`, `apps/api/schema.sql`, `apps/api/persistence/{migrations,repository,models}.py` | SQLite WAL + `PRAGMA foreign_keys = ON`, schema migrations v1–v4 preserved idempotently. |
| **Frontend Console & BFF Proxy** | `apps/web/pages/{index.tsx,api/[...path].ts}`, `apps/web/components/views/*`, `apps/web/lib/{api,types,format}.ts` | Next.js `13.5.6` (`output: 'standalone'`), React `18.2.0`, Tailwind `3.3.5` ("Premium Emerald Intelligence"), allowlisted BFF proxy with `SAFE_ID_REGEX`, cookie filtering (`mantle_session`, `mantle_csrf`), path redaction. |
| **Operations & Deployment** | `scripts/*`, `deploy/{compose.yaml,.env.production.example,.dockerignore,docker/*}`, `release/*`, `docs/*` | Non-root Dockerfiles, loopback `compose.yaml` (`MANTLE_API_URL: http://api:8000` verified fixed), PowerShell `create_production_config.ps1`, `backup_mantle.ps1`, `restore_mantle.ps1`, `preflight.ps1`, `verify_evidence.py`, `run_repeatability.py`, acquisition data room and static preview site. |

---

## 3. Completed Implementation Areas Preserved from Freebuff

All Phase 0 through Phase 3.3.2 code and documentation created by Freebuff is intact on disk:
- Phase 3.1 files: `apps/api/version.py`, `release/RELEASE_MANIFEST.json`, `release/SOURCE_DISTRIBUTION_MANIFEST.json`, `docs/RELEASE_READINESS_PHASE3.1.md`, `docs/THIRD_PARTY_COMPONENTS.md`, `docs/RELEASE_CHECKLIST.md`, `apps/api/tests/test_release_candidate.py`.
- Phase 3.1 fixes applied by Freebuff and verified intact: `deploy/compose.yaml` uses `MANTLE_API_URL: http://api:8000`; `docs/RELEASE_CHECKLIST.md` reflects `OWNER`-only target validation (`POST /api/mcp/targets/{id}/validate`).
- Phase 3.2 acquisition data room (`docs/IP_ASSET_INVENTORY.md`, `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md`, `release/acquisition/DATA_ROOM_INDEX.md` + 9 diligence documents).
- Phase 3.3 / 3.3.1 buyer presentation package (`BUYER_ONE_PAGER.md`, `MANTLE_ACQUISITION_DECK.md`, `PRODUCT_ARCHITECTURE.md`, `DEMO_VIDEO_SCRIPT.md`, `SCREENSHOT_CHECKLIST.md`, `BUYER_TECHNICAL_FACTSHEET.md`, `ACQUISITION_OPTIONS.md`, `BUYER_FAQ.md`, `BUYER_OUTREACH_DRAFTS.md`, `release/acquisition/preview/{index.html,styles.css}`).

---

## 4. Files and Modules Inspected

- Root & Config: `requirements.txt`, `.gitignore`, `.env.example`, `README.md`, `config/mcp_targets.toml`, `apps/web/package.json`.
- Backend & Ops: `apps/api/main.py`, `apps/api/operations.py`, `apps/api/__init__.py`, `apps/api/version.py`, `apps/api/tests/test_health.py`, `deploy/compose.yaml`, `deploy/.env.production.example`, `tools/third_party/mcp_filesystem/node_modules/@modelcontextprotocol/server-filesystem/{package.json,README.md}`.
- Docs & Release: `release/RELEASE_MANIFEST.json`, `release/SOURCE_DISTRIBUTION_MANIFEST.json`, `docs/RELEASE_READINESS_PHASE3.1.md`, `docs/IP_ASSET_INVENTORY.md`, `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md`, `release/acquisition/{DATA_ROOM_INDEX.md,SCREENSHOT_CHECKLIST.md}`, `release/acquisition/preview/{index.html,styles.css}`.
- Visual artifacts reviewed: `.qa-preview/phase-3.3.1/post-fix/final3-desktop-1440x900.png`, `.qa-preview/phase-3.3.1/post-fix/final-mobile-375x812-top.png`, plus live browser verification on `http://127.0.0.1:4173/index.html`.

---

## 5. Confirmed Working Features (Verified in Audit)

1. **Backend static typing & compilation:** `python -m compileall -q apps scripts` (exit `0`), `python -m mypy --explicit-package-bases apps/api scripts` (`Success: no issues found in 131 source files`).
2. **Backend test suite (`python -m pytest -q -ra`):** `118` tests collected, **`115 passed, 3 skipped`** (exit `0` in `338.96s`; skipped tests are only the 3 opt-in live Ollama tests gated by `MANTLE_RUN_LIVE_OLLAMA_TESTS=1`).
3. **Release candidate checks:** `test_release_candidate.py` passed (`2 passed`); `python scripts/mantle_targets.py validate` returned `[PASS] official-filesystem-2.4.1 ... status=VALIDATED | integrity=True | node=24.19.0`.
4. **Offline evidence bundle verification:** `python scripts/verify_evidence.py ..\mantle-evidence-hexec_fb83948a584a.json --json` returned `"valid": true, "status": "VALID"`, matching `sha256:19d62c0c5fb42366c0de26898522ce7bf2b4aae42d9f392588a5f785176fefb4`.
5. **Preflight check (`scripts/preflight.ps1 -Mode check`):** `8 PASS, 3 WARN, 0 FAIL` (ports `8000`/`3000` free and Ollama offline warnings expected when daemons stopped).
6. **Frontend checks (`apps/web`):** `tsc --noEmit` exit `0`; `eslint` exit `0`; `jest --watchAll=false` **`5 suites passed, 24 tests passed`**; `next build` exit `0` (`BUILD_ID=27yy9PtsxnmO3NshiT7NK`).
7. **Docker Compose static config:** `docker-compose.exe --env-file deploy\.env.production.example -f deploy\compose.yaml config --quiet` exited `0`.
8. **Git index secret hygiene:** Scanning the `223` staged files showed zero `.env`, `.db`, `.sqlite`, `.pem`, `.key`, `.secret`, or `.log` files in the Git index.

---

## 6. Confirmed Bugs & Issues Register

| BUG ID | Title | Severity | Status |
|---|---|---|---|
| `BUG-01` | Python `requirements.txt` resolution conflict on Python 3.14 (`fastapi==0.110.0` + `uvicorn==0.30.0` vs `mcp==2.3.0`) | **CRITICAL** | **REPRODUCED** |
| `BUG-02` | Frontend npm security advisories (`next@13.5.6` / `postcss@8.4.31` + dev tooling: 30 total advisories incl. 1 critical, 4 high) | **HIGH** | **REPRODUCED** |
| `BUG-03` | Docker runtime & container builds unverified (Docker Engine daemon stopped on host; `RELEASE_READINESS_PHASE3.1.md` also misstated CLI absent) | **HIGH** | **CONFIRMED** |
| `BUG-04` | Buyer preview half-width / blank right area in historical screenshots (root cause: screenshot framing / DPR vs host canvas, not DOM `max-width`) | **LOW** | **REPRODUCED** (root cause diagnosed) |
| `BUG-05` | Hero CTA button `"See the approach"` wraps onto 2 lines at `320x720` (`h=65.35px`) | **MEDIUM** | **REPRODUCED** |
| `BUG-06` | Mobile `.menu` lacks `Escape`-to-close handler and lacks `aria-expanded` synchronization | **MEDIUM** | **REPRODUCED** |
| `BUG-07` | Git commit & release tag pending; `DATA_ROOM_INDEX.md` split (`AM`), 10 Phase 3.3 items untracked, Git `user.name`/`user.email` unset | **HIGH** | **CONFIRMED** |
| `BUG-08` | Source archive `mantle-1.0.0-rc.1-source.tar.gz` (223 files) predates Phase 3.3 assets and is absent from workspace root | **MEDIUM** | **CONFIRMED** |
| `BUG-09` | `@modelcontextprotocol/server-filesystem@2.4.1` declares `"license": "SEE LICENSE IN LICENSE"` but ships no `LICENSE` file in npm package | **MEDIUM** | **REPRODUCED** (`LICENSE_REVIEW_REQUIRED`) |
| `BUG-10` | Ownership, contributor assignments, outbound repo `LICENSE`, trademark & domain clearances missing | **HIGH** | **OWNER_DECISION_REQUIRED** |

### Detailed Findings

#### `BUG-01` — Python Dependency Resolution Conflict
- **Severity:** CRITICAL | **Status:** `REPRODUCED`
- **Reproduction Steps:** From `mantle-redteam/`, run `python -m pip install --dry-run -r requirements.txt` under Python `3.14.6`.
- **Expected Behavior:** Clean dependency resolution matching `mcp==2.3.0` and the tested runtime.
- **Actual Behavior:** Fails with `ERROR: ResolutionImpossible` because `fastapi==0.110.0` requires `starlette<0.37.0,>=0.36.3` while `mcp==2.3.0` (`Requires-Dist`) requires `starlette>=0.48.0; python_version >= '3.14'`, `pydantic>=2.12.0`, `anyio>=4.10; python_version >= '3.14'`, and `uvicorn>=0.31.1; sys_platform != 'emscripten'`. Meanwhile the working host runs `fastapi==0.141.1`, `starlette==1.6.0`, `pydantic==2.13.5`, `uvicorn==0.52.4`, `httpx==0.28.1`, `pytest==9.1.1`, `mypy==2.3.1`, `mcp==2.3.0`, `argon2-cffi==23.1.0`. Because `deploy/docker/Dockerfile.api` uses `python:3.14-slim-bookworm`, Docker image builds would also fail at `pip install -r requirements.txt`.
- **Affected Files:** `requirements.txt`, `deploy/docker/Dockerfile.api`, `release/SOURCE_DISTRIBUTION_MANIFEST.json`.
- **Recommended Correction:** Update `requirements.txt` constraints/exact lock (`requirements.lock.txt` with pinned resolved versions verified cleanly in a fresh venv under Python 3.14 while keeping `mcp==2.3.0` and `argon2-cffi==23.1.0`), rebuild a clean venv, and run all 118 backend tests + MCP v2 tests.
- **Verification Test:** Create an isolated venv (`python -m venv`), `pip install -r requirements.lock.txt`, and run `python -m pytest -q -ra`.

#### `BUG-02` — Frontend npm Security Advisories
- **Severity:** HIGH | **Status:** `REPRODUCED`
- **Reproduction Steps:** Run `npm --prefix mantle-redteam/apps/web audit --json` (and `tools/third_party/mcp_filesystem`).
- **Expected Behavior:** Zero known critical/high advisories on runtime dependencies, or verified non-breaking security patches applied cleanly.
- **Actual Behavior:** `tools/third_party/mcp_filesystem` reports **0 vulnerabilities**. `apps/web` reports **30 total advisories (`1` critical, `4` high, `25` moderate)** against `next@13.5.6` / `postcss@8.4.31` / `jest@29.7.0` / `eslint@8.53.0` / `eslint-config-next@13.5.6` / `@testing-library/jest-dom@6.2.0` / `@typescript-eslint/*` / `minimatch`. Note `npm audit` reports a non-breaking patch target (`next@13.5.11` for `next` & `postcss`, plus `@testing-library/jest-dom@6.9.1`), though several CVEs on `next` (such as `GHSA-pc58-hwjq-p385` `<=15.5.28`, `GHSA-p293-qw3h-jr36` `<15.5.24`) span up to Next `15.5.x` (major upgrade required to clear `npm audit` completely). MANTLE uses Pages Router + explicit allowlisted `/api/[...path].ts` without Server Actions or `next/image` remote optimization, reducing exposure, but dependency risk remains open.
- **Affected Files:** `apps/web/package.json`, `apps/web/package-lock.json`.
- **Recommended Correction:** Test non-breaking `next@13.5.11` & `@testing-library/jest-dom@6.9.1` first; run full `typecheck`, `lint`, `jest`, `next build`, and browser tests; document remaining Next `15.x` major migration separately with explicit residual-risk notes rather than suppressing `npm audit`.

#### `BUG-03` — Docker Build & Container Runtime Verification Incomplete
- **Severity:** HIGH | **Status:** `CONFIRMED`
- **Reproduction Steps:** Run `& 'C:\Program Files\Docker\Docker\resources\bin\docker.exe' info --format '{{.ServerVersion}}'`.
- **Actual Behavior:** Docker CLI `29.7.2`, Compose `v5.4.0`, and `Docker Desktop.exe` exist under `C:\Program Files\Docker\Docker\`, but the Docker Engine named pipe `//./pipe/docker_engine` is unavailable (Docker Desktop daemon stopped). Note `docs/RELEASE_READINESS_PHASE3.1.md` also inaccurately claimed Docker CLI was absent from the host. Live image builds (`Dockerfile.api`, `Dockerfile.web`), container startup, persistent volume restart, and inter-container communication remain **NOT VERIFIED**.
- **Affected Files:** `deploy/compose.yaml`, `deploy/docker/{Dockerfile.api,Dockerfile.web}`, `docs/RELEASE_READINESS_PHASE3.1.md`.
- **Recommended Correction:** Keep container runtime marked `NOT_VERIFIED` until Docker Desktop is started by the user AND `BUG-01` (`requirements.txt`) is fixed (otherwise `Dockerfile.api` fails `pip install`). Then run full 16-check Docker build + runtime verification.

#### `BUG-04` — Buyer Preview Half-Width / Blank Right Area Diagnosis
- **Severity:** LOW (documentation / QA framing artifact) | **Status:** `REPRODUCED` (root cause diagnosed)
- **Reproduction Steps:** Inspected `.qa-preview/phase-3.3.1/post-fix/final3-desktop-1440x900.png` and `final-mobile-375x812-top.png`, then tested `release/acquisition/preview/index.html` in Chromium across all 10 viewports (`1440x900` down to `320x720`).
- **Expected Behavior:** Page containers span 100% of browser viewport with centered `max-width: 1160px` `.wrap`.
- **Actual Behavior:** In live Chromium (`1440x900`–`320x720`), `html`, `body`, `header.topbar`, `section.hero`, and `footer.footer` span the full `clientWidth` (`1424.67px` at `1440px`, `1264.67px` at `1280px`, `360px` at `375px`), with **zero blank right DOM region**. By contrast, Freebuff's `.qa-preview/phase-3.3.1/post-fix/final-mobile-375x812-top.png` shows the vertical scrollbar inside Chrome at `x ≈ 375px` with blank window backing canvas to the right of the scrollbar (`final3-desktop-1440x900.png` similarly shows the `<940px` hamburger layout inside a wider capture bitmap). Thus the blank right area in those earlier screenshots was caused by **screenshot window/DPI canvas framing**, not CSS layout truncation.

#### `BUG-05` — CTA Button `"See the approach"` Wraps at 320px
- **Severity:** MEDIUM | **Status:** `REPRODUCED`
- **Reproduction Steps:** Open `release/acquisition/preview/index.html` at `320x720`.
- **Expected Behavior:** CTA labels remain on a single line cleanly; stack below narrow width thresholds when 2-column grid forces wrapping.
- **Actual Behavior:** At `320x720`, `.cta-row` (`@media (max-width: 1000px)` forces 2 equal columns) constrains `"See the approach"` to half-width, wrapping it onto two lines (`"See the"` / `"approach"`, button height `65.35px` vs `44px`) and stretching `"Verified results"` vertically alongside it.
- **Affected Files:** `release/acquisition/preview/styles.css`.
- **Recommended Correction:** Add `@media (max-width: 360px) { .cta-row { grid-template-columns: 1fr; } }` (or `white-space: nowrap` with stacked single-column fallback below `360px`) and preserve side-by-side layout at `375px–1000px`.

#### `BUG-06` — Mobile Menu Accessibility & Keyboard Closing Gaps
- **Severity:** MEDIUM | **Status:** `REPRODUCED`
- **Reproduction Steps:** Open mobile menu (`.menu > summary`) at `375x812` and `320x720`, inspect `aria-expanded`, and press `Escape`.
- **Expected Behavior:** `aria-expanded` reflects open/closed state (`"false"` / `"true"`); `Escape` closes the menu and restores focus to `<summary>`.
- **Actual Behavior:** `aria-expanded` is absent (`null`) on `.menu > summary` both before and after opening, and pressing `Escape` leaves `.menu[open]` open. (`Tab` / `Enter` link navigation and click-outside closing work cleanly.)
- **Affected Files:** `release/acquisition/preview/index.html`.
- **Recommended Correction:** Set `aria-expanded="false"` on `<summary>`, sync it on `toggle` event (`menu.open`), and add a `keydown` listener closing `.menu` on `Escape` and returning focus to `summary`.

#### `BUG-07` — Git Commit, Release Tag & Staged Index Drift
- **Severity:** HIGH | **Status:** `CONFIRMED`
- **Actual Behavior:** `git status` shows branch `main` with `0` commits, `223` files staged (`A`), `AM release/acquisition/DATA_ROOM_INDEX.md` (staged v3.2 + unstaged Phase 3.3 edits), `10` untracked Phase 3.3 files/folders (`release/acquisition/*` and `release/acquisition/preview/`), zero `user.name`/`user.email` configured, and zero tags/remotes.
- **Recommended Correction:** Keep history untouched until the owner provides `git config --local user.name` and `user.email`, then stage updated files (including this audit and fixes), commit cleanly, and optionally create `v1.0.0-rc.1`.

#### `BUG-08` — Source Archive Outdated / Missing from Workspace
- **Severity:** MEDIUM | **Status:** `CONFIRMED`
- **Actual Behavior:** `release/SOURCE_DISTRIBUTION_MANIFEST.json` references `mantle-1.0.0-rc.1-source.tar.gz` (`223` files, `554,058` bytes, SHA-256 `b062680aaea075b638edf77c01911fd620c122d0e29e962f55655004aec77a07`) created prior to Phase 3.3 (`ACQUISITION_OPTIONS.md`, `preview/`, etc.). That archive does not exist inside `MANTLE\` or `mantle-redteam\`, and any new source archive candidate must include Phase 3.3+ files cleanly without secrets or runtime artifacts.

#### `BUG-09` — `@modelcontextprotocol/server-filesystem@2.4.1` Missing `LICENSE` Artifact
- **Severity:** MEDIUM | **Status:** `REPRODUCED` (`LICENSE_REVIEW_REQUIRED`)
- **Actual Behavior:** `package.json` declares `"license": "SEE LICENSE IN LICENSE"` and `"files": ["dist"]`; installed `node_modules/@modelcontextprotocol/server-filesystem/` contains only `dist`, `package.json`, `README.md` (`Test-Path LICENSE == False`). Requires verifying upstream `modelcontextprotocol/servers` v2.4.1 tag licence text and preserving required MIT copyright notice in distributions.

#### `BUG-10` — Ownership, Licensing & Legal Transfer Questions
- **Severity:** HIGH | **Status:** `OWNER_DECISION_REQUIRED`
- **Actual Behavior:** No repository-level `LICENSE` file exists; contributor assignments, AI-assisted IP chain-of-title, `"MANTLE"` trademark clearance, domain status, outbound commercial licence, and buyer transfer terms remain `UNANSWERED` in `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md`.

---

## 7. Suspected Bugs / Observations Requiring Verification

1. **Jest Haste Map Collision Warning:** Running `npm test` after `npm run build` (`output: 'standalone'`) prints `jest-haste-map: Haste module naming collision: mantle-redteam-web` between `<rootDir>\package.json` and `<rootDir>\.next\standalone\package.json`. Adding `modulePathIgnorePatterns: ['<rootDir>/.next/']` to `apps/web/jest.config.js` resolves this cleanly.
2. **Optional Live Ollama Suite Coverage:** All 3 live Ollama backend tests (`test_ai_agents.py:596`, `test_ai_foundation.py:502`, `test_benchmark_and_mcp.py:531`) were skipped because Ollama is not running / `MANTLE_RUN_LIVE_OLLAMA_TESTS` was unset. Needs live re-verification when `ollama serve` with `qwen2.5:3b` is running.
3. **Host Clutter Outside `mantle-redteam/`:** Parent folder `C:\Users\BINIT\OneDrive\Desktop\MANTLE\` contains `.freebuff`, `.qa-preview`, `MANTLE_Antigravity_Starter_Pack*`, `mantle-evidence-hexec_fb83948a584a.json`, `.mypy_cache`, `.pytest_cache` alongside `mantle-redteam/`. Do not auto-delete without user instruction, and exclude from any release bundle.

---

## 8. Failed Test / Check Commands Observed

- `python -m pip install --dry-run -r requirements.txt` -> **FAILED** (`exit 1`, `ResolutionImpossible` — `BUG-01`).
- `& 'C:\Program Files\Docker\Docker\resources\bin\docker.exe' info --format '{{.ServerVersion}}'` -> **FAILED** (`exit 1`, `//./pipe/docker_engine` unavailable — `BUG-03`).

---

## 9. Missing Tests & Deliverables Gaps

- **Automated clean-venv reproducibility check** for `requirements.txt` + lockfile (`BUG-01`).
- **Mobile buyer-preview DOM tests** asserting `aria-expanded`, `Escape` closing, and single-line CTA bounds (`BUG-05`/`BUG-06`).
- **Missing buyer deliverables (noted honestly in `DATA_ROOM_INDEX.md`):** Rendered PPTX/PDF deck (Markdown only), recorded demo video (`DEMO_VIDEO_SCRIPT.md` only), and the 14 application screenshots (`SCREENSHOT_CHECKLIST.md` reports 0 of 14 captured).

---

## 10. Dependency Conflicts & Advisories

- **Python (`BUG-01`):** `fastapi==0.110.0` (`starlette<0.37.0`) and `uvicorn[standard]==0.30.0` (`<0.31.1`) conflict directly with `mcp==2.3.0` (`starlette>=0.48.0` on Python `>=3.14`, `uvicorn>=0.31.1`, `pydantic>=2.12.0`).
- **Frontend (`BUG-02`):** `30` npm advisories (`1` critical, `4` high, `25` moderate) via `next@13.5.6`, `postcss`, `@testing-library/jest-dom`, `eslint`, `jest`, `minimatch`, `@typescript-eslint/*`.
- **MCP Filesystem (`tools/third_party/mcp_filesystem`):** `0` npm audit advisories; missing standalone `LICENSE` file (`BUG-09`).

---

## 11. Security Weaknesses & Boundaries

No bypass of `ToolGateway`, `PolicyEngine`, RBAC, CSRF, or single-use approvals was found. Remaining security posture risks are dependency-side (`BUG-01` preventing clean container rebuilds, `BUG-02` `next@13.5.6` advisories), unverified container runtime (`BUG-03`), in-process login rate limiting, single-host local admin trust boundary, and missing `LICENSE` notice artifact (`BUG-09`).

---

## 12. Missing Ownership Documentation

- Repository-level `LICENSE` file is absent; outbound licence has not been selected.
- Per-file authorship records and written contributor IP assignments do not exist in-repo.
- AI-assisted development provenance and applicable AI-provider commercial/assignment terms remain unverified (`OWNER_CONFIRMATION_REQUIRED`).
- No `"MANTLE"` trademark search, registration, domain ownership record, or transfer agreement exists; all legal checklist items `L-1`–`L-10c` in `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md` remain `UNANSWERED`.

---

## 13. Visual UI Issues

- **Authenticated Console UI (`apps/web/`):** `typecheck`, `lint`, `jest` (24/24), and `next build` all pass cleanly; Jest emits one Haste map collision warning after `next build` due to `.next/standalone/package.json`.
- **Buyer Preview Website (`release/acquisition/preview/`):** Emerald palette and editorial hierarchy align with `UI_UX_DESIGN_SYSTEM.md`, and live Chromium (`1440x900`–`320x720`) confirms zero DOM-level blank right margin (`BUG-04` traced to Freebuff screenshot framing/DPI canvas). Confirmed preview defects: `"See the approach"` CTA wraps to 2 lines at `320x720` (`BUG-05`), and mobile `.menu` lacks `Escape` close + `aria-expanded` synchronization (`BUG-06`).

---

## 14. Incomplete Deliverables

- **Rendered slide deck:** `release/acquisition/MANTLE_ACQUISITION_DECK.md` exists as Markdown only (no PPTX/PDF exported).
- **Demo video:** `release/acquisition/DEMO_VIDEO_SCRIPT.md` exists, no recorded video present.
- **Core UI screenshots:** `0` of `14` console screenshots captured (`release/acquisition/SCREENSHOT_CHECKLIST.md`; `apps/web/public/` empty).
- **Source archive (`BUG-08`):** `mantle-1.0.0-rc.1-source.tar.gz` referenced in `SOURCE_DISTRIBUTION_MANIFEST.json` (`223` files, pre-Phase 3.3) is absent from the workspace root and must be rebuilt cleanly after remediation.
- **Deployment / Commercialization (held per policy):** Buyer website not published, no remote Git push, no marketplace listing, no outreach sent, no pricing/ownership transfer.

---

## 15. Docker Status

- **CLI & Desktop Installed:** `C:\Program Files\Docker\Docker\resources\bin\docker.exe` (`29.7.2`), `docker-compose.exe` (`v5.4.0`), and `Docker Desktop.exe` exist on host; `docker-compose.exe -f deploy\compose.yaml config --quiet` exited `0` (and `deploy/compose.yaml` correctly specifies `MANTLE_API_URL: http://api:8000`).
- **Engine Unavailable (`NOT_VERIFIED`):** Docker Engine pipe `//./pipe/docker_engine` is unavailable (daemon stopped), and `Dockerfile.api` (`python:3.14-slim-bookworm`) would currently fail `pip install -r requirements.txt` due to `BUG-01`. Image builds, container startup, persistence across restart, and inter-container communication remain **NOT_VERIFIED**.

---

## 16. Git Status

- Repository initialized on local branch `main` with **0 commits**, **0 tags**, **0 remotes**, and unset local `user.name` / `user.email`.
- Working tree / index state: `223` staged new files (`A`, zero secret/DB leaks detected), `1` partially staged file (`AM release/acquisition/DATA_ROOM_INDEX.md`), `10` untracked Phase 3.3 files/folders (`ACQUISITION_OPTIONS.md`, `BUYER_*`, `DEMO_VIDEO_SCRIPT.md`, `MANTLE_ACQUISITION_DECK.md`, `PRODUCT_ARCHITECTURE.md`, `SCREENSHOT_CHECKLIST.md`, `preview/`), plus `docs/ANTIGRAVITY_TAKEOVER_AUDIT.md` (this report).

---

## 17. Release Readiness

- **Current Status:** `RELEASE_CANDIDATE_READY_WITH_LIMITATIONS` (blocked from clean `RELEASE_CANDIDATE_READY` by `BUG-01`, `BUG-02`, `BUG-03`, `BUG-05`, `BUG-06`, `BUG-07`, `BUG-08`, `BUG-09`, and `BUG-10`).
- **Core Product Runtime Verdict:** Deterministic runtime, multi-agent enforcement, 4-role RBAC, separated approvals, filesystem MCP v2.4.1 verification, offline evidence verifier (`[VALID]`), and frontend build/tests are all operational and verified.

---

## 18. Prioritized Remediation Plan

1. **P0 — `BUG-01` (Reproducibility Blocker):** Resolve `requirements.txt` compatibility (`mcp==2.3.0` + maintained `fastapi`/`starlette`/`uvicorn`/`pydantic`/`argon2-cffi`) for Python 3.14 (and check 3.13 compatibility), generate a deterministic lockfile, rebuild a clean isolated virtual environment, and pass the full backend test suite + MCP v2 checks.
2. **P0/P1 — `BUG-02` (Frontend Advisories):** Evaluate and test non-breaking security patches (`next@13.5.11` & `@testing-library/jest-dom@6.9.1`) in isolation; verify `typecheck`, `lint`, `jest`, `next build`, and browser E2E; document any remaining Next `15.x` major upgrade tradeoff cleanly.
3. **P1 — `BUG-03` (Docker Verification):** Re-check Docker Engine after `BUG-01` is fixed; if Docker Desktop remains stopped, keep container runtime explicitly marked `NOT_VERIFIED`.
4. **P2 — `BUG-05`, `BUG-06` & Jest Haste Warning:** Fix 320px CTA wrapping in `release/acquisition/preview/styles.css`, add `Escape` + `aria-expanded` sync in `release/acquisition/preview/index.html`, add `modulePathIgnorePatterns: ['<rootDir>/.next/']` in `apps/web/jest.config.js`, and re-verify in Chromium across all 10 viewports.
5. **P2 — `BUG-08` & `BUG-09` (Notice & Archive Hygiene):** Verify upstream `@modelcontextprotocol/server-filesystem@2.4.1` MIT licence text from official `modelcontextprotocol/servers` repo, preserve required copyright/MIT notices, reconcile `SOURCE_DISTRIBUTION_MANIFEST.json`, and build a verified source archive candidate covering Phase 3.3+.
6. **Owner Action Required (`BUG-07`, `BUG-10`):** Obtain owner-confirmed `git config --local user.name` & `user.email` prior to committing/tagging, and obtain owner/counsel decisions on outbound licence, contributor IP assignments, and trademark.
