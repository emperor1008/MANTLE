# MANTLE — Buyer Technical Fact Sheet

**Product:** MANTLE — AI Agent Security Testing & Verification Platform
**Version:** `1.0.0-rc.1` (Self-Hosted Enterprise Edition, single organization)
**Document date:** 2026-12-04 · Traceable to `release/RELEASE_MANIFEST.json`,
`release/SOURCE_DISTRIBUTION_MANIFEST.json`, `release/acquisition/RELEASE_VERIFICATION_SUMMARY.md`

> Read the limitations section before the capability list. MANTLE is a well-tested release
> *candidate*, not a production-proven deployment, and passing the included tests is not security
> certification.

## 1. Architecture summary

Three processes and one optional daemon, all bound to loopback by default:

1. **Next.js console** (`apps/web`, standalone output, `127.0.0.1:3000`) — role-gated views behind a
   single server-side BFF proxy route (`pages/api/[...path].ts`) with an explicit route allowlist, cookie
   filtering, CSRF header injection for mutations and internal-path redaction in errors.
2. **FastAPI backend** (`apps/api/main.py`, uvicorn, `127.0.0.1:8000`) — auth/RBAC, deterministic
   security core (`ToolGateway`, `PolicyEngine`, `ToolRegistry`), red-team runner, researcher, MCP
   integration, verification oracles, evidence chain, persistence.
3. **MCP stdio subprocess** — one of the built-in fixtures or the pinned third-party filesystem server.
4. **Optional local Ollama** (`127.0.0.1:11434`) — advisory hypothesis generation only.

Full diagram: `PRODUCT_ARCHITECTURE.md`.

## 2. Dependencies (pins as they exist today)

| Layer | Pins |
|---|---|
| Python (`requirements.txt`) | `fastapi==0.110.0`, `uvicorn[standard]==0.30.0`, `pydantic>=2.7.0,<3.0.0`, `httpx==0.27.0`, `mcp==2.3.0`, `argon2-cffi==23.1.0`, `pytest==8.2.2`, `mypy>=1.10.0` |
| Node web (`apps/web/package.json`) | `next@13.5.6`, `react@18.2.0`, `react-dom@18.2.0`, `tailwindcss@3.3.5`, `postcss@8.4.31`, `typescript@5.3.3`, `eslint@8.53.0`, `jest@29.7.0` |
| Third-party MCP target | `@modelcontextprotocol/server-filesystem@2.4.1` (exact, lockfile; SHA-256 inventory digest `sha256:74f6a4b5…`) |

Neither lockfile nor pins were changed during the release freeze.

## 3. Runtime prerequisites

| Requirement | Verified | Notes |
|---|---|---|
| Python 3.11+ | **3.14.6** | Clean install from `requirements.txt` **fails** on 3.14 (§12) |
| Node.js 24+ / npm 11+ | **24.19.0 / 11.17.0** | Required by the pinned filesystem server |
| Ollama + `qwen2.5:3b` | Optional | Never downloaded automatically; deterministic fallback is the default |
| Docker Engine / Compose | **NOT VERIFIED** | Not installed on the preparation host |
| Reverse proxy for TLS | Assumed | MANTLE ships no TLS termination or certificate management |

## 4. Supported integrations

| Target | Support level | Evidence |
|---|---|---|
| `local-vendor-insecure`, `local-vendor-protected` | Demonstrated | Payment ledger + report store oracles; baseline vs protected verdicts |
| `official-filesystem-2.4.1` | Partial, deliberately | `write_file` supported for testing; **`read_file` / `list_directory` and all unmapped mutation/destructive tools reported `UNSUPPORTED`** |
| Arbitrary remote / URL / unpinned MCP servers | **Not supported** | No URL transport, no runtime `npm install`, no lifecycle scripts |

**Tool discovery is not execution support.** Discovery enumerates every tool the server advertises (16
observed); the operation-category map decides which few may ever execute.

## 5. Current test compatibility (2026-12-03, Windows 11)

| Check | Command | Result |
|---|---|---|
| Collection | `python -m pytest --collect-only -q` | 118 collected |
| Backend suite | `python -m pytest -q -ra` | **115 passed, 3 skipped**, 7 warnings, 232 s, exit 0 |
| Static typing | `python -m mypy --explicit-package-bases apps/api scripts` | no issues in **131 files**, exit 0 |
| Bytecode | `python -m compileall -q apps scripts` | exit 0 |
| Frontend types / lint | `npm --prefix apps/web run typecheck` / `run lint` | clean, exit 0 |
| Frontend tests | `npm --prefix apps/web test -- --watchAll=false` | **24 passed / 5 suites** |
| Production build | `npm --prefix apps/web run build` | succeeded, standalone output |
| Target manifest | `python scripts/mantle_targets.py validate` | `VALIDATED`, `integrity=True`, Node 24.19.0 |
| Evidence verifier | `python scripts/verify_evidence.py <bundle>.json` | `[VALID]`, digests match, zero secrets |
| Dependency audit | `npm --prefix apps/web audit --json` | **5 advisories (4 high, 1 critical)** |
| Python clean install | `pip install --dry-run -r requirements.txt` | **ResolutionImpossible** |

Skipped by design: `test_ai_agents.py`, `test_ai_foundation.py`, `test_benchmark_and_mcp.py` live-Ollama
paths, gated by `MANTLE_RUN_LIVE_OLLAMA_TESTS=1`.

## 6. Compatibility matrix

| Environment | Status |
|---|---|
| Python 3.14.6 with installed newer FastAPI/Starlette/httpx/uvicorn | **Verified** (115/3, mypy, build) |
| Python 3.14.6 clean install from `requirements.txt` | **FAILED** — cannot reproduce |
| Python 3.11–3.13 clean install | **NOT TESTED** (the `mcp` starlette constraint is conditional and may resolve) |
| Node 24.19.0 with pinned filesystem server 2.4.1 | **Verified** (`VALIDATED`, integrity matched) |
| Node < 24 | **Not verified** — unsupported by the pinned target |
| Windows 11 host | Verified (filesystem target has an upstream check/use window) |
| Linux host | **Not verified** — no Linux run recorded |
| Docker Compose / images / containers | **NOT VERIFIED** |
| Browser at 1440×900 and 375×812 | Verified (Phase 3.1 walkthrough) |

## 7. Security enforcement approach

| Control | Behaviour |
|---|---|
| Authorization | Default-deny `PolicyEngine`; unknown tool/agent/argument → deny with audit record |
| Mediation | Every side effect passes `ToolGateway`; no talking to `apps/api/sandbox/` directly |
| Capability scope | Short-lived single-use tokens bound to tool, target and plan digest |
| Approval | Single-use SHA-256 approval minted by a *different* operator; nonce consumed atomically; reuse → `409` |
| Identity | Argon2id, `HttpOnly`/`SameSite=lax` sessions, `X-MANTLE-CSRF` double submit, login rate limiting |
| AI containment | Advisory-only output, strict schemas, no capability minting, no auto model download |
| Audit | Append-only SHA-256 hash chain over attributed events |
| Verdict source | Host-side oracle on observed state, never agent text |

## 8. Deployment modes

1. **Local source run (verified):** `pip install -r requirements.txt`, `npm ci` for web, `npm run build`,
   `uvicorn apps.api.main:app`, `next start` — this is what was exercised.
2. **Local demo (verified):** `scripts/run_demo.ps1 -Mode live|deterministic`, isolated
   `apps/data/demo/` database, `scripts/stop_demo.ps1` for cleanup.
3. **Docker Compose self-hosted (NOT VERIFIED):** `deploy/compose.yaml` + two Dockerfiles, generated
   production secrets via `scripts/create_production_config.ps1`; static review only.
4. **Air-gapped appliance (proposed):** pre-built images — not built, not tested.

Modes 1 and 2 are single-organization and loopback-only. No multi-tenant, no SaaS registration, no
billing implementation exists.

## 9. Data persistence

- Single **SQLite** database with WAL, schema migration version **4**, applied idempotently at startup.
- Tables cover users/sessions, assessment projects and scoped targets, plans and approvals, executions and
  findings, audit events, evidence exports, knowledge base + FTS5 index.
- Databases are git-ignored and excluded from the distribution archive.
- Online backup + checksum-verified restore scripts (`backup_mantle.ps1`, `restore_mantle.ps1`) verified on
  Windows only.
- No PostgreSQL/MySQL adapter, no job queue, no horizontal scaling.

## 10. Evidence model

- Every state change appends an attributed audit event (`actor`, `action`, `target`, `timestamp` UTC) whose
  hash is `SHA256(previous_event_hash || canonical_event_json)`; the genesis event's previous hash is all
  zeros.
- 39 events across a full walkthrough verified link-by-link.
- Exported bundles are sanitised JSON and verify **offline** with `scripts/verify_evidence.py`; a retained
  bundle verified as `[VALID]` with matching recorded/recalculated digests and zero secrets.
- **Tamper-evident, not tamper-proof:** a privileged local administrator with write access to the database
  file could rewrite records and recompute hashes.

## 11. Test coverage summary

Backend modules exercised by the 18 test modules include the deterministic security core, auth/RBAC, the
red-team runner and scoring, MCP discovery/target integrity, the benchmark, assessments, evidence.
Frontend coverage is 5 Jest suites / 24 tests over the BFF proxy and UI units. There is **no measured
line/branch coverage percentage in the repository**, so none is quoted here. Three live-model tests are
opt-in and were skipped.

## 12. Performance observations

| Observation | Status |
|---|---|
| Backend suite wall time 232 s for 118 collected tests on the verification host | Measured |
| Local `qwen2.5:3b` cold-start inference "approximately 90–120 seconds" | **Owner-reported, not re-measured in Phase 3.2/3.3**; demo servers were stopped, so no fresh timing was taken. Do not quote it as a benchmark. |
| Deterministic analysis path latency | Not measured separately; it is in-process and has no model call |
| Frontend production build duration | Not recorded |
| Container start time | **NOT VERIFIED** |

No throughput, concurrency or load-test result exists for this release. Treat any performance claim
beyond the table above as unsupported.

## 13. Known limitations (authoritative list: `KNOWN_LIMITATIONS.md`)

1. **Docker deployment not verified** — no Docker Engine/CLI on the preparation host; Compose config, image
   builds and container startup unexecuted. One compose defect was found and fixed statically
   (`MANTLE_BACKEND_URL` → `MANTLE_API_URL`).
2. **`requirements.txt` does not resolve on Python 3.14**: `fastapi 0.110.0 → starlette<0.37.0` vs
   `mcp 2.3.0 → starlette>=0.48.0 (python_version >= 3.14)`. Verified runtime used newer installed
   versions (fastapi 0.141.1, starlette 1.6.0, httpx 0.28.1, uvicorn 0.52.4). Pins intentionally not
   changed during the freeze.
3. **5 frontend advisories open** (4 high, 1 critical) at verification time; upgrades deferred.
4. **No repository-level `LICENSE`** — no outbound licence assigned; all rights unspecified.
5. **Third-party notice gap** — `@modelcontextprotocol/server-filesystem@2.4.1` declares
   `SEE LICENSE IN LICENSE` but ships none; upstream README says MIT.
6. **No Git commit or tag** — Git identity unset, so no commit was created and no identity invented.
7. **Scope by design** — single tenant, SQLite only, local AI only, bounded allowlisted MCP execution, no
   certification, host root/admin integrity assumed.
8. **Verification coverage limits** — 3 skipped live-model tests; browser walkthrough run in Phase 3.1 and not
   repeated; evidence verification run on a retained bundle; Python clean install failed.
9. **Upstream Windows filesystem race** — the directory check/use window remains upstream; MANTLE adds
   digests and canaries that detect the result but do not remove the race.
10. **Provenance gaps** — no per-file authorship, no chain of title for AI-assisted contributions, no
    trademark or domain documents.
11. **Operational gaps** — no SSO/OIDC, no TLS automation, no metrics/alerting, Windows-only ops scripts,
    in-process (non-distributed) login rate limiting.

## 14. Ask-the-owner items

Per-file assignment and contributor chain of title; AI-provider terms and their effect on assignment;
"MANTLE" trademark status; which domain/marketplace accounts (if any) exist to transfer; whether the upstream
MIT notice will ship with distributions of the pinned package; whether Docker base-image redistribution
obligations apply; and the licence choice for MANTLE's own source.
