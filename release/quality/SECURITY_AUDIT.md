# MANTLE — Security & Dependency Audit

## 1. Security Control & Boundary Verification
- **ToolGateway & PolicyEngine (`apps/api/security/gateway.py`)**: Verified deterministic default-deny mediation, immutable `TaskMandate`, single-use `GatewayExecutionCapability` validation, delegation attenuation checks, and independent post-execution state verification (`ledger`, `report_store`, `filesystem_workspace`).
- **Authentication, CSRF & Session Security (`apps/api/auth/`)**:
  - Argon2id password verification + constant-time `hmac.compare_digest` CSRF double-submit + HMAC session-binding check verified across `test_phase210_enterprise.py`.
  - **Fixed Vulnerability (`BUG-002`)**: `LoginRateLimiter.reset_for_user` previously cleared `_ip_attempts` upon any valid login from that IP, allowing IP brute-force reset via a second account. Fixed so only `_user_attempts` is cleared and read-only `is_limited()` checks no longer allocate unbounded empty `deque()` buckets.
  - Confirmed fail-closed production guards in `apps/api/config.py` (`MANTLE_ENV=production` forces `auth_required=True`, `allow_dev_self_approval=False`, >=32-char distinct `MANTLE_SESSION_SECRET` / `MANTLE_CSRF_SECRET`, and TLS cookie coherence).
- **Next.js API Proxy (`apps/web/pages/api/[...path].ts`)**:
  - Enforces strict route allowlist (`matchAllowedRoute`), blocks traversal/null bytes/encoded slashes (`%2e`, `%2f`, `%5c`), restricts forwarded headers & cookies strictly to `mantle_session`/`mantle_csrf`, pins upstream target to `MANTLE_API_URL`, validates HTTP methods, sanitizes error details (redacting Windows/POSIX paths), and disables upstream redirects (`redirect: 'manual'`).
- **External MCP & Filesystem Confinement (`apps/api/mcp_integration/`)**:
  - Pinned `@modelcontextprotocol/server-filesystem@2.4.1` (`sha256:74f6a4b52b87406d6021e92c52bc924e9b8f94de0b2492590fd10cb111d4474f`), `shell=False` launch, sanitized child environment (strips `MANTLE_MCP_MEDIATION_SECRET` and API key env vars), and sandbox workspace confinement verified by unit & integration tests.

## 2. Dependency Security Audit

### Frontend (`apps/web/package.json`) — `npm --prefix apps/web audit --json`
- Baseline report summary: **30 advisories** (1 critical, 4 high, 25 moderate, 0 low, 718 total dependencies: 22 prod / 688 dev).
- Key runtime finding: **`next@13.5.6`** has upstream advisories (including Server Actions DoS, Cache Poisoning, SSRF in Middleware Redirect, Image Optimization DoS, RSC DoS, Response Injection). Note: Next `13.5.11` is available without a SemVer major bump for Next 13.5 (`isSemVerMajor: false`), while full remediation of post-13.5 advisories requires upgrading to Next `14.2.35+` / `15.5+` (major version).
  - Mitigating control: MANTLE exposes no App Router / Server Actions (Pages Router only), uses strict explicit API route allowlisting in `pages/api/[...path].ts`, and disables external image optimization domains.
- Dev-only advisories: `jest` transitive (`@jest/*`, `babel-jest`, `test-exclude`, `glob`), `@typescript-eslint/*`, `minimatch`, `rimraf`, `@testing-library/jest-dom` (`6.2.0` -> `6.9.1`). None are shipped in runtime production bundles.
- Recommendation for next release cycle: plan controlled upgrade of `next` (`13.5.6` -> `13.5.11` immediate patch or `14.2.x`/`15.x` planned major upgrade) and dev tooling outside release-freeze pin constraints.

### Python Backend (`requirements.txt`)
- Pins audited (`requirements.txt`): `fastapi==0.110.0`, `uvicorn[standard]==0.30.0`, `pydantic>=2.7.0,<3.0.0`, `pytest==8.2.2`, `httpx==0.27.0`, `mcp==2.3.0`, `mypy>=1.10.0`, `argon2-cffi==23.1.0`.
- **Known Reproducibility Limitation (documented in `release/SOURCE_DISTRIBUTION_MANIFEST.json`)**: On Python 3.14, `fastapi==0.110.0` (`starlette<0.37`) conflicts with `mcp==2.3.0` (`starlette>=0.48`). Verified runtime environment runs successfully with installed packages under Python 3.14.6, with zero `mypy` type errors (`127 source files`). Pins left intact to preserve release-freeze compatibility constraints.

### Third-Party MCP Target (`tools/third_party/mcp_filesystem`)
- Pinned at `@modelcontextprotocol/server-filesystem@2.4.1` with verified SHA-256 package integrity digest and lockfile (`package-lock.json`). Offline sandbox prevented registry query during `npm audit`; local package entrypoint and integrity check pass via `test_phase28_filesystem_mcp.py`.
