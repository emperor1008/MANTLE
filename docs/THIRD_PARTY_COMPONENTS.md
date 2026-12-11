# Third-Party Components & Dependency Inventory

This document catalogs external runtime, backend, frontend, MCP server, and container components used by **MANTLE Enterprise Edition (`1.0.0-rc.1`)**.

> [!NOTE]
> Dependency security audit outputs reflect known public advisories at verification time (`2026-12-02`) and must be refreshed before distribution. Zero reported advisories does not guarantee software is vulnerability-free. Any license compatibility or commercial redistribution obligations (especially external LLM weights and transitive dependencies) should undergo formal legal review prior to commercial transfer.

---

## 1. Python Backend Runtime & Test Dependencies (`requirements.txt`)

| Package | Pinned / Verified Version | License | Source Repository | Purpose | Runtime Dependency | Included in Repo |
|---|---|---|---|---|---|---|
| `fastapi` | `0.141.1` (`fastapi==0.110.0` spec) | MIT | https://github.com/fastapi/fastapi | HTTP API framework & OpenAPI schema | Yes | No (installed via `pip`) |
| `uvicorn[standard]` | `0.52.4` (`uvicorn[standard]==0.30.0` spec) | BSD-3-Clause | https://github.com/encode/uvicorn | ASGI server hosting FastAPI | Yes | No (installed via `pip`) |
| `pydantic` | `2.13.5` (`>=2.7.0,<3.0.0`) | MIT | https://github.com/pydantic/pydantic | Strict schema validation (`extra="forbid"`) | Yes | No (installed via `pip`) |
| `httpx` | `0.28.1` (`httpx==0.27.0` spec) | BSD-3-Clause | https://github.com/encode/httpx | HTTP client for local Ollama inference | Yes | No (installed via `pip`) |
| `mcp` | `2.3.0` (`mcp==2.3.0`) | MIT | https://github.com/modelcontextprotocol/python-sdk | Official MCP Python SDK (`stdio_client`, `Client`, `Server`) | Yes | No (installed via `pip`) |
| `argon2-cffi` | `23.1.0` (`argon2-cffi==23.1.0`) | MIT | https://github.com/hynek/argon2-cffi | Argon2id password hashing for Enterprise auth | Yes | No (installed via `pip`) |
| `pytest` | `9.1.1` (`pytest==8.2.2` spec) | MIT | https://github.com/pytest-dev/pytest | Automated backend & E2E verification suite | No (QA/Test) | No (installed via `pip`) |
| `mypy` | `2.3.1` (`mypy>=1.10.0`) | MIT | https://github.com/python/mypy | Static type verification | No (QA/Static) | No (installed via `pip`) |

*Audit status:* `python -m pip check` reported `No broken requirements found.`

---

## 2. Third-Party MCP Target (`tools/third_party/mcp_filesystem/`)

| Package | Exact Pinned Version | License | Source Repository | Purpose | Runtime Dependency | Included in Repo |
|---|---|---|---|---|---|---|
| `@modelcontextprotocol/server-filesystem` | `2.4.1` (exact + `package-lock.json`) | MIT | https://github.com/modelcontextprotocol/servers | Sandboxed third-party MCP STDIO filesystem target | Yes (Optional target) | Manifest + lockfile only (`npm ci --ignore-scripts`) |

*Audit status:* `npm --prefix tools/third_party/mcp_filesystem audit --json` reported **0 vulnerabilities** (`info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0`). Package integrity is additionally verified via SHA-256 inventory digest in `config/mcp_targets.toml`.

---

## 3. Frontend Web Console Dependencies (`apps/web/package.json`)

| Package | Version (`apps/web/package.json`) | License | Source Repository | Purpose | Runtime Dependency | Included in Repo |
|---|---|---|---|---|---|---|
| `next` | `13.5.6` | MIT | https://github.com/vercel/next.js | Next.js framework + `/api/[...path]` BFF proxy (`output: 'standalone'`) | Yes | Lockfile (`npm ci`) |
| `react` | `18.2.0` | MIT | https://github.com/facebook/react | UI component library | Yes | Lockfile |
| `react-dom` | `18.2.0` | MIT | https://github.com/facebook/react | DOM renderer | Yes | Lockfile |
| `tailwindcss` | `3.3.5` | MIT | https://github.com/tailwindlabs/tailwindcss | Build-time utility styling | No (Build) | Lockfile |
| `postcss` | `8.4.31` | MIT | https://github.com/postcss/postcss | CSS post-processing | No (Build) | Lockfile |
| `autoprefixer` | `10.4.16` | MIT | https://github.com/postcss/autoprefixer | CSS vendor prefixing | No (Build) | Lockfile |
| `typescript` | `5.3.3` | Apache-2.0 | https://github.com/microsoft/TypeScript | TypeScript compiler (`tsc --noEmit`) | No (Build/QA) | Lockfile |
| `eslint` / `eslint-config-next` | `8.53.0` / `13.5.6` | MIT | https://github.com/eslint/eslint | Linting | No (QA) | Lockfile |
| `jest` / `jest-environment-jsdom` | `29.7.0` | MIT | https://github.com/jestjs/jest | Unit/component test runner | No (QA) | Lockfile |
| `@testing-library/react` / `@testing-library/jest-dom` | `14.1.2` / `6.2.0` | MIT | https://github.com/testing-library/react-testing-library | React DOM testing helpers | No (QA) | Lockfile |

*Audit status:* `npm --prefix apps/web audit --json` reported **5 vulnerabilities (`4` high, `1` critical)** (`next@13.5.6` SSRF in Server Actions advisory; `postcss@8.4.31`; transitive `minimatch` via `@typescript-eslint/*`). MANTLE does not use Next.js Server Actions, routes API traffic solely via explicit allowlisted `/api/[...path].ts`, and binds `127.0.0.1:3000`; upgrading `next` and `postcss` is tracked for post-freeze maintenance rather than mutated mid-freeze.

---

## 4. External Runtimes, Container Base Images & Local AI Model

| Component | Identifier / Pin | License | Source / Publisher | Purpose | Runtime Dependency | Redistribution Note |
|---|---|---|---|---|---|---|
| **Python Runtime** | `Python 3.14` (`python:3.14-slim-bookworm`) | PSF License | https://www.python.org/ / Docker Official Images | Backend runtime & container base | Yes | Pulled on host/build |
| **Node.js Runtime** | `Node >= 24.0.0` (`24.19.0` host; `node:24-bookworm-slim`) | MIT | https://nodejs.org/ / Docker Official Images | Frontend runtime & `@modelcontextprotocol/server-filesystem@2.4.1` | Yes | Pulled on host/build |
| **Local AI Runtime (Optional)** | `Ollama` | MIT | https://ollama.com/ | Local structured-output inference host daemon | Optional (`MANTLE_AI_PROVIDER=ollama`) | User-installed separately |
| **Local LLM Weights (Optional)** | `qwen2.5:3b` | Apache-2.0 (Qwen2.5) | https://huggingface.co/Qwen/Qwen2.5-3B | Local AI Researcher reasoning (`advisory_only=true`) | Optional (deterministic fallback works offline) | Never auto-downloaded; operator pulls manually; confirm Qwen license terms before bundling weights |
| **Database Engine** | `SQLite 3` (Python stdlib `sqlite3`) | Public Domain | https://www.sqlite.org/ | Embedded persistence & FTS5 security knowledge index | Yes | Included in Python runtime |

---

## 5. Action Items Flagged for Commercial / Legal Review
1. Review upstream `next@13.5.6` / `postcss@8.4.31` security advisories and schedule coordinated post-freeze bump with regression re-verification.
2. Confirm distribution obligations for Debian slim OS packages inside built Docker images (`python:3.14-slim-bookworm`, `node:24-bookworm-slim`) if distributing container images rather than source/Dockerfiles.
3. Confirm Apache-2.0 attribution notices if packaging or recommending `qwen2.5:3b` weights externally.
