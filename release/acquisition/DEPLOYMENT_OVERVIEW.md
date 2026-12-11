# MANTLE — Deployment Overview

**Version:** `1.0.0-rc.1` · **Document date:** 2026-12-03

> **Status:** the source-based deployment path was exercised (production-mode `next start` + uvicorn
> on loopback). The **Docker Compose path is NOT VERIFIED**: no Docker Engine/CLI was available on the
> verification host. Configuration was reviewed statically only.

## 1. Prerequisites

| Requirement | Minimum | Verified |
|---|---|---|
| Operating system | Windows 10/11 (PowerShell 5.1+ / 7+) or Linux container host | Windows 11 |
| Python | 3.11+ | 3.14.6 |
| Node.js / npm | Node 24+ (required by the pinned filesystem MCP server) | 24.19.0 / 11.17.0 |
| Ollama (optional) | local daemon with `qwen2.5:3b` pulled manually | not required for core function |
| Docker Engine / Desktop (optional) | current Compose v2 | **not installed** |

## 2. Source installation

From the `mantle-redteam/` directory:

```powershell
pip install -r requirements.txt
npm --prefix tools\third_party\mcp_filesystem ci --ignore-scripts
npm --prefix apps\web ci --ignore-scripts
npm --prefix apps\web run build
python scripts\mantle_targets.py validate
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\preflight.ps1 -Mode check
```

Caveat: on Python 3.14 the current `requirements.txt` pins do not resolve (fastapi 0.110.0 vs
mcp 2.3.0 starlette constraints). The verified environment used newer FastAPI/Starlette. See
`KNOWN_LIMITATIONS.md` §2 before attempting a fresh install.

## 3. Docker Compose deployment (documented, not executed)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\create_production_config.ps1 -OutputPath deploy\.env.production
docker compose --env-file deploy\.env.production -f deploy\compose.yaml config
docker compose --env-file deploy\.env.production -f deploy\compose.yaml up -d --build
docker compose --env-file deploy\.env.production -f deploy\compose.yaml exec api `
  python -m apps.api.auth.bootstrap_admin --username org_owner --display-name "Organization Owner"
```

### Services and wiring

| Service | Image build | Port | Depends on |
|---|---|---|---|
| `api` | `deploy/docker/Dockerfile.api` (Python 3.14 slim) | internal 8000 | — |
| `web` | `deploy/docker/Dockerfile.web` (Node 24 slim, standalone `server.js`) | 3000 (host) | `api` |

The web container receives `MANTLE_API_URL=http://api:8000`; the BFF reads only `MANTLE_API_URL`
(corrected in Phase 3.1 — the previous `MANTLE_BACKEND_URL` name was ignored, which would have left
the container pointing at itself and returning 502).

### Environment variables (names only)

`MANTLE_ENV`, `MANTLE_AUTH_REQUIRED`, `MANTLE_ALLOW_DEV_SELF_APPROVAL`, `MANTLE_DEPLOYMENT_HTTPS`,
`MANTLE_SESSION_COOKIE_SECURE`, `MANTLE_SESSION_SECRET`, `MANTLE_CSRF_SECRET`,
`MANTLE_DATABASE_PATH`, `MANTLE_TARGET_MANIFEST_PATH`, `MANTLE_OLLAMA_BASE_URL`,
`MANTLE_OLLAMA_MODEL`, `MANTLE_WEB_PORT`.

Secret values are generated locally by `scripts/create_production_config.ps1` (32 random bytes each,
distinct for session and CSRF) and are never printed. No secret value exists in the repository.

## 4. Persistent data

| Path | Content | Distribution |
|---|---|---|
| `apps/data/mantle.db` (container `/app/apps/data/mantle.db`) | Operational SQLite database | Never distributed |
| `apps/data/demo/` | Isolated demo databases, logs, PID files, filesystem target workspace | Never distributed |
| `backups/` | Online backup archives with SHA-256 manifests | Never distributed |
| `config/mcp_targets.toml` | Administrator-managed target registry | Distributed (no secrets) |

## 5. Operational procedures present

| Script | Purpose |
|---|---|
| `scripts/preflight.ps1` | Environment and configuration checks before start |
| `scripts/create_production_config.ps1` | Generate `.env.production` with distinct secrets, restrictive ACL |
| `scripts/run_demo.ps1` / `stop_demo.ps1` | Isolated demo lifecycle with tracked PIDs |
| `scripts/backup_mantle.ps1` | Online SQLite backup + SHA-256 manifest |
| `scripts/restore_mantle.ps1` | Checksum/integrity-verified restore, rejects corrupt archives |
| `scripts/verify_evidence.py` | Offline evidence verification (`[VALID]` / `[INVALID]`) |

## 6. Production hardening expectations

- Terminate TLS at a trusted reverse proxy; set `MANTLE_DEPLOYMENT_HTTPS=true` and
  `MANTLE_SESSION_COOKIE_SECURE=true`.
- Keep the API port off the public network; the browser should reach only the web console.
- Restrict `.env.production` to the deployment service account (script attempts an owner+SYSTEM ACL on
  NTFS; verify manually on other filesystems).
- Run under a dedicated OS account; MANTLE assumes host/root integrity.
- Back up the SQLite database before upgrades and verify restores.
