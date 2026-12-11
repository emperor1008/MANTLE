# MANTLE Self-Hosted Enterprise Deployment Guide

## 1. Architecture Overview

MANTLE Enterprise Edition deploys as a single-organization, self-hosted security verification stack:

- **Web Frontend (`web`)**: Next.js 13 standalone server bound to loopback (`127.0.0.1:3000`), acting as a strict same-origin BFF proxy to the API. Place your enterprise TLS reverse proxy (Nginx, Caddy, Envoy) in front of `127.0.0.1:3000`.
- **API Backend (`api`)**: FastAPI security runtime on internal Docker network `backend` (`http://api:8000`, never published directly to host). Includes Node 24 runtime and the pinned `@modelcontextprotocol/server-filesystem@2.4.1` dependency for third-party STDIO target validation.
- **Persistent Volume (`mantle_data`)**: Mounted at `/app/apps/data` storing the SQLite database (`mantle.db`) and exported evidence bundles.
- **Trusted Target Manifest (`config/mcp_targets.toml`)**: Mounted read-only at `/app/config/mcp_targets.toml:ro` so container processes can validate and inspect targets without mutating administrator configuration.
- **Host Ollama AI (`qwen2.5:3b`)**: Reached from inside `api` via `http://host.docker.internal:11434`.

## 2. Configuration & Secret Generation

Generate distinct 256-bit random session and CSRF secrets without printing secret values:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/create_production_config.ps1 -OutputPath deploy/.env.production
```

If deploying behind HTTPS reverse proxy termination, set both flags to `true`:
- `MANTLE_DEPLOYMENT_HTTPS=true`
- `MANTLE_SESSION_COOKIE_SECURE=true`

> [!IMPORTANT]
> In `MANTLE_ENV=production`, MANTLE **fails closed** on startup if `MANTLE_SESSION_SECRET` or `MANTLE_CSRF_SECRET` are missing, under 32 characters, or identical. Development self-approval is always disabled in production (`require_separated_approval=true`).

## 3. Initial Owner Bootstrap & Password Recovery

MANTLE ships with **zero default credentials**. After starting the stack, create the first `OWNER` operator cleanly using stdin/interactive prompt:

```powershell
# Docker Compose:
docker compose --env-file deploy/.env.production -f deploy/compose.yaml exec api `
  python -m apps.api.auth.bootstrap_admin --username org_owner --display-name "Organization Owner"

# Local Python production host:
python -m apps.api.auth.bootstrap_admin --username org_owner --display-name "Organization Owner"
```

To reset a forgotten password (automatically revoking active sessions for that operator):

```powershell
python -m apps.api.auth.bootstrap_admin --username org_owner --reset-password
```

## 4. Roles & Separated Governance Model

| Role | Capabilities | Restrictions |
|---|---|---|
| `OWNER` | Full admin, user provisioning, role changes, org policy, target validation, assessments, execution, approvals (not own plans in prod) | Cannot deactivate/demote last active `OWNER`; cannot self-approve own plan in `production` |
| `SECURITY_ANALYST` | Run red-team suites, MCP discovery, research, create/manage assessments, prepare test plans, execute approved plans | Cannot approve/reject plans; cannot manage users or organization settings |
| `APPROVER` | Review pending plans in Approvals Inbox, approve (issuing single-use SHA-256 + nonce grant) or reject plans | Cannot prepare/execute attacks or manage users |
| `AUDITOR` | Read-only access to runs, findings, evidence bundles, assessments, operational readiness, and attributed audit logs | No mutating operations or user management |

## 5. Consistent Backup & Verified Restore

```powershell
# Online SQLite backup (excludes ephemeral user_sessions and temp sandboxes):
powershell -ExecutionPolicy Bypass -File scripts/backup_mantle.ps1 `
  -DatabasePath apps\data\mantle.db `
  -ManifestPath config\mcp_targets.toml `
  -OutputDir backups

# Verified checksum + PRAGMA integrity_check + migration v4 + evidence restore:
powershell -ExecutionPolicy Bypass -File scripts/restore_mantle.ps1 `
  -BackupDir backups\mantle_backup_<timestamp> `
  -TargetDatabasePath apps\data\mantle.db `
  -TargetManifestPath config\mcp_targets.toml `
  -Force
```
