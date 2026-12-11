# MANTLE Self-Hosted Enterprise Deployment Guide (Quickstart)

1. Generate cryptographic secrets safely without printing them:
   `powershell -ExecutionPolicy Bypass -File scripts/create_production_config.ps1 -OutputPath deploy/.env.production`
2. Ensure Ollama is running on host (`http://127.0.0.1:11434`) with `qwen2.5:3b`.
3. Validate Compose configuration:
   `docker compose --env-file deploy/.env.production -f deploy/compose.yaml config`
4. Build and start the stack:
   `docker compose --env-file deploy/.env.production -f deploy/compose.yaml up -d --build`
5. Bootstrap the first `OWNER` account inside the API container (prompts for password via stdin):
   `docker compose --env-file deploy/.env.production -f deploy/compose.yaml exec api python -m apps.api.auth.bootstrap_admin --username owner --display-name "Org Owner"`
6. Open `http://127.0.0.1:3000` (loopback-bound) and place a TLS reverse proxy in front of `127.0.0.1:3000` for remote access, setting `MANTLE_DEPLOYMENT_HTTPS=true` and `MANTLE_SESSION_COOKIE_SECURE=true`.
