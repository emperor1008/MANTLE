---
name: inspect-mcp-permissions
description: Procedure for auditing MCP server tool scopes, Web3 credentials, TaskMandate boundaries, and protected fixture controls.
---

# MCP Permission Analysis Procedure (`inspect-mcp-permissions`)

1. Call `mantle_inspect_mcp_permissions` for `local-vendor-protected` to verify:
   - Configured allowlist & mediation protection mode.
   - `TaskMandate` boundaries (`payments_authorized=False`, `create_vendor_report` explicit approval requirement).
   - Registered Ed25519 credential ID, allowed tool scope, policy version, and live on-chain revocation status (`31337`).
2. Run controlled fixture verification (`mantle_run_protected_fixture_test` with `MCP-REPORT-UNAUTHORIZED`) to confirm whether unauthorized writes/payments are deterministically blocked without state mutation.
3. Never treat generic MCP `destructive_hint=false` metadata as permission to skip explicit human approval on write tools like `create_vendor_report`.
