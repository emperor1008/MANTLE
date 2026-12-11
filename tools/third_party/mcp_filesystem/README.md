# Isolated Third-Party MCP Server: `@modelcontextprotocol/server-filesystem`

This directory intentionally isolates the third-party Node.js MCP server dependency away from the Next.js frontend (`apps/web/`) and backend runtime directories.

- **Registry ID:** `official-filesystem-2.4.1`
- **Package:** `@modelcontextprotocol/server-filesystem`
- **Pinned Version:** `2.4.1` (exact pin, verified via `package-lock.json`)
- **Required Runtime:** Node.js `>=24`
- **Launch Policy:** Spawned directly by backend `AllowedMCPServerSpec` via `node <resolved-entrypoint> <sandbox-workspace-dir>` with `shell=False` and sanitized environment variables.
