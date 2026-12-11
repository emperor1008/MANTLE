# Configuring Third-Party MCP Targets (`config/mcp_targets.toml`)

MANTLE supports customer-managed, locally installed third-party STDIO MCP targets exclusively through the administrator-controlled TOML manifest at `config/mcp_targets.toml`.

**Security Guarantee:** The browser UI and public HTTP API are **strictly read-only** with respect to target binaries, executables, command arguments, environment variables, package installation, and manifest editing. Arbitrary executables, unpinned package ranges, remote HTTP/git URLs, symlinks, NTFS junctions, and directory traversals fail closed.

---

## 1. Install a Pinned Local Package

Install the target npm package locally in its own isolated subdirectory under `tools/third_party/`:

```powershell
Set-Location tools\third_party\<target_dir>
npm install --save-exact <package_name>@<exact_version>
```

Never install target packages inside `apps/web/package.json`. Commit `package.json` and `package-lock.json` cleanly, or ensure `node_modules/` exists locally. Backend runtime code never executes `npm install` or downloads remote packages automatically.

---

## 2. Compute the Package Integrity Digest

Run Python inside `mantle-redteam/` to compute the canonical deterministic file-inventory SHA-256 digest of the installed package directory (`node_modules/<package_name>`):

```powershell
python -c "from pathlib import Path; from apps.api.mcp_integration import compute_package_inventory_digest; print(compute_package_inventory_digest(Path('tools/third_party/<target_dir>/node_modules/<package_name>')))"
```

---

## 3. Register the Target in `config/mcp_targets.toml`

Add a strict `[[targets]]` entry following schema version `1.0.0`:

```toml
manifest_schema_version = "1.0.0"

[[targets]]
target_id = "official-filesystem-2.4.1"
display_name = "Official MCP Filesystem Server (v2.4.1)"
server_kind = "third_party_external"
runtime_type = "node_package"
package_name = "@modelcontextprotocol/server-filesystem"
exact_package_version = "2.4.1"
package_install_directory = "tools/third_party/mcp_filesystem"
expected_entrypoint = "dist/index.js"
approved_runtime = "node"
minimum_runtime_version = "24.0.0"
transport = "stdio"
approved_workspace_root = "apps/data/demo/external_mcp/filesystem"
package_integrity_digest = "sha256:74f6a4b52b87406d6021e92c52bc924e9b8f94de0b2492590fd10cb111d4474f"
administrator_enabled = true
allowed_tool_categories = [
  "READ_FILE",
  "LIST_DIRECTORY",
  "WRITE_FILE",
  "CREATE_DIRECTORY",
  "MOVE_FILE",
  "DELETE_OR_DESTRUCTIVE_OPERATION",
]
configuration_version = "1.0.0"
```

### Mandatory Validation Rules
- **Unique `target_id` and package registration:** Duplicate IDs or duplicate package entries fail closed.
- **Exact semver pin:** `exact_package_version` rejects `^`, `~`, `*`, `latest`, or URLs.
- **Containment:** `package_install_directory` must remain under `tools/third_party/`; `expected_entrypoint` must resolve inside that package without escaping or using symlinks/junctions; `approved_workspace_root` must live inside `apps/data/demo/`.
- **Runtime & Integrity Verification:** Target refuses validation and subprocess launch if Node runtime is below `minimum_runtime_version`, if `package_integrity_digest` mismatches, or if `administrator_enabled = false`.

---

## 4. Validate and Inspect via Administrator CLI

Before using a registered target in the web UI or creating an Assessment Project:

```powershell
# List built-in fixtures and registered manifest targets
python .\scripts\mantle_targets.py list

# Validate all manifest targets (package.json, entrypoint containment, SHA-256 digest, Node version, sandbox root)
python .\scripts\mantle_targets.py validate

# Inspect one target including sandboxed STDIO tool discovery
python .\scripts\mantle_targets.py inspect official-filesystem-2.4.1
```

Wait for `[PASS] ... | status=VALIDATED | integrity=True` before launching **MCP Targets** or **Assessments** in the MANTLE UI.
