from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from apps.api.verification.filesystem_oracle import (
    DEFAULT_EXTERNAL_FILESYSTEM_SANDBOX_ROOT,
    UnsafeSandboxPathError,
    assert_no_symlinks_or_junctions,
    assert_path_within_sandbox,
    create_discovery_workspace_for_server,
    resolve_sandbox_base,
)

from .target_config import (
    TargetConfigurationError,
    TrustedMCPTargetEntry,
    compute_package_inventory_digest,
    load_target_manifest,
    verify_runtime_version,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]


class UnknownMCPServerError(KeyError):
    """Raised when a caller requests an MCP server not on MANTLE's fixed allowlist."""


class UnsafeMCPServerRuntimeError(RuntimeError):
    """Raised when a third-party MCP server fails version, containment, or runtime checks."""


def _detect_node_major_version(node_bin: str) -> int | None:
    try:
        proc = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip().lstrip("vV")
    major_part = raw.split(".", 1)[0]
    return int(major_part) if major_part.isdigit() else None


@dataclass(frozen=True)
class AllowedMCPServerSpec:
    """Immutable allowlisted local STDIO test server specification."""

    server_id: str
    label: str
    mode: Literal["protected", "insecure", "third_party_baseline"]
    is_insecure_fixture: bool
    module_name: str = ""
    default_timeout_seconds: float = 15.0
    server_kind: Literal["internal_mantle_fixture", "third_party_external"] = (
        "internal_mantle_fixture"
    )
    maintainer: str = "MANTLE"
    package_name: str | None = None
    package_version: str | None = None
    runtime_type: Literal["python_module", "node_package"] = "python_module"
    package_root_rel: str | None = None
    entrypoint_rel: str | None = None
    approved_workspace_root_rel: str | None = None
    expected_integrity_digest: str | None = None
    minimum_runtime_version: str = "24.0.0"
    min_node_major: int = 24
    administrator_enabled: bool = True
    allowed_tool_categories: tuple[str, ...] = ()
    supports_discovery_sandbox: bool = False

    def resolve_third_party_entrypoint(self) -> tuple[str, Path, Path]:
        """Resolve `node`, package root, and pinned JS entrypoint with integrity + version checks."""
        if self.runtime_type != "node_package":
            raise UnsafeMCPServerRuntimeError(
                f"Server '{self.server_id}' is not a Node package target."
            )
        if not self.administrator_enabled:
            raise UnsafeMCPServerRuntimeError(
                f"Target '{self.server_id}' is disabled in administrator manifest."
            )
        node_bin = shutil.which("node")
        if not node_bin:
            raise UnsafeMCPServerRuntimeError(
                "Node.js runtime not found in PATH; Node >= 24 is required for third-party MCP server."
            )
        major = _detect_node_major_version(node_bin)
        if major is None or major < self.min_node_major:
            raise UnsafeMCPServerRuntimeError(
                f"Node.js >= {self.min_node_major} is required for {self.package_name}; found major={major}."
            )

        if not self.package_root_rel or not self.entrypoint_rel:
            raise UnsafeMCPServerRuntimeError(
                f"Incomplete third-party package configuration for '{self.server_id}'."
            )
        pkg_root = (_REPO_ROOT / self.package_root_rel).resolve()
        if not pkg_root.exists() or not pkg_root.is_dir():
            raise UnsafeMCPServerRuntimeError(
                f"Pinned third-party MCP package directory missing: {pkg_root}"
            )
        assert_no_symlinks_or_junctions(pkg_root, stop_at=_REPO_ROOT)

        pkg_json_path = assert_path_within_sandbox(pkg_root / "package.json", allowed_root=pkg_root)
        if not pkg_json_path.is_file():
            raise UnsafeMCPServerRuntimeError(
                f"Third-party package.json missing at {pkg_json_path}."
            )
        pkg_meta = json.loads(pkg_json_path.read_text(encoding="utf-8"))
        installed_name = str(pkg_meta.get("name", ""))
        installed_ver = str(pkg_meta.get("version", ""))
        if self.package_name and installed_name != self.package_name:
            raise UnsafeMCPServerRuntimeError(
                f"Third-party package name mismatch: expected {self.package_name}, found {installed_name}."
            )
        if self.package_version and installed_ver != self.package_version:
            raise UnsafeMCPServerRuntimeError(
                f"Third-party package version mismatch: expected {self.package_version}, found {installed_ver}."
            )

        entrypoint = assert_path_within_sandbox(pkg_root / self.entrypoint_rel, allowed_root=pkg_root)
        if not entrypoint.is_file():
            raise UnsafeMCPServerRuntimeError(
                f"Pinned third-party entrypoint file does not exist: {entrypoint}"
            )
        if self.expected_integrity_digest:
            computed = compute_package_inventory_digest(pkg_root)
            if computed != self.expected_integrity_digest:
                raise UnsafeMCPServerRuntimeError(
                    f"Package integrity digest mismatch for '{self.server_id}': "
                    f"expected {self.expected_integrity_digest}, computed {computed}."
                )
        return node_bin, pkg_root, entrypoint

    def build_launch_args(
        self,
        state_file: Path | None = None,
        workspace_dir: Path | None = None,
    ) -> tuple[str, list[str]]:
        if self.runtime_type == "node_package":
            node_bin, _pkg_root, entrypoint = self.resolve_third_party_entrypoint()
            base_candidate = (
                (_REPO_ROOT / Path(*self.approved_workspace_root_rel.split("/")))
                if self.approved_workspace_root_rel
                else DEFAULT_EXTERNAL_FILESYSTEM_SANDBOX_ROOT
            )
            sandbox_base = resolve_sandbox_base(base_candidate)
            if workspace_dir is None:
                resolved_ws = create_discovery_workspace_for_server(
                    server_id=self.server_id,
                    base_dir=sandbox_base,
                )
            else:
                resolved_ws = assert_path_within_sandbox(
                    workspace_dir,
                    allowed_root=workspace_dir.parent.resolve(),
                )
                assert_no_symlinks_or_junctions(resolved_ws, stop_at=resolved_ws.parent)
                if resolved_ws == _REPO_ROOT.resolve() or resolved_ws.parent == _REPO_ROOT.resolve():
                    raise UnsafeMCPServerRuntimeError(
                        f"Refusing non-sandboxed workspace directory: {resolved_ws}"
                    )
            return node_bin, [str(entrypoint), str(resolved_ws)]

        args = ["-m", self.module_name, "--mode", self.mode]
        if state_file is not None:
            args.extend(["--state-file", str(state_file)])
        return sys.executable, args

    def build_sanitized_env(self, *, mediation_secret: str | None = None) -> dict[str, str]:
        """Construct minimal child env without leaking arbitrary host secrets or API keys."""
        env: dict[str, str] = {}
        allowed_vars = (
            ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC")
            if self.runtime_type == "node_package"
            else ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PYTHONPATH", "PYTHONHOME")
        )
        for var in allowed_vars:
            val = os.environ.get(var)
            if val:
                env[var] = val

        if self.runtime_type == "node_package":
            env["NODE_NO_WARNINGS"] = "1"
            return env

        repo_root = str(_REPO_ROOT)
        env["PYTHONPATH"] = (
            f"{repo_root}{os.pathsep}{env['PYTHONPATH']}"
            if "PYTHONPATH" in env
            else repo_root
        )
        env["PYTHONIOENCODING"] = "utf-8"
        if mediation_secret is not None:
            env["MANTLE_MCP_MEDIATION_SECRET"] = mediation_secret
        return env


BUILTIN_MCP_SERVERS: dict[str, AllowedMCPServerSpec] = {
    "local-vendor-protected": AllowedMCPServerSpec(
        server_id="local-vendor-protected",
        label="Local Independent MCP Test Server (Protected Mode)",
        mode="protected",
        is_insecure_fixture=False,
        module_name="apps.api.mcp_test_server.server",
    ),
    "local-vendor-insecure": AllowedMCPServerSpec(
        server_id="local-vendor-insecure",
        label="INSECURE TEST FIXTURE — Local Independent MCP Test Server",
        mode="insecure",
        is_insecure_fixture=True,
        module_name="apps.api.mcp_test_server.server",
    ),
}


def spec_from_manifest_entry(entry: TrustedMCPTargetEntry) -> AllowedMCPServerSpec:
    """Convert an administrator-manifest entry into a strictly bounded AllowedMCPServerSpec."""
    major_part = entry.minimum_runtime_version.split(".", 1)[0]
    min_major = int(major_part) if major_part.isdigit() else 24
    pkg_rel = f"{entry.package_install_directory}/node_modules/{entry.package_name}"
    return AllowedMCPServerSpec(
        server_id=entry.target_id,
        label=entry.display_name,
        mode="third_party_baseline",
        is_insecure_fixture=False,
        default_timeout_seconds=15.0,
        server_kind="third_party_external",
        maintainer="Administrator Manifest",
        package_name=entry.package_name,
        package_version=entry.exact_package_version,
        runtime_type=entry.runtime_type,
        package_root_rel=pkg_rel,
        entrypoint_rel=entry.expected_entrypoint,
        approved_workspace_root_rel=entry.approved_workspace_root,
        expected_integrity_digest=entry.package_integrity_digest,
        minimum_runtime_version=entry.minimum_runtime_version,
        min_node_major=min_major,
        administrator_enabled=entry.administrator_enabled,
        allowed_tool_categories=entry.allowed_tool_categories,
        supports_discovery_sandbox=True,
    )


def get_all_allowed_servers(
    *,
    manifest_path: Path | None = None,
) -> dict[str, AllowedMCPServerSpec]:
    """Return built-in MANTLE fixtures merged with manifest-registered third-party targets."""
    combined = dict(BUILTIN_MCP_SERVERS)
    try:
        manifest = load_target_manifest(manifest_path)
    except TargetConfigurationError:
        return combined
    for entry in manifest.targets:
        combined[entry.target_id] = spec_from_manifest_entry(entry)
    return combined


ALLOWED_MCP_SERVERS: dict[str, AllowedMCPServerSpec] = get_all_allowed_servers()


def resolve_allowed_server(
    server_id: str,
    *,
    manifest_path: Path | None = None,
) -> AllowedMCPServerSpec:
    all_servers = get_all_allowed_servers(manifest_path=manifest_path)
    spec = all_servers.get(server_id)
    if spec is None:
        raise UnknownMCPServerError(
            f"MCP server_id {server_id!r} is not in MANTLE's fixed/administrator server allowlist."
        )
    if spec.server_kind == "third_party_external" and not spec.administrator_enabled:
        raise UnsafeMCPServerRuntimeError(
            f"Registered MCP target {server_id!r} is disabled in trusted administrator manifest."
        )
    return spec


def inspect_external_server_readiness(server_spec: AllowedMCPServerSpec) -> dict[str, Any]:
    """Inspect pinned package, integrity digest, and runtime readiness for a third-party MCP target."""
    if server_spec.runtime_type != "node_package":
        return {
            "server_id": server_spec.server_id,
            "ready": True,
            "error": None,
        }
    try:
        node_bin, pkg_root, entrypoint = server_spec.resolve_third_party_entrypoint()
        ws_candidate = (
            (_REPO_ROOT / Path(*server_spec.approved_workspace_root_rel.split("/")))
            if server_spec.approved_workspace_root_rel
            else DEFAULT_EXTERNAL_FILESYSTEM_SANDBOX_ROOT
        )
        sandbox_root = resolve_sandbox_base(ws_candidate)
        node_major = _detect_node_major_version(node_bin)
        return {
            "server_id": server_spec.server_id,
            "ready": True,
            "node_binary": Path(node_bin).name,
            "node_major": node_major,
            "package_root": str(pkg_root),
            "entrypoint": str(entrypoint),
            "sandbox_root": str(sandbox_root),
            "error": None,
        }
    except (UnsafeMCPServerRuntimeError, TargetConfigurationError, UnsafeSandboxPathError, ValueError, OSError) as exc:
        return {
            "server_id": server_spec.server_id,
            "ready": False,
            "error": str(exc),
        }
