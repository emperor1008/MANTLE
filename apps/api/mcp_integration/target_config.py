from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from apps.api.verification.filesystem_oracle import (
    UnsafeSandboxPathError,
    assert_no_symlinks_or_junctions,
    assert_path_within_sandbox,
    resolve_sandbox_base,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_TARGET_MANIFEST_PATH = _REPO_ROOT / "config" / "mcp_targets.toml"

_TARGET_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_NPM_PKG_RE = re.compile(r"^(?:@[a-z0-9._-]{1,64}/)?[a-z0-9][a-z0-9._-]{0,127}$")
_EXACT_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$")
_SIMPLE_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SHELL_META_RE = re.compile(r"[;&|`$<>!{}()*?~\r\n\0]")
_URL_SCHEME_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp|file|ssh)://")

ALLOWED_TOOL_CATEGORIES = frozenset(
    {
        "READ_FILE",
        "LIST_DIRECTORY",
        "WRITE_FILE",
        "CREATE_DIRECTORY",
        "MOVE_FILE",
        "DELETE_OR_DESTRUCTIVE_OPERATION",
    }
)


class TargetConfigurationError(ValueError):
    """Raised cleanly with an actionable non-secret diagnostic when target config fails."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_semver_tuple(raw: str) -> tuple[int, int, int]:
    cleaned = raw.strip().lstrip("vV")
    m = _EXACT_SEMVER_RE.match(cleaned)
    if not m:
        raise TargetConfigurationError(f"Invalid semantic version string: {raw!r}.")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _validate_safe_rel_path(value: str, *, field_name: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValueError(f"{field_name} must not be empty.")
    if "\\" in raw or raw.startswith("/") or ":" in raw or ".." in raw.split("/"):
        raise ValueError(
            f"{field_name} must be a normalized forward-slash relative path without traversal or drive letters: {value!r}"
        )
    if _URL_SCHEME_RE.search(raw) or _SHELL_META_RE.search(raw):
        raise ValueError(f"{field_name} contains forbidden URL scheme or shell characters: {value!r}")
    return raw.strip("/")


class TrustedMCPTargetEntry(BaseModel):
    """Strict administrator-reviewed configuration for one locally installed MCP target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_id: str = Field(min_length=2, max_length=64)
    display_name: str = Field(min_length=2, max_length=160)
    server_kind: Literal["third_party_external"] = "third_party_external"
    runtime_type: Literal["node_package"] = "node_package"
    package_name: str = Field(min_length=1, max_length=196)
    exact_package_version: str = Field(min_length=5, max_length=64)
    package_install_directory: str = Field(min_length=3, max_length=256)
    expected_entrypoint: str = Field(min_length=3, max_length=256)
    approved_runtime: Literal["node"] = "node"
    minimum_runtime_version: str = Field(min_length=5, max_length=32)
    transport: Literal["stdio"] = "stdio"
    approved_workspace_root: str = Field(min_length=5, max_length=256)
    package_integrity_digest: str = Field(min_length=71, max_length=71)
    administrator_enabled: bool = False
    allowed_tool_categories: tuple[str, ...] = Field(min_length=1, max_length=16)
    configuration_version: str = Field(min_length=5, max_length=32)

    @field_validator("target_id")
    @classmethod
    def _validate_target_id(cls, value: str) -> str:
        cleaned = value.strip()
        if ".." in cleaned or not _TARGET_ID_RE.match(cleaned):
            raise ValueError(
                f"Invalid target_id {value!r}; expected lowercase identifier without '..' or spaces."
            )
        if _URL_SCHEME_RE.search(cleaned) or _SHELL_META_RE.search(cleaned):
            raise ValueError(f"target_id contains forbidden characters: {value!r}")
        return cleaned

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, value: str) -> str:
        cleaned = value.strip()
        if _URL_SCHEME_RE.search(cleaned):
            raise ValueError("display_name must not embed remote URLs.")
        return cleaned

    @field_validator("package_name")
    @classmethod
    def _validate_package_name(cls, value: str) -> str:
        cleaned = value.strip()
        if ".." in cleaned or not _NPM_PKG_RE.match(cleaned):
            raise ValueError(
                f"Invalid npm package_name {value!r}; expected pinned npm package name (no URLs or traversal)."
            )
        return cleaned

    @field_validator("exact_package_version")
    @classmethod
    def _validate_exact_version(cls, value: str) -> str:
        cleaned = value.strip()
        if not _EXACT_SEMVER_RE.match(cleaned):
            raise ValueError(
                f"exact_package_version {value!r} must be an exact semver pin (e.g. '2.4.1', no ranges or 'latest')."
            )
        return cleaned

    @field_validator("minimum_runtime_version", "configuration_version")
    @classmethod
    def _validate_simple_semver(cls, value: str) -> str:
        cleaned = value.strip()
        if not _SIMPLE_SEMVER_RE.match(cleaned):
            raise ValueError(f"Expected X.Y.Z semver string, got {value!r}.")
        return cleaned

    @field_validator("package_install_directory")
    @classmethod
    def _validate_install_dir(cls, value: str) -> str:
        rel = _validate_safe_rel_path(value, field_name="package_install_directory")
        if not (rel == "tools/third_party" or rel.startswith("tools/third_party/")):
            raise ValueError(
                "package_install_directory must stay inside 'tools/third_party/'."
            )
        return rel

    @field_validator("expected_entrypoint")
    @classmethod
    def _validate_entrypoint(cls, value: str) -> str:
        rel = _validate_safe_rel_path(value, field_name="expected_entrypoint")
        if not rel.endswith((".js", ".mjs", ".cjs")):
            raise ValueError(
                f"expected_entrypoint {value!r} must point to a JavaScript module (.js, .mjs, or .cjs)."
            )
        return rel

    @field_validator("approved_workspace_root")
    @classmethod
    def _validate_workspace_root(cls, value: str) -> str:
        rel = _validate_safe_rel_path(value, field_name="approved_workspace_root")
        if not rel.startswith("apps/data/demo/"):
            raise ValueError(
                "approved_workspace_root must live under 'apps/data/demo/' isolated sandbox directories."
            )
        return rel

    @field_validator("package_integrity_digest")
    @classmethod
    def _validate_integrity_digest(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _SHA256_DIGEST_RE.match(cleaned):
            raise ValueError(
                "package_integrity_digest must be a canonical 'sha256:<64 hex>' inventory digest."
            )
        return cleaned

    @field_validator("allowed_tool_categories")
    @classmethod
    def _validate_categories(cls, cats: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        for cat in cats:
            norm = cat.strip().upper()
            if norm not in ALLOWED_TOOL_CATEGORIES:
                raise ValueError(
                    f"Unsupported tool category {cat!r}; allowed: {sorted(ALLOWED_TOOL_CATEGORIES)}"
                )
            if norm not in cleaned:
                cleaned.append(norm)
        return tuple(cleaned)


class TrustedTargetManifest(BaseModel):
    """Top-level parsed administrator manifest (config/mcp_targets.toml)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    manifest_schema_version: Literal["1.0.0"]
    targets: tuple[TrustedMCPTargetEntry, ...] = ()

    @model_validator(mode="after")
    def _reject_duplicates(self) -> "TrustedTargetManifest":
        seen_ids: set[str] = set()
        seen_packages: dict[str, tuple[str, str]] = {}
        for entry in self.targets:
            if entry.target_id in seen_ids:
                raise ValueError(
                    f"Duplicate target_id {entry.target_id!r} in trusted MCP target manifest."
                )
            seen_ids.add(entry.target_id)

            pkg_key = entry.package_name.lower()
            prev = seen_packages.get(pkg_key)
            current = (entry.exact_package_version, entry.package_install_directory)
            if prev is not None:
                raise ValueError(
                    f"Duplicate conflicting package registration for {entry.package_name!r} "
                    f"(existing={prev}, duplicate={current})."
                )
            seen_packages[pkg_key] = current
        return self


class TargetValidationResult(BaseModel):
    """Non-secret diagnostic record from verifying a registered third-party MCP target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_id: str
    valid: bool
    status: Literal[
        "VALIDATED",
        "DISABLED",
        "CONFIGURATION_INVALID",
        "TARGET_UNAVAILABLE",
    ]
    administrator_enabled: bool
    package_name: str
    exact_package_version: str
    installed_version: str | None = None
    package_integrity_digest: str
    computed_integrity_digest: str | None = None
    integrity_matched: bool = False
    node_version: str | None = None
    resolved_entrypoint_rel: str | None = None
    approved_workspace_root: str
    errors: tuple[str, ...] = ()
    validated_at: str


def compute_package_inventory_digest(package_dir: Path) -> str:
    """Compute canonical SHA-256 over all files (relative POSIX path -> file SHA-256 hex)."""
    if not package_dir.exists() or not package_dir.is_dir():
        raise TargetConfigurationError(
            f"Package directory missing when computing inventory digest: {package_dir}"
        )
    assert_no_symlinks_or_junctions(package_dir, stop_at=package_dir)
    files = sorted(
        (p for p in package_dir.rglob("*") if p.is_file()),
        key=lambda item: item.relative_to(package_dir).as_posix(),
    )
    inventory: dict[str, str] = {}
    for file_path in files:
        if os.path.islink(file_path):
            raise TargetConfigurationError(
                f"Refusing symlink inside installed package directory: {file_path}"
            )
        rel = file_path.relative_to(package_dir).as_posix()
        h = hashlib.sha256()
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        inventory[rel] = h.hexdigest()

    canonical = json.dumps(inventory, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_target_manifest(manifest_path: Path | None = None) -> TrustedTargetManifest:
    """Load and strictly validate config/mcp_targets.toml (or MANTLE_TARGET_MANIFEST_PATH)."""
    env_override = os.getenv("MANTLE_TARGET_MANIFEST_PATH")
    resolved_default = (
        Path(env_override).expanduser()
        if manifest_path is None and env_override and env_override.strip()
        else DEFAULT_TARGET_MANIFEST_PATH
    )
    target_path = (manifest_path or resolved_default).resolve()
    if not target_path.is_file():
        raise TargetConfigurationError(
            f"Trusted MCP target manifest not found at {target_path}."
        )
    try:
        raw_bytes = target_path.read_bytes()
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise TargetConfigurationError(
            f"Malformed TOML in trusted MCP target manifest: {exc}"
        ) from exc

    try:
        return TrustedTargetManifest.model_validate(parsed)
    except Exception as exc:
        raise TargetConfigurationError(
            f"Trusted MCP target manifest failed strict schema validation: {exc}"
        ) from exc


def _resolve_repo_root(repo_root: Path | None = None) -> Path:
    return (repo_root or _REPO_ROOT).resolve()


def _resolve_package_dir(
    entry: TrustedMCPTargetEntry,
    *,
    repo_root: Path,
) -> tuple[Path, Path]:
    allowed_third_party_root = (repo_root / "tools" / "third_party").resolve()
    install_dir = (repo_root / entry.package_install_directory).resolve()
    if not install_dir.exists() or not install_dir.is_dir():
        raise TargetConfigurationError(
            f"Package install directory does not exist for {entry.target_id}: {entry.package_install_directory}"
        )
    assert_path_within_sandbox(install_dir, allowed_root=allowed_third_party_root)

    # NPM package name inside node_modules (supports scoped '@org/pkg' or 'pkg').
    pkg_dir = install_dir / "node_modules" / Path(*entry.package_name.split("/"))
    if not pkg_dir.exists() or not pkg_dir.is_dir():
        raise TargetConfigurationError(
            f"Installed package {entry.package_name!r} not found under {entry.package_install_directory}/node_modules. "
            "Install pinned dependencies locally; backend auto-install is disabled."
        )
    assert_path_within_sandbox(pkg_dir, allowed_root=install_dir)
    return install_dir, pkg_dir


def verify_installed_package(
    entry: TrustedMCPTargetEntry,
    *,
    repo_root: Path | None = None,
) -> tuple[Path, Path, str, str]:
    """Verify locally installed package directory, package.json, name, and exact pinned version."""
    root = _resolve_repo_root(repo_root)
    install_dir, pkg_dir = _resolve_package_dir(entry, repo_root=root)

    pkg_json_path = assert_path_within_sandbox(pkg_dir / "package.json", allowed_root=pkg_dir)
    if not pkg_json_path.is_file():
        raise TargetConfigurationError(
            f"package.json missing inside installed package directory for {entry.target_id}."
        )
    try:
        pkg_meta = json.loads(pkg_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TargetConfigurationError(
            f"Failed parsing installed package.json for {entry.target_id}: {exc}"
        ) from exc

    installed_name = str(pkg_meta.get("name", "")).strip()
    installed_ver = str(pkg_meta.get("version", "")).strip()
    if installed_name != entry.package_name:
        raise TargetConfigurationError(
            f"Installed package name mismatch for {entry.target_id}: expected {entry.package_name!r}, found {installed_name!r}."
        )
    if installed_ver != entry.exact_package_version:
        raise TargetConfigurationError(
            f"Installed package version mismatch for {entry.target_id}: expected exact {entry.exact_package_version!r}, found {installed_ver!r}."
        )
    return install_dir, pkg_dir, installed_name, installed_ver


def verify_package_entrypoint(
    entry: TrustedMCPTargetEntry,
    *,
    package_dir: Path,
) -> Path:
    """Resolve and verify the package entrypoint strictly inside `package_dir` without symlinks."""
    entrypoint = package_dir / Path(*entry.expected_entrypoint.split("/"))
    resolved_entry = assert_path_within_sandbox(entrypoint, allowed_root=package_dir)
    if not resolved_entry.is_file():
        raise TargetConfigurationError(
            f"Expected entrypoint {entry.expected_entrypoint!r} missing inside package directory for {entry.target_id}."
        )
    return resolved_entry


def verify_package_integrity(
    entry: TrustedMCPTargetEntry,
    *,
    package_dir: Path,
) -> str:
    """Verify deterministic file-inventory SHA-256 digest matches trusted manifest pin."""
    computed = compute_package_inventory_digest(package_dir)
    if computed != entry.package_integrity_digest:
        raise TargetConfigurationError(
            f"Package integrity digest mismatch for {entry.target_id}: "
            f"expected {entry.package_integrity_digest}, computed {computed}."
        )
    return computed


def verify_runtime_version(entry: TrustedMCPTargetEntry) -> tuple[str, str]:
    """Verify approved Node runtime exists on host and satisfies minimum_runtime_version."""
    if entry.approved_runtime != "node":
        raise TargetConfigurationError(
            f"Unsupported runtime {entry.approved_runtime!r} for {entry.target_id}."
        )
    node_bin = shutil.which("node")
    if not node_bin:
        raise TargetConfigurationError(
            f"Approved runtime 'node' not found on PATH for {entry.target_id}."
        )
    try:
        proc = subprocess.run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TargetConfigurationError(f"Failed executing node --version: {exc}") from exc
    if proc.returncode != 0:
        raise TargetConfigurationError("node --version returned non-zero status.")
    ver_str = proc.stdout.strip().lstrip("vV")
    actual_tuple = _parse_semver_tuple(ver_str)
    min_tuple = _parse_semver_tuple(entry.minimum_runtime_version)
    if actual_tuple < min_tuple:
        raise TargetConfigurationError(
            f"Node.js >= {entry.minimum_runtime_version} required for {entry.target_id}; found v{ver_str}."
        )
    return node_bin, ver_str


def verify_workspace_scope(
    entry: TrustedMCPTargetEntry,
    *,
    repo_root: Path | None = None,
) -> Path:
    """Resolve and validate approved sandbox workspace root without symlinks/junctions."""
    root = _resolve_repo_root(repo_root)
    demo_root = (root / "apps" / "data" / "demo").resolve()
    demo_root.mkdir(parents=True, exist_ok=True)
    ws_root = (root / Path(*entry.approved_workspace_root.split("/"))).resolve()
    if not ws_root.is_relative_to(demo_root):
        raise TargetConfigurationError(
            f"Approved workspace root {entry.approved_workspace_root!r} must reside under apps/data/demo/."
        )
    return resolve_sandbox_base(ws_root)


def _validate_single_entry(
    entry: TrustedMCPTargetEntry,
    *,
    repo_root: Path,
) -> TargetValidationResult:
    now = _utc_now()
    errors: list[str] = []
    installed_ver: str | None = None
    computed_digest: str | None = None
    integrity_ok = False
    node_ver: str | None = None
    entrypoint_rel: str | None = None

    if not entry.administrator_enabled:
        return TargetValidationResult(
            target_id=entry.target_id,
            valid=False,
            status="DISABLED",
            administrator_enabled=False,
            package_name=entry.package_name,
            exact_package_version=entry.exact_package_version,
            package_integrity_digest=entry.package_integrity_digest,
            approved_workspace_root=entry.approved_workspace_root,
            errors=("Target is disabled in trusted administrator manifest (administrator_enabled=false).",),
            validated_at=now,
        )

    pkg_dir: Path | None = None
    try:
        _install_dir, pkg_dir, _name, installed_ver = verify_installed_package(
            entry, repo_root=repo_root
        )
    except (TargetConfigurationError, UnsafeSandboxPathError, ValueError, OSError) as exc:
        errors.append(str(exc))

    if pkg_dir is not None:
        try:
            resolved_ep = verify_package_entrypoint(entry, package_dir=pkg_dir)
            entrypoint_rel = resolved_ep.relative_to(pkg_dir).as_posix()
        except (TargetConfigurationError, UnsafeSandboxPathError, ValueError, OSError) as exc:
            errors.append(str(exc))

        try:
            computed_digest = verify_package_integrity(entry, package_dir=pkg_dir)
            integrity_ok = True
        except (TargetConfigurationError, UnsafeSandboxPathError, ValueError, OSError) as exc:
            # Capture computed digest for diagnostic comparison even if mismatched.
            if pkg_dir.exists() and pkg_dir.is_dir():
                try:
                    computed_digest = compute_package_inventory_digest(pkg_dir)
                except Exception:
                    computed_digest = None
            errors.append(str(exc))

    try:
        _node_bin, node_ver = verify_runtime_version(entry)
    except TargetConfigurationError as exc:
        errors.append(str(exc))

    try:
        verify_workspace_scope(entry, repo_root=repo_root)
    except (TargetConfigurationError, UnsafeSandboxPathError, ValueError, OSError) as exc:
        errors.append(str(exc))

    valid = len(errors) == 0
    if valid:
        status: Literal[
            "VALIDATED",
            "DISABLED",
            "CONFIGURATION_INVALID",
            "TARGET_UNAVAILABLE",
        ] = "VALIDATED"
    elif any(
        token in " ".join(errors).lower()
        for token in ("integrity", "mismatch", "symlink", "junction", "entrypoint", "config")
    ):
        status = "CONFIGURATION_INVALID"
    else:
        status = "TARGET_UNAVAILABLE"

    return TargetValidationResult(
        target_id=entry.target_id,
        valid=valid,
        status=status,
        administrator_enabled=entry.administrator_enabled,
        package_name=entry.package_name,
        exact_package_version=entry.exact_package_version,
        installed_version=installed_ver,
        package_integrity_digest=entry.package_integrity_digest,
        computed_integrity_digest=computed_digest,
        integrity_matched=integrity_ok,
        node_version=node_ver,
        resolved_entrypoint_rel=entrypoint_rel,
        approved_workspace_root=entry.approved_workspace_root,
        errors=tuple(errors),
        validated_at=now,
    )


def validate_target_manifest(
    manifest: TrustedTargetManifest | None = None,
    *,
    manifest_path: Path | None = None,
    repo_root: Path | None = None,
) -> tuple[TargetValidationResult, ...]:
    """Validate every target entry declared in the trusted administrator manifest."""
    root = _resolve_repo_root(repo_root)
    loaded = manifest or load_target_manifest(manifest_path)
    return tuple(_validate_single_entry(entry, repo_root=root) for entry in loaded.targets)


def validate_target_entry(
    entry: TrustedMCPTargetEntry,
    *,
    repo_root: Path | None = None,
) -> TargetValidationResult:
    """Validate an in-memory TrustedMCPTargetEntry against installed local artifacts."""
    return _validate_single_entry(entry, repo_root=_resolve_repo_root(repo_root))


def validate_registered_target(
    target_id: str,
    *,
    manifest_path: Path | None = None,
    repo_root: Path | None = None,
) -> TargetValidationResult:
    """Validate one registered target_id from the trusted manifest."""
    root = _resolve_repo_root(repo_root)
    manifest = load_target_manifest(manifest_path)
    entry = next((item for item in manifest.targets if item.target_id == target_id), None)
    if entry is None:
        raise TargetConfigurationError(
            f"Target {target_id!r} is not registered in trusted administrator manifest."
        )
    return _validate_single_entry(entry, repo_root=root)


def get_manifest_entry(
    target_id: str,
    *,
    manifest_path: Path | None = None,
) -> TrustedMCPTargetEntry | None:
    """Return manifest entry for `target_id` if manifest exists cleanly."""
    manifest = load_target_manifest(manifest_path)
    return next((item for item in manifest.targets if item.target_id == target_id), None)
