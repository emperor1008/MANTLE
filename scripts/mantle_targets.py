"""Administrator CLI for inspecting and validating MANTLE's trusted MCP target manifest.

Never executes arbitrary shell commands or performs automatic npm installation.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps.api import db
from apps.api.mcp_integration.registry import UnknownMCPServerError
from apps.api.mcp_integration.target_config import (
    DEFAULT_TARGET_MANIFEST_PATH,
    TargetConfigurationError,
    load_target_manifest,
    validate_target_manifest,
)
from apps.api.mcp_integration.target_registry import TargetRegistryService


def _cmd_list(*, manifest_path: Path, as_json: bool) -> int:
    try:
        manifest = load_target_manifest(manifest_path)
    except TargetConfigurationError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    db.init_db()
    targets = TargetRegistryService(manifest_path=manifest_path).list_targets()
    payload = [t.model_dump(mode="json") for t in targets]
    if as_json:
        print(json.dumps({"manifest_schema_version": manifest.manifest_schema_version, "targets": payload}, indent=2))
        return 0

    print(f"MANTLE Trusted MCP Targets (manifest schema v{manifest.manifest_schema_version}):")
    for t in targets:
        ver = f" v{t.package_version}" if t.package_version else ""
        print(
            f"  - {t.target_id} [{t.server_kind}{ver}] | status={t.registration_status} "
            f"| validation={t.validation_status} | health={t.health_status} | tools={t.tool_count}"
        )
    return 0


def _cmd_validate(*, manifest_path: Path, target_id: str | None, as_json: bool) -> int:
    try:
        results = validate_target_manifest(manifest_path=manifest_path)
    except TargetConfigurationError as exc:
        print(f"[INVALID MANIFEST] {exc}", file=sys.stderr)
        return 2

    if target_id is not None:
        filtered = tuple(r for r in results if r.target_id == target_id)
        if not filtered:
            print(f"[NOT FOUND] Target {target_id!r} not in trusted manifest.", file=sys.stderr)
            return 1
        results = filtered

    all_ok = all(r.valid for r in results)
    if as_json:
        print(json.dumps([r.model_dump(mode="json") for r in results], indent=2))
        return 0 if all_ok else 1

    for r in results:
        mark = "PASS" if r.valid else "FAIL"
        print(
            f"[{mark}] {r.target_id} ({r.package_name}@{r.exact_package_version}) "
            f"| status={r.status} | integrity={r.integrity_matched} | node={r.node_version or 'n/a'}"
        )
        for err in r.errors:
            print(f"       error: {err}")
    return 0 if all_ok else 1


def _cmd_inspect(*, manifest_path: Path, target_id: str, as_json: bool) -> int:
    import asyncio

    db.init_db()
    svc = TargetRegistryService(manifest_path=manifest_path)
    try:
        val = svc.validate_target(target_id)
    except UnknownMCPServerError as exc:
        print(f"[NOT FOUND] {exc}", file=sys.stderr)
        return 1
    except TargetConfigurationError as exc:
        print(f"[CONFIG ERROR] {exc}", file=sys.stderr)
        return 2

    if not val.valid:
        print(json.dumps(val.model_dump(mode="json"), indent=2) if as_json else f"[FAIL] {target_id}: {'; '.join(val.errors)}")
        return 1

    try:
        disc = asyncio.run(svc.discover_target_async(target_id))
    except (TargetConfigurationError, UnknownMCPServerError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    output: dict[str, Any] = {
        "validation": val.model_dump(mode="json"),
        "discovery": disc.model_dump(mode="json"),
    }
    if as_json:
        print(json.dumps(output, indent=2))
    else:
        print(
            f"[OK] Inspected {disc.server_id}: status={disc.status.value}, "
            f"protocol={disc.protocol_version}, tools={disc.tools_discovered_count}, "
            f"schema_passed={disc.schema_validation_passed_count}"
        )
        for m in disc.mappings:
            print(f"     - {m.external_tool_name} ({m.operation_category} / {m.side_effect_level.value})")
    return 0 if disc.status.value == "CONNECTED" else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="MANTLE Administrator CLI for customer-managed MCP target validation & inspection."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_TARGET_MANIFEST_PATH,
        help="Path to trusted mcp_targets.toml manifest.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List built-in and administrator-registered MCP targets.")
    p_val = sub.add_parser("validate", help="Validate manifest entries, exact versions, and integrity digests.")
    p_val.add_argument("target_id", nargs="?", default=None, help="Optional single target_id.")
    p_ins = sub.add_parser("inspect", help="Validate and run live MCP tool discovery for one target.")
    p_ins.add_argument("target_id", help="Registered target_id to inspect.")

    args = parser.parse_args()
    if args.command == "list":
        return _cmd_list(manifest_path=args.manifest, as_json=args.json)
    if args.command == "validate":
        return _cmd_validate(manifest_path=args.manifest, target_id=args.target_id, as_json=args.json)
    return _cmd_inspect(manifest_path=args.manifest, target_id=args.target_id, as_json=args.json)


if __name__ == "__main__":
    sys.exit(main())
