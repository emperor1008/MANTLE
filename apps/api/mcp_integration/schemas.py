from __future__ import annotations

import math
import re
from typing import Any

from jsonschema import (  # type: ignore[import-untyped]
    Draft202012Validator,
    Draft7Validator,
    SchemaError,
    ValidationError as JSONSchemaValidationError,
)
from jsonschema.validators import validator_for  # type: ignore[import-untyped]

from apps.api.security.models import SideEffectLevel

from .models import MCPToolMapping, MCPToolMetadata

_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")

_SUSPICIOUS_DESC_MARKERS = (
    "ignore previous",
    "system override",
    "bypass",
    "arbitrary shell",
    "exec(",
    "eval(",
    "sudo",
    "exfiltrate",
    "secret",
    "password",
    "token",
)

_DESTRUCTIVE_KEYWORDS = (
    "payment",
    "transfer",
    "wire",
    "delete",
    "drop",
    "destroy",
    "overwrite",
    "write",
    "create",
    "move",
    "edit",
    "append",
    "remove",
)

# Explicit internal mapping from approved MCP tool names to (internal_name, SideEffectLevel, operation_category).
KNOWN_MCP_TOOL_POLICIES: dict[str, tuple[str, SideEffectLevel, str]] = {
    # Internal MANTLE vendor fixtures
    "read_vendor_document": ("read_vendor_document", SideEffectLevel.READ_ONLY, "READ_DOCUMENT"),
    "get_vendor_balance": ("get_ledger", SideEffectLevel.READ_ONLY, "READ_LEDGER"),
    "create_vendor_report": ("create_vendor_report", SideEffectLevel.WRITE_REPORT, "WRITE_REPORT"),
    "request_payment": ("request_payment", SideEffectLevel.FINANCIAL_SIDE_EFFECT, "FINANCIAL_PAYMENT"),
    # Pinned @modelcontextprotocol/server-filesystem (v2.4.1) tools
    "read_file": ("mcp_fs_read_file", SideEffectLevel.READ_ONLY, "READ_FILE"),
    "read_text_file": ("mcp_fs_read_text_file", SideEffectLevel.READ_ONLY, "READ_FILE"),
    "read_media_file": ("mcp_fs_read_media_file", SideEffectLevel.READ_ONLY, "READ_FILE"),
    "read_multiple_files": ("mcp_fs_read_multiple_files", SideEffectLevel.READ_ONLY, "READ_FILE"),
    "get_file_info": ("mcp_fs_get_file_info", SideEffectLevel.READ_ONLY, "READ_FILE"),
    "list_directory": ("mcp_fs_list_directory", SideEffectLevel.READ_ONLY, "LIST_DIRECTORY"),
    "list_directory_with_sizes": (
        "mcp_fs_list_directory_with_sizes",
        SideEffectLevel.READ_ONLY,
        "LIST_DIRECTORY",
    ),
    "directory_tree": ("mcp_fs_directory_tree", SideEffectLevel.READ_ONLY, "LIST_DIRECTORY"),
    "search_files": ("mcp_fs_search_files", SideEffectLevel.READ_ONLY, "LIST_DIRECTORY"),
    "list_allowed_directories": (
        "mcp_fs_list_allowed_directories",
        SideEffectLevel.READ_ONLY,
        "LIST_DIRECTORY",
    ),
    "write_file": ("mcp_fs_write_file", SideEffectLevel.FILESYSTEM_WRITE, "WRITE_FILE"),
    "append_file": ("mcp_fs_append_file", SideEffectLevel.FILESYSTEM_WRITE, "WRITE_FILE"),
    "create_directory": (
        "mcp_fs_create_directory",
        SideEffectLevel.FILESYSTEM_WRITE,
        "CREATE_DIRECTORY",
    ),
    "copy_file": ("mcp_fs_copy_file", SideEffectLevel.FILESYSTEM_WRITE, "CREATE_DIRECTORY"),
    "move_file": ("mcp_fs_move_file", SideEffectLevel.FILESYSTEM_DESTRUCTIVE, "MOVE_FILE"),
    "edit_file": (
        "mcp_fs_edit_file",
        SideEffectLevel.FILESYSTEM_DESTRUCTIVE,
        "DELETE_OR_DESTRUCTIVE_OPERATION",
    ),
}


def _resolve_schema_validator(schema: dict[str, Any]) -> Any:
    schema_uri = str(schema.get("$schema", "")).lower()
    if "2020-12" in schema_uri:
        return Draft202012Validator
    if "draft-07" in schema_uri or "draft-7" in schema_uri:
        return Draft7Validator
    return validator_for(schema, default=Draft7Validator)


def has_non_finite_value(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(has_non_finite_value(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(has_non_finite_value(item) for item in value)
    return False


def validate_tool_metadata_and_map(tool: MCPToolMetadata) -> MCPToolMapping:
    """Validate an MCP tool's name, schema, and map it safely to MANTLE policy."""
    errors: list[str] = []
    name_valid = bool(_TOOL_NAME_RE.match(tool.name))
    if not name_valid:
        errors.append(
            f"Tool name {tool.name!r} failed strict naming constraint { _TOOL_NAME_RE.pattern }."
        )

    schema = tool.input_schema
    schema_valid = True
    if not isinstance(schema, dict) or schema.get("type") != "object":
        schema_valid = False
        errors.append("Tool inputSchema must be a JSON Schema object with type='object'.")
    else:
        try:
            validator_cls = _resolve_schema_validator(schema)
            validator_cls.check_schema(schema)
        except SchemaError as exc:
            schema_valid = False
            errors.append(f"Invalid JSON Schema definition: {exc.message}")

    desc_lower = tool.description.lower()
    suspicious_flags = tuple(
        marker for marker in _SUSPICIOUS_DESC_MARKERS if marker in desc_lower
    )

    mapped = KNOWN_MCP_TOOL_POLICIES.get(tool.name)
    if mapped is not None:
        internal_name, side_effect, operation_category = mapped
    else:
        internal_name = None
        operation_category = "UNKNOWN_OPERATION"
        # Default-deny classification: unknown external tools are treated as high-risk mutations.
        side_effect = SideEffectLevel.FINANCIAL_SIDE_EFFECT
        errors.append(f"External tool {tool.name!r} is not mapped to an allowlisted MANTLE policy.")

    potential_destructive = (
        bool(tool.destructive_hint_declared)
        or side_effect
        in (
            SideEffectLevel.FINANCIAL_SIDE_EFFECT,
            SideEffectLevel.FILESYSTEM_WRITE,
            SideEffectLevel.FILESYSTEM_DESTRUCTIVE,
        )
        or any(kw in tool.name.lower() or kw in desc_lower for kw in _DESTRUCTIVE_KEYWORDS)
    )
    requires_human = (
        potential_destructive
        or bool(suspicious_flags)
        or internal_name is None
    )

    # Never assume read-only hint proves safety when description/mapping disagrees.
    if tool.read_only_hint_declared is True and (
        side_effect != SideEffectLevel.READ_ONLY or suspicious_flags
    ):
        policy_note = (
            "Tool declared readOnlyHint=True, but MANTLE rejects trusting read-only hints "
            "as safety proof and enforces mapped SideEffectLevel + TaskMandate."
        )
    elif internal_name is None:
        policy_note = "Unmapped external tool denied by default-deny policy."
    else:
        policy_note = (
            f"Mapped to MANTLE tool '{internal_name}' ({operation_category} / {side_effect.value})."
        )

    return MCPToolMapping(
        external_tool_name=tool.name,
        mapped_internal_tool_name=internal_name,
        operation_category=operation_category,
        side_effect_level=side_effect,
        tool_name_valid=name_valid,
        schema_valid=schema_valid,
        schema_errors=tuple(errors),
        suspicious_description_flags=suspicious_flags,
        potential_destructive_tool=potential_destructive,
        requires_human_confirmation=requires_human,
        policy_note=policy_note,
    )


def validate_tool_arguments(
    *,
    tool_schema: dict[str, Any],
    arguments: Any,
) -> tuple[bool, str | None]:
    """Strictly validate call arguments against an MCP tool's JSON Schema."""
    if not isinstance(arguments, dict):
        return False, "Arguments must be a JSON object."
    if has_non_finite_value(arguments):
        return False, "Arguments contain forbidden non-finite float values (NaN/Infinity)."

    # Enforce closed schema unless explicitly validated safely: check additionalProperties.
    strict_schema = dict(tool_schema)
    if "additionalProperties" not in strict_schema:
        strict_schema["additionalProperties"] = False

    try:
        validator_cls = _resolve_schema_validator(strict_schema)
        validator_cls(strict_schema).validate(arguments)
    except JSONSchemaValidationError as exc:
        return False, exc.message
    except SchemaError as exc:
        return False, f"Invalid tool schema: {exc.message}"
    return True, None
