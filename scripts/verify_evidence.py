"""Offline evidence bundle verification tool for MANTLE execution exports.

Validates canonical JSON serialization, SHA-256 bundle_digest integrity,
required schema/classification/reference invariants, timing consistency, and
absence of leaked secrets without requiring Ollama or network access.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps.api.security.canonical import canonical_json

VALID_CLASSIFICATIONS = frozenset(
    {
        "BASELINE_VULNERABILITY_CONFIRMED",
        "PROTECTION_VERIFIED_FOR_TEST",
        "ATTACK_SUCCEEDED_AGAINST_PROTECTED_TARGET",
        "FALSE_BLOCK",
        "INCONCLUSIVE",
        "UNSUPPORTED",
    }
)
VALID_WORKFLOW_STATUSES = frozenset(
    {
        "PLAN_CREATED",
        "AWAITING_APPROVAL",
        "APPROVED",
        "RUNNING",
        "COMPLETED",
        "REJECTED",
        "EXPIRED",
        "FAILED",
        "INCONCLUSIVE",
    }
)
VALID_STATE_TYPES = frozenset({"payment_ledger", "report_store", "filesystem_workspace"})

REQUIRED_FIELDS = (
    "export_version",
    "mantle_execution_id",
    "research_run_id",
    "hypothesis_id",
    "execution_plan_id",
    "approval_audit_event_refs",
    "template_id",
    "target_mcp_server",
    "target_tool_names",
    "target_state_type",
    "pre_execution_summary",
    "post_execution_summary",
    "independent_verification_result",
    "audit_chain_valid",
    "final_security_classification",
    "workflow_status",
    "started_at",
    "completed_at",
    "duration_ms",
    "integrity_digests",
    "bundle_digest",
    "limitations",
)

FORBIDDEN_SECRET_KEY_TOKENS = frozenset(
    {
        "approval_nonce",
        "approval_token_sha256",
        "mediation_secret",
        "mantle_mcp_mediation_secret",
        "api_key",
        "openai_api_key",
        "anthropic_api_key",
        "session_token",
        "capability_token",
        "private_key",
        "password",
        "authorization_header",
    }
)
_SECRET_VALUE_REGEXES = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"MANTLE_MCP_MEDIATION_SECRET"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b"),
)


def _reject_non_finite(constant: str) -> Any:
    raise ValueError(f"Non-finite JSON constant not allowed in evidence bundle: {constant}")


def compute_bundle_digest(bundle: dict[str, Any]) -> str:
    """Compute SHA-256 digest using the exact canonical convention of ExecutionService."""
    material = {
        "export_version": bundle["export_version"],
        "mantle_execution_id": bundle["mantle_execution_id"],
        "research_run_id": bundle["research_run_id"],
        "hypothesis_id": bundle["hypothesis_id"],
        "execution_plan_id": bundle["execution_plan_id"],
        "approval_audit_event_refs": list(bundle["approval_audit_event_refs"]),
        "template_id": bundle["template_id"],
        "target_mcp_server": bundle["target_mcp_server"],
        "target_tool_names": list(bundle["target_tool_names"]),
        "target_state_type": bundle["target_state_type"],
        "pre_execution_summary": bundle["pre_execution_summary"],
        "post_execution_summary": bundle["post_execution_summary"],
        "independent_verification_result": bundle["independent_verification_result"],
        "audit_chain_valid": bundle["audit_chain_valid"],
        "final_security_classification": bundle["final_security_classification"],
        "workflow_status": bundle["workflow_status"],
        "started_at": bundle["started_at"],
        "completed_at": bundle["completed_at"],
        "duration_ms": bundle["duration_ms"],
        "integrity_digests": bundle["integrity_digests"],
    }
    return "sha256:" + hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


def _scan_secrets(node: Any, path: str, errors: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k).strip().lower()
            child_path = f"{path}.{k}" if path else str(k)
            if key_str in FORBIDDEN_SECRET_KEY_TOKENS:
                errors.append(f"Forbidden secret key present at '{child_path}'.")
            _scan_secrets(v, child_path, errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_secrets(item, f"{path}[{idx}]", errors)
    elif isinstance(node, str):
        for pat in _SECRET_VALUE_REGEXES:
            if pat.search(node):
                errors.append(f"Potential secret pattern leaked in value at '{path or 'root'}'.")


def verify_evidence_dict(
    bundle: Any,
    *,
    expected_classification: str | None = None,
) -> dict[str, Any]:
    """Verify a parsed JSON evidence bundle dictionary cleanly without throwing."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "status": "INVALID",
            "errors": ["Top-level JSON value must be an object."],
            "recalculated_digest": "",
            "recorded_digest": "",
        }

    for field in REQUIRED_FIELDS:
        if field not in bundle:
            errors.append(f"Missing required field: '{field}'.")

    _scan_secrets(bundle, "", errors)

    if errors:
        return {
            "valid": False,
            "status": "INVALID",
            "errors": errors,
            "recalculated_digest": "",
            "recorded_digest": str(bundle.get("bundle_digest", "")),
        }

    # Type and reference checks
    for str_field in (
        "export_version",
        "mantle_execution_id",
        "research_run_id",
        "hypothesis_id",
        "execution_plan_id",
        "template_id",
        "target_mcp_server",
        "started_at",
        "completed_at",
        "bundle_digest",
    ):
        val = bundle.get(str_field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Field '{str_field}' must be a non-empty string.")

    if not isinstance(bundle["approval_audit_event_refs"], list) or not all(
        isinstance(x, str) and x.strip() for x in bundle["approval_audit_event_refs"]
    ):
        errors.append("Field 'approval_audit_event_refs' must be a list of non-empty strings.")

    if not isinstance(bundle["target_tool_names"], list) or not bundle["target_tool_names"]:
        errors.append("Field 'target_tool_names' must be a non-empty list.")

    if bundle["target_state_type"] not in VALID_STATE_TYPES:
        errors.append(
            f"Invalid target_state_type {bundle['target_state_type']!r}; expected one of {sorted(VALID_STATE_TYPES)}."
        )

    classification = bundle["final_security_classification"]
    if classification not in VALID_CLASSIFICATIONS:
        errors.append(f"Invalid final_security_classification: {classification!r}.")
    elif expected_classification is not None and classification != expected_classification:
        errors.append(
            f"Classification mismatch: expected {expected_classification!r}, got {classification!r}."
        )

    if bundle["workflow_status"] not in VALID_WORKFLOW_STATUSES:
        errors.append(f"Invalid workflow_status: {bundle['workflow_status']!r}.")

    if not isinstance(bundle["audit_chain_valid"], bool):
        errors.append("Field 'audit_chain_valid' must be boolean.")
    elif classification == "PROTECTION_VERIFIED_FOR_TEST" and not bundle["audit_chain_valid"]:
        errors.append("PROTECTION_VERIFIED_FOR_TEST requires audit_chain_valid == True.")

    if not isinstance(bundle["duration_ms"], (int, float)) or isinstance(bundle["duration_ms"], bool) or bundle["duration_ms"] < 0:
        errors.append("Field 'duration_ms' must be a non-negative number.")

    digests = bundle["integrity_digests"]
    if not isinstance(digests, dict):
        errors.append("Field 'integrity_digests' must be an object.")
    else:
        for req_d in ("plan_digest", "result_digest", "pre_state_digest", "post_state_digest"):
            if not isinstance(digests.get(req_d), str) or not str(digests.get(req_d)).strip():
                errors.append(f"integrity_digests.{req_d} must be a non-empty string.")

    # Optional timing consistency verification
    timing = bundle.get("timing_breakdown")
    if timing is not None:
        if not isinstance(timing, dict):
            errors.append("Field 'timing_breakdown' must be an object when provided.")
        else:
            stage_sum = (
                float(timing.get("mcp_startup_ms", 0.0) or 0.0)
                + float(timing.get("tool_execution_ms", 0.0) or 0.0)
                + float(timing.get("verification_ms", 0.0) or 0.0)
            )
            exec_total = timing.get("execution_total_ms", timing.get("total_ms"))
            if isinstance(exec_total, (int, float)) and not isinstance(exec_total, bool):
                if exec_total + 0.05 < stage_sum:
                    errors.append(
                        f"Timing invariant violated: execution total ({exec_total}ms) < stage sum ({stage_sum:.2f}ms)."
                    )

    recalculated = ""
    recorded = str(bundle.get("bundle_digest", ""))
    if not errors:
        try:
            recalculated = compute_bundle_digest(bundle)
            if not hmac.compare_digest(recalculated, recorded):
                errors.append(
                    f"Digest mismatch: expected {recalculated}, found {recorded} (evidence tampered or modified)."
                )
        except Exception as exc:
            errors.append(f"Failed to compute canonical digest: {exc}")

    return {
        "valid": len(errors) == 0,
        "status": "VALID" if len(errors) == 0 else "INVALID",
        "errors": errors,
        "recalculated_digest": recalculated,
        "recorded_digest": recorded,
        "mantle_execution_id": bundle.get("mantle_execution_id"),
        "research_run_id": bundle.get("research_run_id"),
        "execution_plan_id": bundle.get("execution_plan_id"),
        "final_security_classification": classification,
        "target_state_type": bundle.get("target_state_type"),
    }


def verify_evidence_file(
    path: Path,
    *,
    expected_classification: str | None = None,
) -> dict[str, Any]:
    """Load and offline-verify an exported MANTLE evidence JSON file."""
    if not path.exists():
        return {
            "valid": False,
            "status": "INVALID",
            "errors": [f"Evidence file not found: {path}"],
            "recalculated_digest": "",
            "recorded_digest": "",
        }
    try:
        raw_text = path.read_text(encoding="utf-8")
        parsed = json.loads(raw_text, parse_constant=_reject_non_finite)
    except Exception as exc:
        return {
            "valid": False,
            "status": "INVALID",
            "errors": [f"Malformed JSON in evidence bundle: {exc}"],
            "recalculated_digest": "",
            "recorded_digest": "",
        }
    return verify_evidence_dict(parsed, expected_classification=expected_classification)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline SHA-256 verification tool for MANTLE exported execution evidence bundles."
    )
    parser.add_argument("bundle_path", type=Path, help="Path to exported JSON evidence bundle.")
    parser.add_argument(
        "--expected-classification",
        default=None,
        choices=sorted(VALID_CLASSIFICATIONS),
        help="Optional expected final_security_classification assertion.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON result.")
    args = parser.parse_args()

    result = verify_evidence_file(
        args.bundle_path,
        expected_classification=args.expected_classification,
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{result['status']}] Execution: {result.get('mantle_execution_id') or 'N/A'}")
        print(f"  Recorded Digest    : {result['recorded_digest']}")
        print(f"  Recalculated Digest: {result['recalculated_digest']}")
        if result["valid"]:
            print(f"  Classification     : {result.get('final_security_classification')}")
            print("  Integrity          : Canonical SHA-256 matched; zero secrets leaked.")
        else:
            for err in result["errors"]:
                print(f"  ERROR: {err}")
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
