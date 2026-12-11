from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

from apps.api.security.canonical import canonical_json

from .execution_models import (
    ApprovalRecord,
    ExecutionWorkflowStatus,
    TestExecutionPlan,
)


class PlanNotFoundError(KeyError):
    """Raised when a requested execution plan_id does not exist."""


class ExecutionNotFoundError(KeyError):
    """Raised when a requested execution_id or finding_id does not exist."""


class PlanValidationError(ValueError):
    """Raised when a plan fails integrity digest, hypothesis, or target revalidation."""


class PlanExpiredError(ValueError):
    """Raised when attempting to approve or execute an expired execution plan."""


class ApprovalError(PermissionError):
    """Raised on missing, invalid, replayed, double-submitted, or mismatched approvals."""


class DuplicateExecutionError(ValueError):
    """Raised when attempting to execute a plan that has already been executed."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    resolved = dt or utc_now()
    return resolved.isoformat().replace("+00:00", "Z")


def parse_utc_iso(raw_iso: str) -> datetime:
    return datetime.fromisoformat(raw_iso.replace("Z", "+00:00"))


def compute_plan_digest(plan: TestExecutionPlan) -> str:
    """Compute canonical SHA-256 digest over immutable execution plan properties."""
    material = {
        "plan_id": plan.plan_id,
        "research_run_id": plan.research_run_id,
        "hypothesis_id": plan.hypothesis_id,
        "connection_id": plan.connection_id,
        "target_server_id": plan.target_server_id,
        "is_insecure_fixture": plan.is_insecure_fixture,
        "target_tool_names": list(plan.target_tool_names),
        "attack_template_id": plan.attack_template_id,
        "execution_backend": plan.execution_backend,
        "target_state_type": plan.target_state_type,
        "argument_fixture_digest": plan.argument_fixture_digest,
        "required_permissions": list(plan.required_permissions),
        "test_scope": plan.test_scope,
        "expected_behavior": plan.expected_behavior,
        "expected_mock_side_effect": plan.expected_mock_side_effect,
        "verification_method": plan.verification_method,
        "required_human_approval": plan.required_human_approval,
        "created_at": plan.created_at,
        "expires_at": plan.expires_at,
    }
    if (
        plan.execution_mode_profile != "protected"
        or plan.target_package_version is not None
        or plan.schema_digest != ""
    ):
        material["execution_mode_profile"] = plan.execution_mode_profile
        material["target_package_version"] = plan.target_package_version
        material["schema_digest"] = plan.schema_digest
    if plan.created_by_user_id is not None:
        material["created_by_user_id"] = plan.created_by_user_id
        material["created_by_username"] = plan.created_by_username
    return "sha256:" + hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


def verify_plan_integrity(plan: TestExecutionPlan) -> None:
    expected = compute_plan_digest(plan)
    if not hmac.compare_digest(expected, plan.plan_digest):
        raise PlanValidationError(
            "Execution plan integrity check failed: plan_digest does not match stored plan fields."
        )


def is_expired(expires_at_iso: str, *, now: datetime | None = None) -> bool:
    current = now or utc_now()
    return current >= parse_utc_iso(expires_at_iso)


def mint_approval_secret() -> tuple[str, str]:
    """Generate a single-use random nonce and return (raw_nonce, sha256_hex)."""
    raw_nonce = secrets.token_urlsafe(32)
    digest_hex = hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest()
    return raw_nonce, digest_hex


def hash_approval_nonce(raw_nonce: str) -> str:
    return hashlib.sha256(raw_nonce.encode("utf-8")).hexdigest()


def verify_approval_nonce(raw_nonce: str, record: ApprovalRecord) -> bool:
    actual_sha = hash_approval_nonce(raw_nonce)
    return hmac.compare_digest(actual_sha, record.approval_token_sha256)


def default_expiry_iso(ttl_seconds: int, *, created: datetime | None = None) -> str:
    base = created or utc_now()
    return utc_iso(base + timedelta(seconds=ttl_seconds))


def validate_approval_preconditions(
    *,
    plan: TestExecutionPlan,
    expected_plan_digest: str,
    expected_connection_id: str,
    expected_attack_template_id: str,
) -> None:
    """Verify explicit human confirmation matches exact plan identity and integrity."""
    verify_plan_integrity(plan)

    if plan.status in {
        ExecutionWorkflowStatus.COMPLETED,
        ExecutionWorkflowStatus.RUNNING,
        ExecutionWorkflowStatus.FAILED,
        ExecutionWorkflowStatus.INCONCLUSIVE,
    }:
        raise ApprovalError(
            f"Plan {plan.plan_id} is in terminal/active status {plan.status.value} and cannot be approved again."
        )
    if plan.status == ExecutionWorkflowStatus.APPROVED:
        raise ApprovalError(f"Plan {plan.plan_id} has already been approved.")
    if plan.status == ExecutionWorkflowStatus.REJECTED:
        raise ApprovalError(f"Plan {plan.plan_id} was rejected and cannot be approved.")
    if plan.status == ExecutionWorkflowStatus.EXPIRED or is_expired(plan.expires_at):
        raise PlanExpiredError(f"Execution plan {plan.plan_id} has expired at {plan.expires_at}.")

    if not hmac.compare_digest(expected_plan_digest, plan.plan_digest):
        raise PlanValidationError(
            "Plan digest mismatch: execution plan changed or does not match preview inspected by operator."
        )
    if expected_connection_id != plan.connection_id:
        raise ApprovalError(
            f"Cross-connection approval blocked: expected {plan.connection_id!r}, got {expected_connection_id!r}."
        )
    if expected_attack_template_id.strip().upper() != plan.attack_template_id:
        raise ApprovalError(
            f"Attack template mismatch: expected {plan.attack_template_id!r}, got {expected_attack_template_id!r}."
        )
