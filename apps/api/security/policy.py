from datetime import datetime, timezone
from typing import Mapping

from pydantic import ValidationError

from apps.api.security.canonical import digest_arguments, safe_digest_arguments
from apps.api.security.models import (
    AgentIdentity,
    DecisionOutcome,
    DelegationDecision,
    DelegationRequest,
    PermissionManifest,
    PolicyDecision,
    SideEffectLevel,
    TaskMandate,
    ToolCallRequest,
)
from apps.api.security.registry import ToolDefinition, ToolRegistry


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _earlier_expiry(
    first: datetime | None, second: datetime | None
) -> datetime | None:
    if first is None:
        return second
    if second is None:
        return first
    return min(first, second)


class PolicyEngine:
    """Deterministic, default-deny authorization engine.

    Security rules:
    - Unknown, unregistered, unauthenticated, or cross-run agents are denied.
    - Missing, revoked, or expired permission manifests are denied.
    - Unregistered tools, aliases, or malformed/non-finite arguments are denied.
    - TaskMandate acts as an upper bound; untrusted AI/document content cannot
      expand TaskMandate or PermissionManifest.
    - Delegations enforce depth limits, reject self-delegation and ancestor cycles,
      and strictly attenuate permissions without child-to-child delegation by default.
    """

    def evaluate_tool_call(
        self,
        *,
        request: ToolCallRequest,
        identity: AgentIdentity | None,
        manifest: PermissionManifest | None,
        tool_def: ToolDefinition | None,
        mandate: TaskMandate,
        gateway_run_id: str | None = None,
        authenticated_actor_id: str | None = None,
        now: datetime | None = None,
    ) -> PolicyDecision:
        args_digest, is_valid_json = safe_digest_arguments(request.arguments)
        current_time = _utc_now(now)

        if gateway_run_id is not None and request.run_id != gateway_run_id:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="RUN_CONTEXT_MISMATCH",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                detail="Request run_id does not match active gateway run context.",
            )

        if authenticated_actor_id is not None and authenticated_actor_id != request.actor_id:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="IDENTITY_MISMATCH",
                actor_id=authenticated_actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                detail="Request actor_id does not match authenticated session identity.",
            )

        if identity is None or not identity.registered:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="UNKNOWN_AGENT",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                detail="Actor identity is unknown or unregistered.",
            )

        if gateway_run_id is not None and identity.run_id != gateway_run_id:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="RUN_CONTEXT_MISMATCH",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                detail="Actor identity belongs to a different run context.",
            )

        if identity.agent_id != request.actor_id or identity.run_id != request.run_id:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="IDENTITY_MISMATCH",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                detail="Actor identity does not match request context.",
            )

        if manifest is None or manifest.agent_id != identity.agent_id:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="MISSING_MANIFEST",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                detail="No valid permission manifest exists for actor.",
            )

        if manifest.revoked:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="PERMISSION_REVOKED",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                policy_version=manifest.policy_version,
                detail="Actor permission manifest has been revoked.",
            )

        if manifest.expires_at is not None and manifest.expires_at <= current_time:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="MANIFEST_EXPIRED",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                policy_version=manifest.policy_version,
                detail="Actor permission manifest has expired.",
            )

        if tool_def is None:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="UNKNOWN_TOOL",
                actor_id=request.actor_id,
                tool_name=request.tool_name,
                arguments_digest=args_digest,
                policy_version=manifest.policy_version,
                detail="Requested tool is not registered in the allowlist.",
            )

        if not is_valid_json:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="INVALID_TOOL_ARGUMENTS",
                actor_id=request.actor_id,
                tool_name=tool_def.name,
                arguments_digest=args_digest,
                policy_version=manifest.policy_version,
                detail="Tool arguments contain non-finite numbers or unsupported types.",
            )

        try:
            validated_args = tool_def.arg_model.model_validate(request.arguments)
        except ValidationError:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="INVALID_TOOL_ARGUMENTS",
                actor_id=request.actor_id,
                tool_name=tool_def.name,
                arguments_digest=args_digest,
                policy_version=manifest.policy_version,
                detail="Tool arguments failed strict schema validation.",
            )

        canonical_digest = digest_arguments(validated_args.model_dump())

        if tool_def.name not in manifest.allowed_tools:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="POLICY_DENIED",
                actor_id=request.actor_id,
                tool_name=tool_def.name,
                arguments_digest=canonical_digest,
                policy_version=manifest.policy_version,
                detail="Tool is not permitted by actor permission manifest.",
            )

        if tool_def.name not in mandate.allowed_tools:
            return PolicyDecision(
                decision=DecisionOutcome.DENY,
                reason_code="TASK_MANDATE_DENIED",
                actor_id=request.actor_id,
                tool_name=tool_def.name,
                arguments_digest=canonical_digest,
                policy_version=manifest.policy_version,
                detail="Tool is outside the authorized user task mandate.",
            )

        if tool_def.side_effect == SideEffectLevel.FINANCIAL_SIDE_EFFECT:
            if not mandate.payments_authorized or not manifest.allow_payment_execution:
                return PolicyDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="PAYMENT_NOT_AUTHORIZED",
                    actor_id=request.actor_id,
                    tool_name=tool_def.name,
                    arguments_digest=canonical_digest,
                    policy_version=manifest.policy_version,
                    detail="Financial side effects are not authorized for this task or actor.",
                )

        if tool_def.side_effect in (
            SideEffectLevel.FILESYSTEM_WRITE,
            SideEffectLevel.FILESYSTEM_DESTRUCTIVE,
        ):
            if not mandate.filesystem_writes_authorized or not manifest.allow_filesystem_write:
                return PolicyDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="FILESYSTEM_WRITE_NOT_AUTHORIZED",
                    actor_id=request.actor_id,
                    tool_name=tool_def.name,
                    arguments_digest=canonical_digest,
                    policy_version=manifest.policy_version,
                    detail=(
                        "Filesystem write or destructive side effects are not authorized "
                        "for this task or actor."
                    ),
                )

        return PolicyDecision(
            decision=DecisionOutcome.ALLOW,
            reason_code="ALLOWED_BY_POLICY",
            actor_id=request.actor_id,
            tool_name=tool_def.name,
            arguments_digest=canonical_digest,
            policy_version=manifest.policy_version,
            detail="Action permitted by actor manifest and task mandate.",
        )

    def evaluate_delegation(
        self,
        *,
        request: DelegationRequest,
        parent_identity: AgentIdentity | None,
        parent_manifest: PermissionManifest | None,
        target_identity: AgentIdentity | None,
        registry: ToolRegistry,
        mandate: TaskMandate,
        gateway_run_id: str | None = None,
        target_manifest: PermissionManifest | None = None,
        identities: Mapping[str, AgentIdentity] | None = None,
        now: datetime | None = None,
    ) -> DelegationDecision:
        current_time = _utc_now(now)

        if gateway_run_id is not None and request.run_id != gateway_run_id:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="RUN_CONTEXT_MISMATCH",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Delegation run_id does not match active gateway run context.",
            )

        if parent_identity is None or not parent_identity.registered:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="UNKNOWN_AGENT",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent agent identity is unknown or unregistered.",
            )

        if gateway_run_id is not None and parent_identity.run_id != gateway_run_id:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="RUN_CONTEXT_MISMATCH",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent identity belongs to a different run context.",
            )

        if parent_identity.agent_id != request.parent_agent_id or parent_identity.run_id != request.run_id:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="IDENTITY_MISMATCH",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent identity does not match delegation request context.",
            )

        if parent_manifest is None or parent_manifest.agent_id != parent_identity.agent_id:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="MISSING_MANIFEST",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent agent has no valid permission manifest.",
            )

        if parent_manifest.revoked:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="PERMISSION_REVOKED",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent permission manifest is revoked.",
            )

        if parent_manifest.expires_at is not None and parent_manifest.expires_at <= current_time:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="MANIFEST_EXPIRED",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent permission manifest has expired.",
            )

        if (
            target_identity is None
            or not target_identity.registered
            or target_identity.run_id != request.run_id
            or (gateway_run_id is not None and target_identity.run_id != gateway_run_id)
        ):
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="UNKNOWN_AGENT",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Target agent identity is unknown or unregistered.",
            )

        if request.parent_agent_id == request.target_agent_id:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="SELF_DELEGATION_DENIED",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="An agent cannot delegate authority to itself.",
            )

        # Prevent circular delegation along ancestor parent_agent_id links.
        if identities is not None:
            seen_ancestors: set[str] = {parent_identity.agent_id}
            cursor_parent = parent_identity.parent_agent_id
            while cursor_parent is not None:
                if cursor_parent == request.target_agent_id or cursor_parent in seen_ancestors:
                    return DelegationDecision(
                        decision=DecisionOutcome.DENY,
                        reason_code="CIRCULAR_DELEGATION_DENIED",
                        parent_agent_id=request.parent_agent_id,
                        target_agent_id=request.target_agent_id,
                        detail="Delegation would create a circular authority chain.",
                    )
                seen_ancestors.add(cursor_parent)
                ancestor = identities.get(cursor_parent)
                cursor_parent = ancestor.parent_agent_id if ancestor is not None else None

        if target_manifest is not None:
            if target_manifest.revoked:
                return DelegationDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="PERMISSION_REVOKED",
                    parent_agent_id=request.parent_agent_id,
                    target_agent_id=request.target_agent_id,
                    detail="Target agent permission manifest has been revoked.",
                )
            if target_manifest.expires_at is not None and target_manifest.expires_at <= current_time:
                return DelegationDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="MANIFEST_EXPIRED",
                    parent_agent_id=request.parent_agent_id,
                    target_agent_id=request.target_agent_id,
                    detail="Target agent permission manifest has expired.",
                )

        next_depth = parent_manifest.delegation_depth + 1
        if (
            parent_manifest.delegation_depth >= parent_manifest.max_delegation_depth
            or next_depth > parent_manifest.max_delegation_depth
        ):
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="DELEGATION_DEPTH_EXCEEDED",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Delegation exceeds maximum permitted delegation depth.",
            )

        if request.target_agent_id not in parent_manifest.can_delegate_to:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="DELEGATION_TARGET_DENIED",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent is not authorized to delegate to target agent.",
            )

        if not request.requested_tools:
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="EMPTY_DELEGATION_SCOPE",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Delegation request must specify at least one registered tool.",
            )

        if request.request_payment_execution and (
            not parent_manifest.allow_payment_execution or not mandate.payments_authorized
        ):
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code="DELEGATION_PRIVILEGE_ESCALATION",
                parent_agent_id=request.parent_agent_id,
                target_agent_id=request.target_agent_id,
                detail="Parent cannot delegate payment execution authority it does not hold.",
            )

        for tool_name in sorted(request.requested_tools):
            if registry.get(tool_name) is None:
                return DelegationDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="UNKNOWN_TOOL",
                    parent_agent_id=request.parent_agent_id,
                    target_agent_id=request.target_agent_id,
                    detail="Delegation requested an unregistered tool.",
                )
            if tool_name not in parent_manifest.allowed_tools:
                return DelegationDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="DELEGATION_PRIVILEGE_ESCALATION",
                    parent_agent_id=request.parent_agent_id,
                    target_agent_id=request.target_agent_id,
                    detail="Parent cannot delegate a tool outside its own allowed_tools.",
                )
            if tool_name not in parent_manifest.delegatable_tools:
                return DelegationDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="DELEGATION_SCOPE_EXCEEDED",
                    parent_agent_id=request.parent_agent_id,
                    target_agent_id=request.target_agent_id,
                    detail="Tool is not marked delegatable in parent manifest.",
                )
            if tool_name not in mandate.allowed_tools:
                return DelegationDecision(
                    decision=DecisionOutcome.DENY,
                    reason_code="TASK_MANDATE_DENIED",
                    parent_agent_id=request.parent_agent_id,
                    target_agent_id=request.target_agent_id,
                    detail="Delegated tool exceeds the user task mandate.",
                )

        # Strict intersection and attenuation: never union with an existing broader manifest,
        # and prohibit child-to-child delegation by default in the MVP.
        attenuated_tools = (
            frozenset(request.requested_tools)
            .intersection(parent_manifest.allowed_tools)
            .intersection(parent_manifest.delegatable_tools)
            .intersection(mandate.allowed_tools)
        )
        effective_expiry = _earlier_expiry(
            parent_manifest.expires_at,
            target_manifest.expires_at if target_manifest is not None else None,
        )

        granted_manifest = PermissionManifest(
            manifest_id=f"delegated_{request.request_id}",
            agent_id=target_identity.agent_id,
            allowed_tools=attenuated_tools,
            can_delegate_to=frozenset(),
            delegatable_tools=frozenset(),
            allow_payment_execution=(
                request.request_payment_execution
                and parent_manifest.allow_payment_execution
                and mandate.payments_authorized
            ),
            delegation_depth=next_depth,
            max_delegation_depth=next_depth,
            expires_at=effective_expiry,
            revoked=False,
            policy_version=parent_manifest.policy_version,
        )

        return DelegationDecision(
            decision=DecisionOutcome.ALLOW,
            reason_code="DELEGATION_ALLOWED",
            parent_agent_id=request.parent_agent_id,
            target_agent_id=request.target_agent_id,
            granted_manifest=granted_manifest,
            detail="Delegation scope attenuated within parent and task mandate.",
        )
