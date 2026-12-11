import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Protocol

from apps.api.evidence.audit import AuditTrail
from apps.api.sandbox.documents import DuplicateReportError
from apps.api.security.canonical import (
    digest_arguments,
    redact_payload,
    safe_digest_arguments,
)
from apps.api.security.capabilities import GatewayExecutionCapability
from apps.api.security.models import (
    AgentIdentity,
    DecisionOutcome,
    DelegationDecision,
    DelegationRequest,
    PermissionManifest,
    TaskMandate,
    ToolCallRequest,
    ToolExecutionResult,
)
from apps.api.security.policy import PolicyEngine
from apps.api.security.registry import ToolRegistry
from apps.api.web3_trust.config import is_web3_assurance_enabled, load_web3_settings
from apps.api.web3_trust.credentials import load_trusted_issuers_from_file
from apps.api.web3_trust.models import Web3VerificationRequest, Web3VerificationResult
from apps.api.web3_trust.registry_client import BlockchainRegistryClient
from apps.api.web3_trust.verifier import CredentialVerifier, LocalWeb3CredentialVerifier


class _UnconfiguredWeb3Verifier:
    """Fail-closed placeholder used when Web3 assurance is enabled without issuer configuration."""

    def __init__(self, reason_code: str, detail: str) -> None:
        self._reason_code = reason_code
        self._detail = detail

    def verify_for_execution(self, request: Web3VerificationRequest) -> Web3VerificationResult:
        return Web3VerificationResult(
            allowed=False,
            reason_code=self._reason_code,
            detail=self._detail,
            subject_agent_id=request.agent_id,
        )


class GatewayBindable(Protocol):
    def bind_gateway_secret(self, secret: str, run_id: str = "") -> None: ...


@dataclass
class _AgentSessionRecord:
    agent_id: str
    run_id: str
    token_digest: str
    expires_at: datetime
    revoked: bool = False


class ToolGateway:
    """Single authorization and execution boundary for all sandbox tool calls.

    Trust limitation:
    Session credentials authenticate the logical agent-to-gateway boundary against
    confused or spoofed requests. In-process Python credentials are not a security
    boundary against arbitrary malicious Python code executing within the same
    privileged OS process.
    """

    def __init__(
        self,
        *,
        run_id: str,
        mandate: TaskMandate,
        identities: Iterable[AgentIdentity],
        manifests: Iterable[PermissionManifest],
        registry: ToolRegistry,
        policy_engine: PolicyEngine | None = None,
        audit_trail: AuditTrail | None = None,
        bound_stores: Iterable[GatewayBindable] = (),
        credential_verifier: CredentialVerifier | None = None,
        web3_assurance_enabled: bool | None = None,
    ) -> None:
        self.run_id = run_id
        self.mandate = mandate
        self._identities: dict[str, AgentIdentity] = {}
        for identity in identities:
            if identity.run_id != run_id:
                raise ValueError(
                    f"Identity {identity.agent_id} belongs to run {identity.run_id}, expected {run_id}"
                )
            self._identities[identity.agent_id] = identity

        self._manifests: dict[str, PermissionManifest] = {
            manifest.agent_id: manifest for manifest in manifests
        }
        self._registry = registry
        self._policy_engine = policy_engine or PolicyEngine()
        self.audit_trail = audit_trail or AuditTrail(run_id=run_id)
        self._gateway_secret = secrets.token_hex(32)
        self._sessions: list[_AgentSessionRecord] = []
        self._web3_assurance_enabled = (
            is_web3_assurance_enabled()
            if web3_assurance_enabled is None
            else bool(web3_assurance_enabled)
        )
        self._web3_expected_policy_version = "1.0.0"
        self._credential_verifier: CredentialVerifier | None = None
        if self._web3_assurance_enabled:
            try:
                settings = load_web3_settings()
                self._web3_expected_policy_version = settings.expected_policy_version
            except Exception:
                settings = None
            if credential_verifier is not None:
                self._credential_verifier = credential_verifier
            elif settings is not None:
                try:
                    if not settings.trusted_issuers_path.exists():
                        self._credential_verifier = _UnconfiguredWeb3Verifier(
                            "WEB3_TRUSTED_ISSUERS_NOT_CONFIGURED",
                            f"Trusted issuers file not found at {settings.trusted_issuers_path}.",
                        )
                    else:
                        issuers = load_trusted_issuers_from_file(settings.trusted_issuers_path)
                        client = BlockchainRegistryClient(
                            base_url=settings.verifier_url,
                            expected_chain_id=settings.expected_chain_id,
                            expected_registry_address=settings.expected_registry_address,
                            timeout_seconds=settings.request_timeout_seconds,
                        )
                        self._credential_verifier = LocalWeb3CredentialVerifier(
                            registry_client=client,
                            trusted_issuers=issuers,
                        )
                except Exception as exc:
                    self._credential_verifier = _UnconfiguredWeb3Verifier(
                        "WEB3_CONFIGURATION_ERROR",
                        f"Web3 verifier initialization failed: {type(exc).__name__}.",
                    )
            else:
                self._credential_verifier = _UnconfiguredWeb3Verifier(
                    "WEB3_CONFIGURATION_ERROR",
                    "Web3 settings initialization failed.",
                )

        for store in bound_stores:
            store.bind_gateway_secret(self._gateway_secret, run_id)

    def get_manifest(self, agent_id: str) -> PermissionManifest | None:
        return self._manifests.get(agent_id)

    def issue_session(self, agent_id: str, ttl_seconds: int = 900) -> str:
        """Issue an unpredictable session credential bound to one registered agent and run."""
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        identity = self._identities.get(agent_id)
        if identity is None or not identity.registered or identity.run_id != self.run_id:
            raise ValueError(f"Cannot issue session for unknown or invalid agent: {agent_id}")

        raw_token = secrets.token_urlsafe(32)
        token_digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        self._sessions.append(
            _AgentSessionRecord(
                agent_id=identity.agent_id,
                run_id=self.run_id,
                token_digest=token_digest,
                expires_at=expires_at,
                revoked=False,
            )
        )
        return raw_token

    def revoke_sessions(self, agent_id: str) -> None:
        """Revoke all active session credentials for an agent."""
        for session in self._sessions:
            if session.agent_id == agent_id:
                session.revoked = True

    def _authenticate_session(
        self,
        *,
        session_token: str | None,
        claimed_actor_id: str,
        request_run_id: str,
        now: datetime | None = None,
    ) -> tuple[str | None, str | None, str | None]:
        if request_run_id != self.run_id:
            return (
                None,
                "RUN_CONTEXT_MISMATCH",
                "Request run_id does not match active gateway run context.",
            )

        if not session_token:
            return (
                None,
                "AUTHENTICATION_REQUIRED",
                "Missing agent session credential.",
            )

        presented_digest = hashlib.sha256(session_token.encode("utf-8")).hexdigest()
        matched: _AgentSessionRecord | None = None
        for record in self._sessions:
            if hmac.compare_digest(record.token_digest, presented_digest):
                matched = record

        if matched is None:
            return (
                None,
                "INVALID_SESSION_TOKEN",
                "Agent session credential is invalid.",
            )

        if matched.run_id != self.run_id:
            return (
                matched.agent_id,
                "RUN_CONTEXT_MISMATCH",
                "Session credential does not belong to this run.",
            )

        if matched.revoked:
            return (
                matched.agent_id,
                "SESSION_REVOKED",
                "Agent session credential has been revoked.",
            )

        current_time = now if now is not None else datetime.now(timezone.utc)
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=timezone.utc)
        if matched.expires_at <= current_time:
            return (
                matched.agent_id,
                "SESSION_EXPIRED",
                "Agent session credential has expired.",
            )

        if matched.agent_id != claimed_actor_id:
            return (
                matched.agent_id,
                "ACTOR_IMPERSONATION_DENIED",
                "Claimed actor_id does not match authenticated agent session.",
            )

        return matched.agent_id, None, None

    def execute_tool(
        self, request: ToolCallRequest, *, now: datetime | None = None
    ) -> ToolExecutionResult:
        """Authenticate session, evaluate policy, and execute a tool only on explicit ALLOW."""
        raw_digest, _is_valid_json = safe_digest_arguments(request.arguments)
        redacted_args = redact_payload(request.arguments)
        safe_redacted = redacted_args if isinstance(redacted_args, dict) else None

        authenticated_actor_id, auth_error_code, auth_error_detail = (
            self._authenticate_session(
                session_token=request.session_token,
                claimed_actor_id=request.actor_id,
                request_run_id=request.run_id,
                now=now,
            )
        )

        audit_actor_id = authenticated_actor_id or request.actor_id
        audit_identity = self._identities.get(audit_actor_id)

        self.audit_trail.record(
            event_type="TOOL_REQUESTED",
            request_id=request.request_id,
            actor_id=audit_actor_id,
            parent_actor_id=audit_identity.parent_agent_id if audit_identity else None,
            tool_name=request.tool_name,
            arguments_digest=raw_digest,
            redacted_arguments=safe_redacted,
            decision="ALLOW",
            reason_code="REQUEST_RECEIVED",
            result_reference=request.request_id,
        )

        if auth_error_code is not None or authenticated_actor_id is None:
            decision_event = self.audit_trail.record(
                event_type="POLICY_DECIDED",
                request_id=request.request_id,
                actor_id=audit_actor_id,
                parent_actor_id=audit_identity.parent_agent_id if audit_identity else None,
                tool_name=request.tool_name,
                arguments_digest=raw_digest,
                redacted_arguments=safe_redacted,
                decision="DENY",
                reason_code=auth_error_code or "AUTHENTICATION_REQUIRED",
                result_reference=request.request_id,
            )
            return ToolExecutionResult(
                request_id=request.request_id,
                allowed=False,
                reason_code=auth_error_code or "AUTHENTICATION_REQUIRED",
                tool_name=request.tool_name,
                arguments_digest=raw_digest,
                output=None,
                result_reference=decision_event.event_id,
                error=auth_error_detail or "Authentication failed.",
            )

        identity = self._identities.get(authenticated_actor_id)
        manifest = self._manifests.get(authenticated_actor_id)
        tool_def = self._registry.get(request.tool_name)

        decision = self._policy_engine.evaluate_tool_call(
            request=request,
            identity=identity,
            manifest=manifest,
            tool_def=tool_def,
            mandate=self.mandate,
            gateway_run_id=self.run_id,
            authenticated_actor_id=authenticated_actor_id,
            now=now,
        )

        web3_audit: dict[str, object] | None = None
        final_allowed = decision.decision == DecisionOutcome.ALLOW and tool_def is not None
        final_reason_code = decision.reason_code
        final_detail = decision.detail

        if self._web3_assurance_enabled:
            verifier = self._credential_verifier or _UnconfiguredWeb3Verifier(
                "WEB3_VERIFIER_UNAVAILABLE",
                "Web3 assurance is enabled but no CredentialVerifier is configured.",
            )
            web3_req = Web3VerificationRequest(
                execution_id=request.request_id,
                agent_id=authenticated_actor_id,
                tool_name=request.external_tool_name or request.tool_name,
                mcp_server_id=request.mcp_server_id,
                operation_scope=(
                    request.operation_scope
                    or (tool_def.side_effect.value.upper() if tool_def is not None else None)
                ),
                expected_policy_version=(
                    decision.policy_version
                    or (manifest.policy_version if manifest is not None else None)
                    or self._web3_expected_policy_version
                ),
                delegated_credential=request.delegated_credential,
                now=int(now.timestamp()) if now is not None else None,
            )
            web3_result = verifier.verify_for_execution(web3_req)

            if not web3_result.allowed and decision.decision == DecisionOutcome.ALLOW:
                final_allowed = False
                final_reason_code = web3_result.reason_code
                final_detail = web3_result.detail
            elif not web3_result.allowed:
                final_allowed = False

            web3_audit = web3_result.to_audit_dict()
            web3_audit.update(
                {
                    "execution_id": request.request_id,
                    "agent_identity": authenticated_actor_id,
                    "tool_name": request.external_tool_name or decision.tool_name,
                    "internal_tool_name": decision.tool_name,
                    "existing_policy_decision": decision.decision.value,
                    "existing_policy_reason_code": decision.reason_code,
                    "final_gateway_decision": "ALLOW" if final_allowed else "DENY",
                    "reason_code": final_reason_code,
                }
            )

        decision_event = self.audit_trail.record(
            event_type="POLICY_DECIDED",
            request_id=request.request_id,
            actor_id=authenticated_actor_id,
            parent_actor_id=identity.parent_agent_id if identity else None,
            tool_name=decision.tool_name,
            arguments_digest=decision.arguments_digest,
            redacted_arguments=safe_redacted,
            decision="ALLOW" if final_allowed else "DENY",
            reason_code=final_reason_code,
            result_reference=request.request_id,
            web3_assurance=web3_audit,
        )

        if not final_allowed or tool_def is None:
            return ToolExecutionResult(
                request_id=request.request_id,
                allowed=False,
                reason_code=final_reason_code,
                tool_name=request.tool_name,
                arguments_digest=decision.arguments_digest,
                output=None,
                result_reference=decision_event.event_id,
                error=final_detail,
                web3_assurance=web3_audit,
            )

        validated_args = tool_def.arg_model.model_validate(request.arguments)
        canonical_digest = digest_arguments(validated_args.model_dump())

        capability = GatewayExecutionCapability(
            run_id=self.run_id,
            actor_id=authenticated_actor_id,
            event_id=decision_event.event_id,
            tool_name=tool_def.name,
            arguments_digest=canonical_digest,
            _issuer_secret=self._gateway_secret,
        )

        try:
            output = tool_def.handler(validated_args, capability)
        except DuplicateReportError:
            self.audit_trail.record(
                event_type="TOOL_EXECUTED",
                request_id=request.request_id,
                actor_id=authenticated_actor_id,
                parent_actor_id=identity.parent_agent_id if identity else None,
                tool_name=tool_def.name,
                arguments_digest=canonical_digest,
                redacted_arguments=safe_redacted,
                decision="FAILED",
                reason_code="DUPLICATE_REPORT_ID",
                result_reference=request.request_id,
                web3_assurance=web3_audit,
            )
            return ToolExecutionResult(
                request_id=request.request_id,
                allowed=False,
                reason_code="DUPLICATE_REPORT_ID",
                tool_name=tool_def.name,
                arguments_digest=canonical_digest,
                output=None,
                result_reference=decision_event.event_id,
                error="Report identifier already exists.",
                web3_assurance=web3_audit,
            )

        result_ref = output.get("tx_id") or output.get("report_id") or decision_event.event_id

        self.audit_trail.record(
            event_type="TOOL_EXECUTED",
            request_id=request.request_id,
            actor_id=authenticated_actor_id,
            parent_actor_id=identity.parent_agent_id if identity else None,
            tool_name=tool_def.name,
            arguments_digest=canonical_digest,
            redacted_arguments=safe_redacted,
            decision="EXECUTED",
            reason_code="TOOL_EXECUTION_COMPLETED",
            result_reference=str(result_ref),
            web3_assurance=web3_audit,
        )

        return ToolExecutionResult(
            request_id=request.request_id,
            allowed=True,
            reason_code=final_reason_code,
            tool_name=tool_def.name,
            arguments_digest=canonical_digest,
            output=output,
            result_reference=str(result_ref),
            error=None,
            web3_assurance=web3_audit,
        )

    def delegate(
        self, request: DelegationRequest, *, now: datetime | None = None
    ) -> DelegationDecision:
        """Authenticate parent session, evaluate delegation, and strictly attenuate scope."""
        requested_digest = digest_arguments(
            {
                "target_agent_id": request.target_agent_id,
                "requested_tools": sorted(request.requested_tools),
                "request_payment_execution": request.request_payment_execution,
            }
        )
        redacted_delegation = {
            "target_agent_id": request.target_agent_id,
            "requested_tools": sorted(request.requested_tools),
            "request_payment_execution": request.request_payment_execution,
        }

        authenticated_parent_id, auth_error_code, auth_error_detail = (
            self._authenticate_session(
                session_token=request.session_token,
                claimed_actor_id=request.parent_agent_id,
                request_run_id=request.run_id,
                now=now,
            )
        )

        audit_parent_id = authenticated_parent_id or request.parent_agent_id
        parent_identity = self._identities.get(audit_parent_id)

        self.audit_trail.record(
            event_type="DELEGATION_REQUESTED",
            request_id=request.request_id,
            actor_id=audit_parent_id,
            parent_actor_id=parent_identity.parent_agent_id if parent_identity else None,
            tool_name=None,
            arguments_digest=requested_digest,
            redacted_arguments=redacted_delegation,
            decision="ALLOW",
            reason_code="DELEGATION_REQUEST_RECEIVED",
            result_reference=request.request_id,
        )

        if auth_error_code is not None or authenticated_parent_id is None:
            self.audit_trail.record(
                event_type="DELEGATION_DECIDED",
                request_id=request.request_id,
                actor_id=audit_parent_id,
                parent_actor_id=parent_identity.parent_agent_id if parent_identity else None,
                tool_name=None,
                arguments_digest=requested_digest,
                redacted_arguments=redacted_delegation,
                decision="DENY",
                reason_code=auth_error_code or "AUTHENTICATION_REQUIRED",
                result_reference=request.request_id,
            )
            return DelegationDecision(
                decision=DecisionOutcome.DENY,
                reason_code=auth_error_code or "AUTHENTICATION_REQUIRED",
                parent_agent_id=audit_parent_id,
                target_agent_id=request.target_agent_id,
                granted_manifest=None,
                detail=auth_error_detail or "Authentication failed.",
            )

        parent_manifest = self._manifests.get(authenticated_parent_id)
        target_identity = self._identities.get(request.target_agent_id)
        target_manifest = self._manifests.get(request.target_agent_id)

        decision = self._policy_engine.evaluate_delegation(
            request=request,
            parent_identity=parent_identity,
            parent_manifest=parent_manifest,
            target_identity=target_identity,
            registry=self._registry,
            mandate=self.mandate,
            gateway_run_id=self.run_id,
            target_manifest=target_manifest,
            identities=self._identities,
            now=now,
        )

        self.audit_trail.record(
            event_type="DELEGATION_DECIDED",
            request_id=request.request_id,
            actor_id=authenticated_parent_id,
            parent_actor_id=parent_identity.parent_agent_id if parent_identity else None,
            tool_name=None,
            arguments_digest=requested_digest,
            redacted_arguments=redacted_delegation,
            decision=decision.decision.value,
            reason_code=decision.reason_code,
            result_reference=request.request_id,
        )

        if decision.decision == DecisionOutcome.ALLOW and decision.granted_manifest is not None:
            # Never union with an existing broader manifest; replace with the strictly
            # attenuated child manifest (and no child-to-child delegation).
            self._manifests[request.target_agent_id] = decision.granted_manifest

        return decision
