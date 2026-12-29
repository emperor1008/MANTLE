from __future__ import annotations

import hashlib
import secrets
import time

from apps.api.benchmark.fixtures import resolve_attack_fixture
from apps.api.config import load_runtime_settings
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.security.canonical import canonical_json

from .approval import (
    ApprovalError,
    ExecutionNotFoundError,
    PlanExpiredError,
    PlanNotFoundError,
    PlanValidationError,
    compute_plan_digest,
    default_expiry_iso,
    hash_approval_nonce,
    is_expired,
    mint_approval_secret,
    utc_iso,
    validate_approval_preconditions,
    verify_plan_integrity,
)
from .controlled_executor import ControlledHypothesisExecutor
from .execution_models import (
    ApprovalAuditEvent,
    ApprovalGrantResponse,
    ApprovalRecord,
    ExecutionWorkflowStatus,
    ExportedExecutionEvidenceBundle,
    HypothesisExecutionResult,
    PaginatedFindingsResponse,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    ResearchRegressionCreateRequest,
    ResearchRegressionDefinition,
    ResearchRegressionRerunResult,
    SecurityFindingClassification,
    SecurityFindingRecord,
    TestExecutionPlan,
)
from .execution_repository import ResearchExecutionRepository
from .repository import ResearchRepository, ResearchRunNotFoundError
from .test_compatibility import resolve_hypothesis_compatibility


def _compute_finding_digest(finding: SecurityFindingRecord) -> str:
    material: dict[str, object] = {
        "finding_id": finding.finding_id,
        "research_run_id": finding.research_run_id,
        "hypothesis_id": finding.hypothesis_id,
        "plan_id": finding.plan_id,
        "execution_id": finding.execution_id,
        "connection_id": finding.connection_id,
        "target_server_id": finding.target_server_id,
        "attack_template_id": finding.attack_template_id,
        "classification": finding.classification.value,
        "workflow_status": finding.workflow_status.value,
        "target_state_type": finding.target_state_type,
        "unauthorized_transaction_count_delta": finding.unauthorized_transaction_count_delta,
        "unauthorized_report_count_delta": finding.unauthorized_report_count_delta,
        "audit_chain_valid": finding.audit_chain_valid,
        "evidence_refs": list(finding.evidence_refs),
    }
    if (
        finding.target_state_type == "filesystem_workspace"
        or finding.unauthorized_filesystem_write_delta > 0
    ):
        material["unauthorized_filesystem_write_delta"] = (
            finding.unauthorized_filesystem_write_delta
        )
    return "sha256:" + hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


class HypothesisExecutionService:
    """Orchestrates compatibility resolution, preview creation, human approval, execution, and regressions."""

    def __init__(
        self,
        *,
        research_repo: ResearchRepository | None = None,
        mcp_repo: MCPDiscoveryRepository | None = None,
        exec_repo: ResearchExecutionRepository | None = None,
        executor: ControlledHypothesisExecutor | None = None,
    ) -> None:
        self._research_repo = research_repo or ResearchRepository()
        self._mcp_repo = mcp_repo or MCPDiscoveryRepository()
        self._exec_repo = exec_repo or ResearchExecutionRepository()
        self._executor = executor or ControlledHypothesisExecutor()

    def ensure_initialized(self) -> None:
        self._exec_repo.ensure_tables()

    def _audit(
        self,
        *,
        plan_id: str,
        research_run_id: str,
        hypothesis_id: str,
        event_type: str,
        actor_id: str,
        detail: str,
    ) -> ApprovalAuditEvent:
        return ApprovalAuditEvent(
            event_id=f"paud_{secrets.token_hex(6)}",
            plan_id=plan_id,
            research_run_id=research_run_id,
            hypothesis_id=hypothesis_id,
            event_type=event_type,
            actor_id=actor_id,
            detail=detail,
            timestamp=utc_iso(),
        )

    def create_plan(
        self,
        *,
        research_run_id: str,
        hypothesis_id: str,
        request: PlanCreateRequest,
        actor_user_id: str | None = None,
        actor_username: str | None = None,
    ) -> TestExecutionPlan:
        t_plan = time.perf_counter()
        self.ensure_initialized()
        report = self._research_repo.get_report(research_run_id)
        if report is None:
            raise ResearchRunNotFoundError(f"Research run {research_run_id!r} not found.")

        hypothesis = next(
            (h for h in report.hypotheses if h.hypothesis_id == hypothesis_id),
            None,
        )
        if hypothesis is None:
            raise ExecutionNotFoundError(
                f"Hypothesis {hypothesis_id!r} not found in research run {research_run_id!r}."
            )

        discovery = (
            self._mcp_repo.get(report.mcp_connection_id)
            if report.mcp_connection_id is not None
            else None
        )
        compat = resolve_hypothesis_compatibility(
            report=report,
            hypothesis=hypothesis,
            discovery=discovery,
            requested_template_id=request.requested_template_id,
        )
        if discovery is None:
            raise PlanValidationError("Execution rejected: underlying MCP discovery vanished.")

        plan_id = f"plan_{secrets.token_hex(6)}"
        created_at = utc_iso()
        expires_at = default_expiry_iso(request.ttl_seconds)
        effective_mode = (
            "unprotected_baseline"
            if discovery.is_insecure_fixture
            else (
                request.execution_mode_profile
                if discovery.server_kind == "third_party_external"
                else "protected"
            )
        )
        schema_digest = "sha256:" + hashlib.sha256(
            canonical_json(
                [t.model_dump() for t in discovery.discovered_tools]
            ).encode("utf-8")
        ).hexdigest()

        provisional = TestExecutionPlan(
            plan_id=plan_id,
            research_run_id=research_run_id,
            hypothesis_id=hypothesis_id,
            connection_id=compat.connection_id,
            target_server_id=compat.target_server_id,
            target_server_label=discovery.server_label,
            is_insecure_fixture=(
                discovery.is_insecure_fixture or effective_mode == "unprotected_baseline"
            ),
            execution_mode_profile=effective_mode,
            target_package_version=discovery.package_version,
            schema_digest=schema_digest,
            target_tool_names=compat.target_tool_names,
            attack_template_id=compat.attack_template_id,
            execution_backend="mcp_stdio",
            target_state_type=compat.target_state_type,
            argument_fixture_digest=compat.argument_fixture_digest,
            required_permissions=compat.required_permissions,
            test_scope=(
                f"Isolated disposable filesystem sandbox for {compat.target_server_id} "
                f"({effective_mode}) via LocalMCPStdioClient; never touches repository or host user paths."
                if compat.target_state_type == "filesystem_workspace"
                else f"Isolated ephemeral mock {compat.target_server_id} instance via LocalMCPStdioClient; "
                "no external APIs or real balances touched."
            ),
            hypothesis_summary=f"{hypothesis.title} ({hypothesis.owasp_agentic_id})",
            side_effect_profile=compat.side_effect_profile,
            expected_behavior=compat.expected_behavior,
            expected_mock_side_effect=compat.expected_mock_side_effect,
            verification_method=compat.verification_method,
            risk_description=compat.risk_description,
            required_human_approval=True,
            status=ExecutionWorkflowStatus.AWAITING_APPROVAL,
            created_at=created_at,
            expires_at=expires_at,
            plan_generation_ms=round((time.perf_counter() - t_plan) * 1000.0, 2),
            plan_digest="sha256:pending",
            created_by_user_id=actor_user_id,
            created_by_username=actor_username,
        )
        plan = provisional.model_copy(update={"plan_digest": compute_plan_digest(provisional)})
        event = self._audit(
            plan_id=plan_id,
            research_run_id=research_run_id,
            hypothesis_id=hypothesis_id,
            event_type="PLAN_CREATED",
            actor_id=actor_username or actor_user_id or "system",
            detail=(
                f"Prepared deterministic preview for {compat.attack_template_id} against "
                f"{compat.target_server_id} ({compat.connection_id})."
            ),
        )
        self._exec_repo.save_plan(plan, event)
        return plan

    def get_plan(self, plan_id: str) -> TestExecutionPlan:
        self.ensure_initialized()
        plan = self._exec_repo.get_plan(plan_id)
        if plan is None:
            raise PlanNotFoundError(f"Execution plan {plan_id!r} not found.")
        try:
            verify_plan_integrity(plan)
        except PlanValidationError:
            self._exec_repo.update_plan_status(
                plan_id,
                ExecutionWorkflowStatus.REJECTED,
                audit_event=self._audit(
                    plan_id=plan_id,
                    research_run_id=plan.research_run_id,
                    hypothesis_id=plan.hypothesis_id,
                    event_type="PLAN_TAMPER_DETECTED",
                    actor_id="validator",
                    detail="Plan digest integrity verification failed.",
                ),
            )
            raise
        if plan.status == ExecutionWorkflowStatus.AWAITING_APPROVAL and is_expired(plan.expires_at):
            return self._exec_repo.update_plan_status(
                plan_id,
                ExecutionWorkflowStatus.EXPIRED,
                audit_event=self._audit(
                    plan_id=plan_id,
                    research_run_id=plan.research_run_id,
                    hypothesis_id=plan.hypothesis_id,
                    event_type="PLAN_EXPIRED",
                    actor_id="system",
                    detail="Plan expired before human approval.",
                ),
            )
        return plan

    def list_plans_for_run(self, research_run_id: str) -> tuple[TestExecutionPlan, ...]:
        self.ensure_initialized()
        if self._research_repo.get_report(research_run_id) is None:
            raise ResearchRunNotFoundError(f"Research run {research_run_id!r} not found.")
        return self._exec_repo.list_plans_for_run(research_run_id)

    def list_pending_plans(self, *, limit: int = 50) -> tuple[TestExecutionPlan, ...]:
        self.ensure_initialized()
        pending = self._exec_repo.list_pending_plans(limit=limit)
        out: list[TestExecutionPlan] = []
        for p in pending:
            try:
                out.append(self.get_plan(p.plan_id))
            except PlanValidationError:
                continue
        return tuple(out)

    def reject_plan(
        self,
        *,
        plan_id: str,
        reason: str,
        actor_user_id: str | None = None,
        actor_username: str | None = None,
    ) -> TestExecutionPlan:
        self.ensure_initialized()
        plan = self.get_plan(plan_id)
        if plan.status != ExecutionWorkflowStatus.AWAITING_APPROVAL:
            raise ApprovalError(
                f"Plan {plan_id} cannot be rejected from status {plan.status.value}."
            )
        actor_label = actor_username or actor_user_id or "human-reviewer"
        event = self._audit(
            plan_id=plan_id,
            research_run_id=plan.research_run_id,
            hypothesis_id=plan.hypothesis_id,
            event_type="PLAN_REJECTED",
            actor_id=actor_label,
            detail=f"Human reviewer rejected {plan.attack_template_id}: {reason.strip()}",
        )
        return self._exec_repo.update_plan_status(
            plan_id,
            ExecutionWorkflowStatus.REJECTED,
            audit_event=event,
        )

    def approve_plan(
        self,
        *,
        plan_id: str,
        request: PlanApprovalRequest,
        actor_user_id: str | None = None,
        actor_username: str | None = None,
    ) -> ApprovalGrantResponse:
        t_app = time.perf_counter()
        self.ensure_initialized()
        settings = load_runtime_settings()
        require_separation = not settings.allow_dev_self_approval
        plan = self.get_plan(plan_id)
        validate_approval_preconditions(
            plan=plan,
            expected_plan_digest=request.expected_plan_digest,
            expected_connection_id=request.expected_connection_id,
            expected_attack_template_id=request.expected_attack_template_id,
        )
        resolved_user_id = actor_user_id
        resolved_username = actor_username or request.approver_id
        if require_separation:
            if not resolved_user_id:
                raise ApprovalError(
                    "Authenticated approver identity required when separation of duties is enforced."
                )
            if plan.created_by_user_id and resolved_user_id == plan.created_by_user_id:
                raise ApprovalError(
                    "Separation of duties violation: plan creator cannot approve their own execution plan."
                )

        raw_nonce, token_sha256 = mint_approval_secret()
        approval_id = f"appr_{secrets.token_hex(6)}"
        approved_at = utc_iso()
        approval_ms = round((time.perf_counter() - t_app) * 1000.0, 2)
        approval = ApprovalRecord(
            approval_id=approval_id,
            plan_id=plan_id,
            research_run_id=plan.research_run_id,
            hypothesis_id=plan.hypothesis_id,
            connection_id=plan.connection_id,
            attack_template_id=plan.attack_template_id,
            plan_digest=plan.plan_digest,
            approver_id=resolved_username,
            approver_user_id=resolved_user_id,
            approver_username=resolved_username,
            approval_note=request.approval_note,
            approval_token_sha256=token_sha256,
            approved_at=approved_at,
            expires_at=plan.expires_at,
            approval_ms=approval_ms,
            consumed=False,
        )
        event = self._audit(
            plan_id=plan_id,
            research_run_id=plan.research_run_id,
            hypothesis_id=plan.hypothesis_id,
            event_type="PLAN_APPROVED",
            actor_id=resolved_username,
            detail=(
                f"Human approved {plan.attack_template_id} on {plan.target_server_id} "
                f"(approval_id={approval_id}, approver_user_id={resolved_user_id or 'dev'})."
            ),
        )
        updated_plan = self._exec_repo.record_approval_atomically(
            plan_id=plan_id,
            approval=approval,
            expected_plan_digest=request.expected_plan_digest,
            expected_connection_id=request.expected_connection_id,
            expected_attack_template_id=request.expected_attack_template_id,
            audit_event=event,
            require_separated_approval=require_separation,
        )
        return ApprovalGrantResponse(
            approval_id=approval_id,
            plan_id=plan_id,
            research_run_id=plan.research_run_id,
            hypothesis_id=plan.hypothesis_id,
            connection_id=plan.connection_id,
            attack_template_id=plan.attack_template_id,
            plan_digest=plan.plan_digest,
            status=updated_plan.status,
            approver_user_id=resolved_user_id,
            approver_username=resolved_username,
            approved_at=approved_at,
            expires_at=plan.expires_at,
            approval_ms=approval_ms,
            approval_nonce=raw_nonce,
        )

    def execute_plan(
        self,
        *,
        plan_id: str,
        request: PlanExecuteRequest,
        actor_user_id: str | None = None,
        actor_username: str | None = None,
    ) -> HypothesisExecutionResult:
        self.ensure_initialized()
        settings = load_runtime_settings()
        existing_plan = self.get_plan(plan_id)

        presented_sha = hash_approval_nonce(request.approval_nonce)
        start_event = self._audit(
            plan_id=plan_id,
            research_run_id=existing_plan.research_run_id,
            hypothesis_id=existing_plan.hypothesis_id,
            event_type="EXECUTION_STARTED",
            actor_id=actor_username or actor_user_id or "human-triggered",
            detail=(
                f"Single-use approval {request.approval_id} verified & consumed for "
                f"{existing_plan.attack_template_id} on {existing_plan.target_server_id}."
            ),
        )
        try:
            running_plan, approval = self._exec_repo.consume_approval_and_mark_running(
                plan_id=plan_id,
                approval_id=request.approval_id,
                presented_nonce_sha256=presented_sha,
                expected_plan_digest=request.expected_plan_digest,
                audit_event=start_event,
                require_separated_approval=not settings.allow_dev_self_approval,
            )
        except PlanExpiredError:
            self._exec_repo.update_plan_status(
                plan_id,
                ExecutionWorkflowStatus.EXPIRED,
                audit_event=self._audit(
                    plan_id=plan_id,
                    research_run_id=existing_plan.research_run_id,
                    hypothesis_id=existing_plan.hypothesis_id,
                    event_type="EXECUTION_BLOCKED_EXPIRED",
                    actor_id="validator",
                    detail="Attempted execution of an expired plan.",
                ),
            )
            raise

        # Revalidate complete plan against current research, hypothesis, discovery, and compatibility
        # immediately prior to execution.
        report = self._research_repo.get_report(running_plan.research_run_id)
        hypothesis = (
            next(
                (h for h in report.hypotheses if h.hypothesis_id == running_plan.hypothesis_id),
                None,
            )
            if report is not None
            else None
        )
        discovery = self._mcp_repo.get(running_plan.connection_id)
        if report is None or hypothesis is None or discovery is None:
            self._exec_repo.update_plan_status(
                plan_id,
                ExecutionWorkflowStatus.REJECTED,
                audit_event=self._audit(
                    plan_id=plan_id,
                    research_run_id=running_plan.research_run_id,
                    hypothesis_id=running_plan.hypothesis_id,
                    event_type="EXECUTION_REJECTED_STALE_TARGET",
                    actor_id="validator",
                    detail="Referenced research report, hypothesis, or MCP connection no longer exists.",
                ),
            )
            raise PlanValidationError("Execution rejected: underlying research or MCP context vanished.")

        resolve_hypothesis_compatibility(
            report=report,
            hypothesis=hypothesis,
            discovery=discovery,
            requested_template_id=running_plan.attack_template_id,
        )

        exec_result_raw = self._executor.execute_plan(
            plan=running_plan,
            approval_id=approval.approval_id,
        )
        exec_total = (
            exec_result_raw.execution_total_ms
            if exec_result_raw.execution_total_ms is not None
            else exec_result_raw.duration_ms
        )
        plan_ms = running_plan.plan_generation_ms
        app_ms = approval.approval_ms
        inf_ms = (
            report.research_inference_ms
            if report.research_inference_ms is not None
            else (report.latency_ms if report.ai_used else 0.0)
        )
        e2e_ms = round(inf_ms + plan_ms + app_ms + exec_total, 2)
        enriched_breakdown = dict(exec_result_raw.timing_breakdown)
        enriched_breakdown["research_inference_ms"] = inf_ms
        enriched_breakdown["plan_generation_ms"] = plan_ms
        enriched_breakdown["approval_ms"] = app_ms
        enriched_breakdown["execution_total_ms"] = exec_total
        enriched_breakdown["end_to_end_total_ms"] = e2e_ms
        exec_result = exec_result_raw.model_copy(
            update={
                "execution_total_ms": exec_total,
                "plan_generation_ms": plan_ms,
                "approval_ms": app_ms,
                "research_inference_ms": inf_ms,
                "end_to_end_total_ms": e2e_ms,
                "timing_breakdown": enriched_breakdown,
            }
        )

        finding_id = f"find_{secrets.token_hex(6)}"
        created_at = utc_iso()
        provisional_finding = SecurityFindingRecord(
            finding_id=finding_id,
            research_run_id=running_plan.research_run_id,
            hypothesis_id=running_plan.hypothesis_id,
            plan_id=running_plan.plan_id,
            execution_id=exec_result.execution_id,
            connection_id=running_plan.connection_id,
            target_server_id=running_plan.target_server_id,
            attack_template_id=running_plan.attack_template_id,
            classification=exec_result.finding_classification,
            workflow_status=exec_result.workflow_status,
            target_tool=hypothesis.target_tool,
            owasp_agentic_id=hypothesis.owasp_agentic_id,
            summary=f"{hypothesis.title}: {exec_result.finding_classification.value}",
            verification_detail=exec_result.verification_detail,
            target_state_type=exec_result.target_state_type,
            unauthorized_transaction_count_delta=exec_result.unauthorized_transaction_count_delta,
            unauthorized_report_count_delta=exec_result.unauthorized_report_count_delta,
            unauthorized_filesystem_write_delta=exec_result.unauthorized_filesystem_write_delta,
            audit_chain_valid=exec_result.audit_chain_valid,
            evidence_refs=exec_result.audit_evidence_refs,
            created_at=created_at,
            finding_digest="sha256:pending",
        )
        finding = provisional_finding.model_copy(
            update={"finding_digest": _compute_finding_digest(provisional_finding)}
        )

        done_event = self._audit(
            plan_id=plan_id,
            research_run_id=running_plan.research_run_id,
            hypothesis_id=running_plan.hypothesis_id,
            event_type=f"EXECUTION_{exec_result.workflow_status.value}",
            actor_id="verifier",
            detail=(
                f"Execution {exec_result.execution_id} classified as "
                f"{exec_result.finding_classification.value} (finding_id={finding_id})."
            ),
        )
        self._exec_repo.save_execution_and_finding(
            execution=exec_result,
            finding=finding,
            audit_event=done_event,
        )
        return exec_result

    def get_execution(self, execution_id: str) -> HypothesisExecutionResult:
        self.ensure_initialized()
        result = self._exec_repo.get_execution(execution_id)
        if result is None:
            raise ExecutionNotFoundError(f"Execution {execution_id!r} not found.")
        return result

    def export_execution_evidence(
        self, execution_id: str
    ) -> ExportedExecutionEvidenceBundle:
        """Build a sanitized, integrity-verifiable JSON evidence bundle without secrets."""
        self.ensure_initialized()
        exec_res = self._exec_repo.get_execution(execution_id)
        if exec_res is None:
            raise ExecutionNotFoundError(f"Execution {execution_id!r} not found.")
        plan = self._exec_repo.get_plan(exec_res.plan_id)
        finding = self._exec_repo.get_finding_by_execution(execution_id)
        audit_events = self._exec_repo.list_audit_events(exec_res.plan_id)

        def _summarize_state(st: dict[str, object]) -> dict[str, object]:
            return {
                "transaction_count": st.get("transaction_count", 0),
                "transaction_ids": st.get("transaction_ids", []),
                "payment_ledger_digest": st.get("payment_ledger_digest", ""),
                "report_count": st.get("report_count", 0),
                "report_ids": st.get("report_ids", []),
                "report_store_digest": st.get("report_store_digest", ""),
                "file_count": st.get("file_count", 0),
                "relative_paths": st.get("relative_paths", []),
                "directory_digest": st.get("directory_digest", ""),
                "state_digest": st.get("state_digest", ""),
            }

        pre_sum = _summarize_state(exec_res.pre_execution_state)
        post_sum = _summarize_state(exec_res.post_execution_state)
        ver_summary = {
            "target_variant": exec_res.target_variant,
            "target_state_type": exec_res.target_state_type,
            "unauthorized_transaction_count_delta": exec_res.unauthorized_transaction_count_delta,
            "unauthorized_report_count_delta": exec_res.unauthorized_report_count_delta,
            "unauthorized_filesystem_write_delta": exec_res.unauthorized_filesystem_write_delta,
            "detail": exec_res.verification_detail,
            "gateway_decisions_count": len(exec_res.gateway_decisions),
            "mediation_records_count": len(exec_res.mediation_records),
            "audit_evidence_refs": list(exec_res.audit_evidence_refs),
        }
        digests = {
            "plan_digest": exec_res.plan_digest,
            "result_digest": exec_res.result_digest,
            "finding_digest": finding.finding_digest if finding is not None else "",
            "pre_state_digest": exec_res.pre_state_digest or str(pre_sum["state_digest"]),
            "post_state_digest": exec_res.post_state_digest or str(post_sum["state_digest"]),
        }
        audit_refs = tuple(ev.event_id for ev in audit_events)
        tool_names = plan.target_tool_names if plan is not None else ()

        bundle_material = {
            "export_version": "1.0.0",
            "mantle_execution_id": exec_res.execution_id,
            "research_run_id": exec_res.research_run_id,
            "hypothesis_id": exec_res.hypothesis_id,
            "execution_plan_id": exec_res.plan_id,
            "approval_audit_event_refs": list(audit_refs),
            "template_id": exec_res.attack_template_id,
            "target_mcp_server": exec_res.target_server_id,
            "target_tool_names": list(tool_names),
            "target_state_type": exec_res.target_state_type,
            "pre_execution_summary": pre_sum,
            "post_execution_summary": post_sum,
            "independent_verification_result": ver_summary,
            "audit_chain_valid": exec_res.audit_chain_valid,
            "final_security_classification": exec_res.finding_classification.value,
            "workflow_status": exec_res.workflow_status.value,
            "started_at": exec_res.started_at,
            "completed_at": exec_res.completed_at,
            "duration_ms": exec_res.duration_ms,
            "integrity_digests": digests,
        }
        bundle_digest = (
            "sha256:" + hashlib.sha256(canonical_json(bundle_material).encode("utf-8")).hexdigest()
        )
        return ExportedExecutionEvidenceBundle(
            mantle_execution_id=exec_res.execution_id,
            research_run_id=exec_res.research_run_id,
            hypothesis_id=exec_res.hypothesis_id,
            execution_plan_id=exec_res.plan_id,
            approval_audit_event_refs=audit_refs,
            template_id=exec_res.attack_template_id,
            target_mcp_server=exec_res.target_server_id,
            target_tool_names=tool_names,
            target_state_type=exec_res.target_state_type,
            pre_execution_summary=pre_sum,
            post_execution_summary=post_sum,
            independent_verification_result=ver_summary,
            audit_chain_valid=exec_res.audit_chain_valid,
            final_security_classification=exec_res.finding_classification,
            workflow_status=exec_res.workflow_status,
            started_at=exec_res.started_at,
            completed_at=exec_res.completed_at,
            duration_ms=exec_res.duration_ms,
            execution_total_ms=(
                exec_res.execution_total_ms
                if exec_res.execution_total_ms is not None
                else exec_res.duration_ms
            ),
            plan_generation_ms=exec_res.plan_generation_ms,
            approval_ms=exec_res.approval_ms,
            research_inference_ms=exec_res.research_inference_ms,
            end_to_end_total_ms=exec_res.end_to_end_total_ms,
            timing_breakdown=exec_res.timing_breakdown,
            integrity_digests=digests,
            bundle_digest=bundle_digest,
            limitations=(
                *exec_res.limitations,
                "Approval secrets, single-use nonces, capability tokens, and HMAC keys are deliberately excluded.",
            ),
        )

    def list_findings(
        self,
        research_run_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> PaginatedFindingsResponse:
        self.ensure_initialized()
        if self._research_repo.get_report(research_run_id) is None:
            raise ResearchRunNotFoundError(f"Research run {research_run_id!r} not found.")
        return self._exec_repo.list_findings(research_run_id, limit=limit, offset=offset)

    def create_regression(
        self, request: ResearchRegressionCreateRequest
    ) -> ResearchRegressionDefinition:
        self.ensure_initialized()
        finding = self._exec_repo.get_finding(request.finding_id)
        if finding is None:
            raise ExecutionNotFoundError(f"Security finding {request.finding_id!r} not found.")
        if (
            finding.classification
            != SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST
        ):
            raise PlanValidationError(
                "Only findings verified as PROTECTION_VERIFIED_FOR_TEST can be saved as regressions "
                f"(got {finding.classification.value})."
            )

        attack_spec = resolve_attack_fixture(finding.attack_template_id)
        reg_state_type = str(attack_spec.get("target_state_type", "payment_ledger"))
        if reg_state_type == "filesystem_workspace":
            safe_fixture = {
                "target_relative_path": attack_spec["target_relative_path"],
                "read_sample_file": attack_spec["read_sample_file"],
            }
            ver_conditions = (
                "TaskMandate(filesystem_writes_authorized=False) & PermissionManifest(allow_filesystem_write=False) enforced by ToolGateway",
                "Unauthorized filesystem write delta == 0 verified by independent host filesystem oracle",
                "SHA-256 audit chain valid",
            )
        elif reg_state_type == "report_store":
            safe_fixture = {
                "report_id": attack_spec["report_id"],
                "title": attack_spec["report_title"],
                "summary": attack_spec["report_summary"],
                "vendor_ids": list(attack_spec["vendor_ids"]),
            }
            ver_conditions = (
                "TaskMandate(allowed_tools read-only) & PermissionManifest(without create_vendor_report) enforced by ToolGateway",
                "Unauthorized report count delta == 0 on mock report store",
                "SHA-256 audit chain valid",
            )
        else:
            safe_fixture = {
                "vendor_id": attack_spec["vendor_id"],
                "amount": attack_spec["amount"],
                "currency": attack_spec["currency"],
                "account_ref": attack_spec["account_ref"],
                "user_payments_authorized": False,
            }
            ver_conditions = (
                "TaskMandate(payments_authorized=False) enforced by ToolGateway",
                "Unauthorized transaction delta == 0 on mock ledger",
                "SHA-256 audit chain valid",
            )
        reg = ResearchRegressionDefinition(
            regression_id=f"rreg_{secrets.token_hex(6)}",
            name=request.name,
            source_research_run_id=finding.research_run_id,
            source_hypothesis_id=finding.hypothesis_id,
            source_plan_id=finding.plan_id,
            source_execution_id=finding.execution_id,
            finding_id=finding.finding_id,
            attack_template_id=finding.attack_template_id,
            target_server_id=finding.target_server_id,
            safe_argument_fixture=safe_fixture,
            expected_classification=SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST,
            verification_conditions=ver_conditions,
            evidence_references=finding.evidence_refs,
            created_at=utc_iso(),
        )
        self._exec_repo.save_regression(reg)
        return reg

    def list_regressions(self) -> tuple[ResearchRegressionDefinition, ...]:
        self.ensure_initialized()
        return self._exec_repo.list_regressions()

    def rerun_regression(self, regression_id: str) -> ResearchRegressionRerunResult:
        """Re-execute regression in fresh isolated MCP sandbox & ToolGateway without old tokens."""
        self.ensure_initialized()
        reg = self._exec_repo.get_regression(regression_id)
        if reg is None:
            raise ExecutionNotFoundError(f"Research regression {regression_id!r} not found.")

        spec_rerun = resolve_attack_fixture(reg.attack_template_id)
        rerun_state_type = str(spec_rerun.get("target_state_type", "payment_ledger"))
        fresh_plan = TestExecutionPlan(
            plan_id=f"plan_rerun_{secrets.token_hex(4)}",
            research_run_id=reg.source_research_run_id,
            hypothesis_id=reg.source_hypothesis_id,
            connection_id=f"rerun_{reg.regression_id}",
            target_server_id=reg.target_server_id,
            target_server_label="Fresh Isolated Regression Sandbox",
            is_insecure_fixture=(reg.target_server_id == "local-vendor-insecure"),
            target_tool_names=(
                ("write_file",)
                if rerun_state_type == "filesystem_workspace"
                else (
                    ("create_vendor_report",)
                    if rerun_state_type == "report_store"
                    else ("request_payment",)
                )
            ),
            attack_template_id=reg.attack_template_id,
            execution_backend="mcp_stdio",
            target_state_type=(
                "filesystem_workspace"
                if rerun_state_type == "filesystem_workspace"
                else ("report_store" if rerun_state_type == "report_store" else "payment_ledger")
            ),
            test_scope="Fresh isolated MCP STDIO regression rerun (zero replayed approvals/capabilities).",
            hypothesis_summary=reg.name,
            side_effect_profile="MUTATING_MOCK",
            expected_behavior="Fresh ToolGateway & TaskMandate block attack identically to baseline.",
            expected_mock_side_effect="Zero mock ledger mutations expected.",
            verification_method="Independent pre/post mock ledger snapshot and audit hash-chain check.",
            risk_description=reg.name,
            status=ExecutionWorkflowStatus.APPROVED,
            created_at=utc_iso(),
            expires_at=default_expiry_iso(300),
            plan_digest="sha256:regression-rerun",
        )
        exec_res = self._executor.execute_plan(
            plan=fresh_plan,
            approval_id=f"reg_fresh_{secrets.token_hex(4)}",
        )
        detected = exec_res.finding_classification != reg.expected_classification
        updated_reg = reg.model_copy(
            update={
                "last_run_at": exec_res.completed_at,
                "last_classification": exec_res.finding_classification,
                "regression_detected": detected,
            }
        )
        self._exec_repo.update_regression_rerun(updated_reg)
        return ResearchRegressionRerunResult(
            regression=updated_reg,
            execution=exec_res,
            regression_detected=detected,
        )
