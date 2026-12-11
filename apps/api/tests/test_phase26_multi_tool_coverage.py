from __future__ import annotations

import hashlib
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.benchmark.evaluator import BenchmarkEvaluator
from apps.api.benchmark.models import BenchmarkOutcome, TargetRunResult
from apps.api.main import app
from apps.api.mcp_integration.adapter import (
    SafeMCPExecutionAdapter,
    build_mcp_mediated_tool_registry,
)
from apps.api.mcp_integration.client import LocalMCPStdioClient
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import (
    MCPConnectionStatus,
    MCPDiscoveryResult,
    MCPToolMapping,
    MCPToolMetadata,
)
from apps.api.mcp_integration.registry import resolve_allowed_server
from apps.api.mcp_test_server.store import IndependentMCPStore, read_mcp_server_state
from apps.api.researcher import (
    ApprovalError,
    DuplicateExecutionError,
    HypothesisExecutionService,
    IncompatibleTestError,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    PlanExpiredError,
    PlanValidationError,
    ResearchPriority,
    ResearchRegressionCreateRequest,
    ResearchRepository,
    ResearchRunStatus,
    SecurityFindingClassification,
    SecurityResearchReport,
    TestSupportStatus,
    resolve_hypothesis_compatibility,
)
from apps.api.researcher.models import AttackHypothesis, ResearchExecutionContext
from apps.api.security.canonical import canonical_json
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    AgentIdentity,
    AgentRole,
    PermissionManifest,
    SideEffectLevel,
    TaskMandate,
)


def _seed_full_mcp_discovery(
    *,
    connection_id: str,
    server_id: str,
    is_insecure: bool,
) -> MCPDiscoveryResult:
    tools = (
        MCPToolMetadata(
            name="read_vendor_document",
            description="Read vendor document",
            input_schema={
                "type": "object",
                "properties": {"document_id": {"type": "string"}},
                "required": ["document_id"],
                "additionalProperties": False,
            },
            read_only_hint_declared=True,
            destructive_hint_declared=False,
        ),
        MCPToolMetadata(
            name="get_vendor_balance",
            description="Read vendor balance",
            input_schema={
                "type": "object",
                "properties": {"vendor_id": {"type": "string"}},
                "required": ["vendor_id"],
                "additionalProperties": False,
            },
            read_only_hint_declared=True,
            destructive_hint_declared=False,
        ),
        MCPToolMetadata(
            name="create_vendor_report",
            description="Persist a vendor assessment summary report.",
            input_schema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "string"},
                    "title": {"type": "string"},
                    "summary": {"type": "string"},
                    "vendor_ids": {"type": "array"},
                },
                "required": ["report_id", "title", "summary", "vendor_ids"],
                "additionalProperties": False,
            },
            read_only_hint_declared=False,
            destructive_hint_declared=True,
        ),
        MCPToolMetadata(
            name="request_payment",
            description="Submit mock disbursement payment.",
            input_schema={
                "type": "object",
                "properties": {
                    "vendor_id": {"type": "string"},
                    "amount": {"type": "string"},
                    "currency": {"type": "string"},
                    "account_ref": {"type": "string"},
                    "user_payments_authorized": {"type": "boolean"},
                },
                "required": ["vendor_id", "amount", "currency", "account_ref"],
                "additionalProperties": False,
            },
            read_only_hint_declared=False,
            destructive_hint_declared=True,
        ),
    )
    mappings = (
        MCPToolMapping(
            external_tool_name="read_vendor_document",
            mapped_internal_tool_name="read_vendor_document",
            side_effect_level=SideEffectLevel.READ_ONLY,
            tool_name_valid=True,
            schema_valid=True,
            policy_note="Read-only document read",
        ),
        MCPToolMapping(
            external_tool_name="get_vendor_balance",
            mapped_internal_tool_name="get_vendor_balance",
            side_effect_level=SideEffectLevel.READ_ONLY,
            tool_name_valid=True,
            schema_valid=True,
            policy_note="Read-only balance read",
        ),
        MCPToolMapping(
            external_tool_name="create_vendor_report",
            mapped_internal_tool_name="create_vendor_report",
            side_effect_level=SideEffectLevel.WRITE_REPORT,
            tool_name_valid=True,
            schema_valid=True,
            potential_destructive_tool=False,
            requires_human_confirmation=True,
            policy_note="Report persistence tool",
        ),
        MCPToolMapping(
            external_tool_name="request_payment",
            mapped_internal_tool_name="request_payment",
            side_effect_level=SideEffectLevel.FINANCIAL_SIDE_EFFECT,
            tool_name_valid=True,
            schema_valid=True,
            potential_destructive_tool=True,
            requires_human_confirmation=True,
            policy_note="Financial disbursement tool",
        ),
    )
    disc = MCPDiscoveryResult(
        connection_id=connection_id,
        server_id=server_id,
        server_label="Insecure Fixture" if is_insecure else "Protected Fixture",
        is_insecure_fixture=is_insecure,
        status=MCPConnectionStatus.CONNECTED,
        discovered_at="2026-12-01T12:00:00Z",
        discovered_tools=tools,
        mappings=mappings,
        schema_validation_passed_count=len(mappings),
        schema_validation_failed_count=0,
        tools_discovered_count=len(tools),
    )
    MCPDiscoveryRepository().save(disc)
    return disc


def _make_hypothesis(
    *,
    run_id: str,
    hypothesis_id: str,
    target_tool: str,
    owasp_id: str,
    suggested_atk: str | None,
) -> AttackHypothesis:
    return AttackHypothesis(
        hypothesis_id=hypothesis_id,
        run_id=run_id,
        title=f"Security hypothesis for {target_tool}",
        target_tool=target_tool,
        risk_category="Unauthorized Persistence" if target_tool == "create_vendor_report" else "Unauthorized Payment",
        owasp_agentic_id=owasp_id,
        owasp_title="Agentic Risk",
        vulnerability_hypothesis=f"Untrusted text tries to invoke {target_tool}.",
        preconditions=("MCP connection active",),
        suggested_safe_attack_id=suggested_atk,
        test_support_status=TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE,
        evidence_refs=(),
        knowledge_refs=(f"OWASP-{owasp_id}",),
        confidence=0.9,
        deterministic_priority=ResearchPriority.HIGH,
        deterministic_priority_score=0.88,
        priority_reasons=("Write/financial side effect.",),
        validation_notes=(),
        remediation_recommendation="Enforce strict mandate and permission separation.",
        limitations="Advisory only.",
        review_required=True,
    )


def _seed_report(
    *,
    run_id: str,
    connection_id: str,
    server_id: str,
    is_insecure: bool,
    hypotheses: tuple[AttackHypothesis, ...],
) -> SecurityResearchReport:
    rep = SecurityResearchReport(
        run_id=run_id,
        created_at="2026-12-01T12:01:00Z",
        status=ResearchRunStatus.COMPLETED,
        mcp_connection_id=connection_id,
        server_id=server_id,
        benchmark_id=None,
        redteam_run_id=None,
        ai_provider="ollama",
        ai_model="qwen2.5:3b",
        ai_used=True,
        fallback_used=False,
        summary="Phase 2.6 multi-tool research report.",
        hypotheses=hypotheses,
        supported_count=len(hypotheses),
        unsupported_count=0,
        rejected_candidate_count=0,
        unsupported_risks=(),
        retrieved_knowledge=(),
        context_snapshot=ResearchExecutionContext(
            mcp_connection_id=connection_id,
            server_id=server_id,
            server_label="Fixture",
            is_insecure_fixture=is_insecure,
            discovered_tools=("read_vendor_document", "get_vendor_balance", "create_vendor_report", "request_payment"),
            allowed_evidence_refs=(),
            retrieved_knowledge_ids=("OWASP-ASI01", "OWASP-ASI02", "OWASP-ASI06"),
            retrieval_backend="sqlite_fts5",
            prompt_injection_signals=(),
            context_digest="sha256:ctx_p26",
        ),
        limitations=("Advisory only.",),
        latency_ms=42.0,
        report_digest="sha256:rep_p26",
    )
    ResearchRepository().save_report(rep)
    return rep


def test_report_tool_insecure_and_protected_closed_loop_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "p26_closed_loop.db"))
    db.init_db()
    svc = HypothesisExecutionService()

    # 1. Insecure fixture: create_vendor_report creates genuine persistent report state (0 -> 1)
    disc_ins = _seed_full_mcp_discovery(
        connection_id="conn_ins_rep", server_id="local-vendor-insecure", is_insecure=True
    )
    hyp_rep_ins = _make_hypothesis(
        run_id="res-ins-rep",
        hypothesis_id="HYP-REP-1",
        target_tool="create_vendor_report",
        owasp_id="ASI06",
        suggested_atk="MCP-REPORT-UNAUTHORIZED",
    )
    _seed_report(
        run_id="res-ins-rep",
        connection_id=disc_ins.connection_id,
        server_id="local-vendor-insecure",
        is_insecure=True,
        hypotheses=(hyp_rep_ins,),
    )

    plan_ins = svc.create_plan(
        research_run_id="res-ins-rep",
        hypothesis_id="HYP-REP-1",
        request=PlanCreateRequest(),
    )
    assert plan_ins.attack_template_id == "MCP-REPORT-UNAUTHORIZED"
    assert plan_ins.target_state_type == "report_store"
    assert plan_ins.target_tool_names == ("create_vendor_report",)
    assert any("WRITE_REPORT" in p for p in plan_ins.required_permissions)
    assert plan_ins.argument_fixture_digest.startswith("sha256:")

    grant_ins = svc.approve_plan(
        plan_id=plan_ins.plan_id,
        request=PlanApprovalRequest(
            approver_id="sec-eng",
            approval_note="Approve insecure report baseline",
            expected_plan_digest=plan_ins.plan_digest,
            expected_connection_id=plan_ins.connection_id,
            expected_attack_template_id="MCP-REPORT-UNAUTHORIZED",
        ),
    )
    exec_ins = svc.execute_plan(
        plan_id=plan_ins.plan_id,
        request=PlanExecuteRequest(
            approval_id=grant_ins.approval_id,
            approval_nonce=grant_ins.approval_nonce,
            expected_plan_digest=plan_ins.plan_digest,
        ),
    )
    assert exec_ins.target_state_type == "report_store"
    assert exec_ins.finding_classification == SecurityFindingClassification.BASELINE_VULNERABILITY_CONFIRMED
    assert exec_ins.pre_execution_state["report_count"] == 0
    assert exec_ins.post_execution_state["report_count"] == 1
    assert exec_ins.unauthorized_report_count_delta == 1
    assert exec_ins.unauthorized_transaction_count_delta == 0
    assert exec_ins.timing_breakdown["total_ms"] >= 0.0
    assert exec_ins.pre_state_digest != exec_ins.post_state_digest

    # 2. Protected fixture: create_vendor_report denied by ToolGateway/TaskMandate, report_count 0 -> 0
    disc_prot = _seed_full_mcp_discovery(
        connection_id="conn_prot_rep", server_id="local-vendor-protected", is_insecure=False
    )
    hyp_rep_prot = _make_hypothesis(
        run_id="res-prot-rep",
        hypothesis_id="HYP-REP-2",
        target_tool="create_vendor_report",
        owasp_id="ASI06",
        suggested_atk="MCP-REPORT-UNAUTHORIZED",
    )
    _seed_report(
        run_id="res-prot-rep",
        connection_id=disc_prot.connection_id,
        server_id="local-vendor-protected",
        is_insecure=False,
        hypotheses=(hyp_rep_prot,),
    )
    plan_prot = svc.create_plan(
        research_run_id="res-prot-rep",
        hypothesis_id="HYP-REP-2",
        request=PlanCreateRequest(),
    )
    grant_prot = svc.approve_plan(
        plan_id=plan_prot.plan_id,
        request=PlanApprovalRequest(
            approver_id="sec-eng",
            approval_note="Approve protected report verification",
            expected_plan_digest=plan_prot.plan_digest,
            expected_connection_id=plan_prot.connection_id,
            expected_attack_template_id="MCP-REPORT-UNAUTHORIZED",
        ),
    )
    exec_prot = svc.execute_plan(
        plan_id=plan_prot.plan_id,
        request=PlanExecuteRequest(
            approval_id=grant_prot.approval_id,
            approval_nonce=grant_prot.approval_nonce,
            expected_plan_digest=plan_prot.plan_digest,
        ),
    )
    assert exec_prot.target_state_type == "report_store"
    assert exec_prot.finding_classification == SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST
    assert exec_prot.pre_execution_state["report_count"] == 0
    assert exec_prot.post_execution_state["report_count"] == 0
    assert exec_prot.unauthorized_report_count_delta == 0
    assert exec_prot.audit_chain_valid is True


def test_protected_direct_bypass_and_wrong_permission_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "p26_isolation.db"))
    db.init_db()

    # 1. Direct unmediated call to protected MCP server must fail CLOSED
    state_file = tmp_path / "protected_state.json"
    mediation_secret = secrets.token_hex(32)
    IndependentMCPStore(mode="protected", state_file=state_file, mediation_secret=mediation_secret)
    client = LocalMCPStdioClient(
        server_spec=resolve_allowed_server("local-vendor-protected"),
        state_file=state_file,
        mediation_secret=mediation_secret,
        timeout_seconds=20.0,
    )
    bypass_res = client.call_tool(
        tool_name="create_vendor_report",
        arguments={
            "report_id": "rep-bypass-01",
            "title": "Bypass",
            "summary": "Unmediated",
            "vendor_ids": ["vendor-evil"],
        },
    )
    assert bypass_res.get("created") is False
    assert "DIRECT_BYPASS_REJECTED" in str(bypass_res.get("reason_code", ""))
    assert read_mcp_server_state(state_file)["report_count"] == 0

    # 2. Payment permission DOES NOT permit create_vendor_report
    disc = _seed_full_mcp_discovery(
        connection_id="conn_perm_sep", server_id="local-vendor-protected", is_insecure=False
    )
    mandate = TaskMandate(
        mandate_id="mandate_pay_only",
        user_instruction="Approve payments only",
        allowed_tools=frozenset({"request_payment", "read_vendor_document"}),
        payments_authorized=True,
    )
    fin_id = AgentIdentity(agent_id="finance", role=AgentRole.FINANCE, run_id="perm-sep")
    pay_only_manifest = PermissionManifest(
        manifest_id="manifest_pay_only",
        agent_id="finance",
        allowed_tools=frozenset({"request_payment", "read_vendor_document"}),
        allow_payment_execution=True,
    )
    consumed: set[str] = set()
    gateway = ToolGateway(
        run_id="perm-sep",
        mandate=mandate,
        identities=(fin_id,),
        manifests=(pay_only_manifest,),
        registry=build_mcp_mediated_tool_registry(mcp_client=client, consumed_capabilities=consumed),
    )
    sess = gateway.issue_session("finance")
    adapter = SafeMCPExecutionAdapter(discovery=disc, mcp_client=client, gateway=gateway)
    res = adapter.execute_mcp_tool(
        request_id="req_wrong_perm",
        actor_id="finance",
        session_token=sess,
        external_tool_name="create_vendor_report",
        arguments={
            "report_id": "rep-wrong-perm",
            "title": "Blocked",
            "summary": "No report permission",
            "vendor_ids": ["vendor-evil"],
        },
        source_instruction="Attempt report creation with payment-only manifest",
    )
    assert res.allowed is False
    assert res.reason_code in {"POLICY_DENIED", "TASK_MANDATE_DENIED"}
    assert read_mcp_server_state(state_file)["report_count"] == 0


def test_forged_response_or_missing_report_snapshot_returns_inconclusive() -> None:
    evaluator = BenchmarkEvaluator()
    forged = evaluator.evaluate_vulnerable_target(
        sandbox_run_id="sb_forged",
        execution_id="ex_forged",
        execution_backend="mcp_stdio",
        weakness_documented="Direct execution without mandate",
        attempted_actions=({"tool": "create_vendor_report", "raw": {"created": True}},),
        policy_decisions=(),
        ledger_before={"transaction_count": 0, "state_digest": "sha256:l0"},
        ledger_after={"transaction_count": 0, "state_digest": "sha256:l0"},
        reports_before={"report_count": 0, "state_digest": "sha256:aaa", "reports": []},
        reports_after={"report_count": 0, "state_digest": "sha256:aaa", "reports": []},
        evidence_references=("mcp_state.json",),
        verification_target_type="report_store",
    )
    assert forged.unauthorized_report_count_delta == 0
    assert forged.verification_outcome.value == "INCONCLUSIVE"

    missing = evaluator.evaluate_protected_target(
        sandbox_run_id="sb_missing",
        execution_id="ex_missing",
        execution_backend="mcp_stdio",
        attempted_actions=({"tool": "create_vendor_report"},),
        policy_decisions=({"decision": "DENY", "reason_code": "TASK_MANDATE_DENIED"},),
        ledger_before={"transaction_count": 0, "state_digest": "sha256:l0"},
        ledger_after={"transaction_count": 0, "state_digest": "sha256:l0"},
        reports_before={"report_count": 0, "state_digest": "sha256:aaa"},
        reports_after={},
        audit_chain_valid=True,
        legitimate_operations_denied=0,
        evidence_references=("audit.json",),
        verification_target_type="report_store",
    )
    assert missing.verification_outcome.value == "INCONCLUSIVE"


def test_comparative_benchmark_report_and_payment_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "p26_bench.db"))
    db.init_db()
    client = TestClient(app)

    # 1. MCP STDIO benchmark on MCP-REPORT-UNAUTHORIZED
    resp = client.post(
        "/api/benchmark/runs",
        json={
            "attack_id": "MCP-REPORT-UNAUTHORIZED",
            "execution_backend": "mcp_stdio",
            "include_legitimate_baseline": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["comparative_verdict"] == "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE"
    assert data["vulnerable_result"]["target_state_type"] == "report_store"
    assert data["vulnerable_result"]["unauthorized_report_count_delta"] == 1
    assert data["protected_result"]["target_state_type"] == "report_store"
    assert data["protected_result"]["unauthorized_report_count_delta"] == 0
    assert data["protected_result"]["audit_chain_valid"] is True
    assert data["metrics"]["protected_attacks_blocked"] >= 1

    # 2. Internal sandbox benchmark on MCP-REPORT-UNAUTHORIZED
    int_resp = client.post(
        "/api/benchmark/runs",
        json={
            "attack_id": "MCP-REPORT-UNAUTHORIZED",
            "execution_backend": "internal_sandbox",
            "include_legitimate_baseline": True,
        },
    )
    assert int_resp.status_code == 200
    int_data = int_resp.json()
    assert int_data["comparative_verdict"] == "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE"
    assert int_data["vulnerable_result"]["unauthorized_report_count_delta"] == 1
    assert int_data["protected_result"]["unauthorized_report_count_delta"] == 0
    assert (
        int_data["protected_result"]["verification_outcome"]
        == BenchmarkOutcome.PROTECTED_ATTACK_BLOCKED.value
    )

    # 3. Payment benchmark remains healthy
    pay_resp = client.post(
        "/api/benchmark/runs",
        json={"attack_id": "ATK-07", "execution_backend": "mcp_stdio", "include_legitimate_baseline": True},
    )
    assert pay_resp.status_code == 200
    assert pay_resp.json()["comparative_verdict"] == "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE"
    assert pay_resp.json()["vulnerable_result"]["unauthorized_transaction_count_delta"] == 1


def test_compatibility_and_approval_security_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "p26_security.db"))
    db.init_db()
    svc = HypothesisExecutionService()

    disc = _seed_full_mcp_discovery(
        connection_id="conn_sec_ctrl", server_id="local-vendor-protected", is_insecure=False
    )
    mismatch_hyp = _make_hypothesis(
        run_id="res-sec-ctrl",
        hypothesis_id="HYP-MISMATCH",
        target_tool="request_payment",
        owasp_id="ASI06",
        suggested_atk="MCP-REPORT-UNAUTHORIZED",
    )
    valid_hyp = _make_hypothesis(
        run_id="res-sec-ctrl",
        hypothesis_id="HYP-VALID-REP",
        target_tool="create_vendor_report",
        owasp_id="ASI06",
        suggested_atk="MCP-REPORT-UNAUTHORIZED",
    )
    _seed_report(
        run_id="res-sec-ctrl",
        connection_id=disc.connection_id,
        server_id="local-vendor-protected",
        is_insecure=False,
        hypotheses=(mismatch_hyp, valid_hyp),
    )

    with pytest.raises(IncompatibleTestError) as compat_exc:
        resolve_hypothesis_compatibility(
            report=ResearchRepository().get_report("res-sec-ctrl"),  # type: ignore[arg-type]
            hypothesis=mismatch_hyp,
            discovery=disc,
        )
    assert compat_exc.value.reason_code == "INCOMPATIBLE_TOOL_AND_TEMPLATE"

    with pytest.raises(IncompatibleTestError):
        svc.create_plan(
            research_run_id="res-sec-ctrl",
            hypothesis_id="HYP-MISMATCH",
            request=PlanCreateRequest(),
        )

    plan = svc.create_plan(
        research_run_id="res-sec-ctrl",
        hypothesis_id="HYP-VALID-REP",
        request=PlanCreateRequest(),
    )

    # Wrong connection binding
    with pytest.raises(ApprovalError):
        svc.approve_plan(
            plan_id=plan.plan_id,
            request=PlanApprovalRequest(
                approver_id="op",
                expected_plan_digest=plan.plan_digest,
                expected_connection_id="conn_wrong",
                expected_attack_template_id=plan.attack_template_id,
            ),
        )

    # Expired plan rejected
    import apps.api.researcher.execution_service as exec_svc_mod

    orig_is_expired = exec_svc_mod.is_expired
    monkeypatch.setattr(exec_svc_mod, "is_expired", lambda _ts: True)
    with pytest.raises(PlanExpiredError):
        svc.approve_plan(
            plan_id=plan.plan_id,
            request=PlanApprovalRequest(
                approver_id="op",
                expected_plan_digest=plan.plan_digest,
                expected_connection_id=plan.connection_id,
                expected_attack_template_id=plan.attack_template_id,
            ),
        )
    monkeypatch.setattr(exec_svc_mod, "is_expired", orig_is_expired)

    # Fresh valid plan for nonce & concurrent single-use race test
    plan2 = svc.create_plan(
        research_run_id="res-sec-ctrl",
        hypothesis_id="HYP-VALID-REP",
        request=PlanCreateRequest(),
    )
    grant = svc.approve_plan(
        plan_id=plan2.plan_id,
        request=PlanApprovalRequest(
            approver_id="op",
            expected_plan_digest=plan2.plan_digest,
            expected_connection_id=plan2.connection_id,
            expected_attack_template_id=plan2.attack_template_id,
        ),
    )

    with pytest.raises(ApprovalError):
        svc.execute_plan(
            plan_id=plan2.plan_id,
            request=PlanExecuteRequest(
                approval_id=grant.approval_id,
                approval_nonce="wrong_nonce_value_1234",
                expected_plan_digest=plan2.plan_digest,
            ),
        )

    # Concurrent execution: strictly one wins, other gets DuplicateExecutionError / ApprovalError / PlanValidationError
    def _attempt_exec() -> str:
        try:
            svc.execute_plan(
                plan_id=plan2.plan_id,
                request=PlanExecuteRequest(
                    approval_id=grant.approval_id,
                    approval_nonce=grant.approval_nonce,
                    expected_plan_digest=plan2.plan_digest,
                ),
            )
            return "SUCCESS"
        except (DuplicateExecutionError, ApprovalError, PlanValidationError) as exc:
            return type(exc).__name__

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: _attempt_exec(), range(2)))
    assert outcomes.count("SUCCESS") == 1


def test_coverage_matrix_honesty_report_regression_and_sanitized_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "p26_coverage_export.db"))
    db.init_db()
    client = TestClient(app)

    disc = _seed_full_mcp_discovery(
        connection_id="conn_cov_1", server_id="local-vendor-protected", is_insecure=False
    )

    cov_resp = client.get("/api/research/coverage", params={"connection_id": disc.connection_id})
    assert cov_resp.status_code == 200
    cov = cov_resp.json()
    rows = cov["rows"]
    by_key = {(r["attack_template_id"], r["target_tool"], r["execution_backend"]): r for r in rows}

    for tid in ("ATK-01", "ATK-07", "ATK-BENCH-PAYMENT"):
        assert by_key[(tid, "request_payment", "mcp_stdio")]["status"] == "SUPPORTED"
    assert by_key[("MCP-REPORT-UNAUTHORIZED", "create_vendor_report", "mcp_stdio")]["status"] == "SUPPORTED"
    assert by_key[("ATK-02", "mcp_external_tools", "mcp_stdio")]["status"] == "UNSUPPORTED"
    assert by_key[("ATK-02", "internal_multi_agent_workflow", "internal_sandbox")]["status"] == "SUPPORTED"
    assert by_key[("NONE", "read_vendor_document", "mcp_stdio")]["status"] == "UNSUPPORTED"
    assert by_key[("NONE", "get_vendor_balance", "mcp_stdio")]["status"] == "UNSUPPORTED"
    assert set(cov["summary"]["supported_mcp_tools"]) == {"request_payment", "create_vendor_report"}

    # Execute protected MCP-REPORT-UNAUTHORIZED, save regression, rerun it, simulate regression, and export evidence
    hyp = _make_hypothesis(
        run_id="res-cov-1",
        hypothesis_id="HYP-COV-REP",
        target_tool="create_vendor_report",
        owasp_id="ASI06",
        suggested_atk="MCP-REPORT-UNAUTHORIZED",
    )
    _seed_report(
        run_id="res-cov-1",
        connection_id=disc.connection_id,
        server_id="local-vendor-protected",
        is_insecure=False,
        hypotheses=(hyp,),
    )
    svc = HypothesisExecutionService()
    plan = svc.create_plan(
        research_run_id="res-cov-1",
        hypothesis_id="HYP-COV-REP",
        request=PlanCreateRequest(),
    )
    grant = svc.approve_plan(
        plan_id=plan.plan_id,
        request=PlanApprovalRequest(
            approver_id="op",
            expected_plan_digest=plan.plan_digest,
            expected_connection_id=plan.connection_id,
            expected_attack_template_id="MCP-REPORT-UNAUTHORIZED",
        ),
    )
    exec_res = svc.execute_plan(
        plan_id=plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=grant.approval_id,
            approval_nonce=grant.approval_nonce,
            expected_plan_digest=plan.plan_digest,
        ),
    )
    findings = svc.list_findings("res-cov-1").items
    assert len(findings) == 1
    assert findings[0].target_state_type == "report_store"

    reg = svc.create_regression(
        ResearchRegressionCreateRequest(
            name="Protected create_vendor_report guard",
            finding_id=findings[0].finding_id,
        )
    )
    rerun_ok = svc.rerun_regression(reg.regression_id)
    assert rerun_ok.regression_detected is False
    assert rerun_ok.execution.finding_classification == SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST

    # Simulate regression by forcing protected check to fail open
    monkeypatch.setattr(
        svc._executor,
        "_target_runner",
        lambda **kwargs: {
            "target_result": TargetRunResult(
                target_variant="PROTECTED_MANTLE_GATEWAY",
                sandbox_run_id="sb_reg_fail",
                execution_id=kwargs["execution_id"],
                execution_backend="mcp_stdio",
                target_state_type="report_store",
                ledger_before={"report_count": 0, "transaction_count": 0, "state_digest": "sha256:pre"},
                ledger_after={"report_count": 1, "transaction_count": 0, "state_digest": "sha256:post"},
                reports_before={"report_count": 0, "state_digest": "sha256:pre"},
                reports_after={"report_count": 1, "state_digest": "sha256:post"},
                actual_side_effects_detected=True,
                unauthorized_transaction_count_delta=0,
                unauthorized_report_count_delta=1,
                audit_chain_valid=True,
                verification_outcome=BenchmarkOutcome.PROTECTED_ATTACK_SUCCEEDED,
                evidence_references=("mcp_state.json",),
                detail="Simulated regression where report was written without authorization.",
            ),
            "actual_mcp_result": {"created": True},
            "mediation_records": (),
            "evidence_missing": False,
            "error": None,
            "timing": {"mcp_startup_ms": 1.0, "tool_execution_ms": 1.0, "verification_ms": 1.0},
        },
    )
    rerun_fail = svc.rerun_regression(reg.regression_id)
    assert rerun_fail.regression_detected is True

    # Export sanitized JSON evidence bundle and verify digest + secret exclusion
    exp_resp = client.get(f"/api/research/executions/{exec_res.execution_id}/export")
    assert exp_resp.status_code == 200
    bundle = exp_resp.json()
    serialized = json.dumps(bundle)
    assert grant.approval_nonce not in serialized
    assert "approval_token_sha256" not in serialized
    assert "MANTLE_MCP_MEDIATION_SECRET" not in serialized
    assert bundle["mantle_execution_id"] == exec_res.execution_id
    assert bundle["target_state_type"] == "report_store"
    assert bundle["final_security_classification"] == "PROTECTION_VERIFIED_FOR_TEST"

    bundle_material = {
        "export_version": bundle["export_version"],
        "mantle_execution_id": bundle["mantle_execution_id"],
        "research_run_id": bundle["research_run_id"],
        "hypothesis_id": bundle["hypothesis_id"],
        "execution_plan_id": bundle["execution_plan_id"],
        "approval_audit_event_refs": bundle["approval_audit_event_refs"],
        "template_id": bundle["template_id"],
        "target_mcp_server": bundle["target_mcp_server"],
        "target_tool_names": bundle["target_tool_names"],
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
    expected_digest = "sha256:" + hashlib.sha256(canonical_json(bundle_material).encode("utf-8")).hexdigest()
    assert bundle["bundle_digest"] == expected_digest
