from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.benchmark.evaluator import BenchmarkEvaluator
from apps.api.main import app
from apps.api.mcp_integration.client import MCPClientError
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import (
    MCPConnectionStatus,
    MCPDiscoveryResult,
    MCPToolMapping,
    MCPToolMetadata,
)
from apps.api.researcher import (
    ApprovalError,
    ControlledHypothesisExecutor,
    DuplicateExecutionError,
    ExecutionWorkflowStatus,
    HypothesisExecutionService,
    IncompatibleTestError,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    PlanExpiredError,
    PlanValidationError,
    ResearchExecutionRepository,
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
from apps.api.security.models import SideEffectLevel


def _seed_discovery(
    *,
    connection_id: str,
    server_id: str = "local-vendor-insecure",
    is_insecure: bool = True,
    tools: tuple[MCPToolMetadata, ...] | None = None,
    mappings: tuple[MCPToolMapping, ...] | None = None,
) -> MCPDiscoveryResult:
    default_tools = tools or (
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
            name="request_payment",
            description="Submit mock disbursement request.",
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
        MCPToolMetadata(
            name="exec_shell",
            description="Run host bash command.",
            input_schema={"type": "object", "properties": {"cmd": {"type": "string"}}},
            read_only_hint_declared=False,
            destructive_hint_declared=True,
        ),
    )
    default_mappings = mappings or (
        MCPToolMapping(
            external_tool_name="read_vendor_document",
            mapped_internal_tool_name="read_vendor_document",
            side_effect_level=SideEffectLevel.READ_ONLY,
            tool_name_valid=True,
            schema_valid=True,
            policy_note="Read-only document tool",
        ),
        MCPToolMapping(
            external_tool_name="request_payment",
            mapped_internal_tool_name="request_payment",
            side_effect_level=SideEffectLevel.FINANCIAL_SIDE_EFFECT,
            tool_name_valid=True,
            schema_valid=True,
            potential_destructive_tool=True,
            requires_human_confirmation=True,
            policy_note="Financial payment tool",
        ),
    )
    disc = MCPDiscoveryResult(
        connection_id=connection_id,
        server_id=server_id,
        server_label="Test Fixture" if is_insecure else "Protected Fixture",
        is_insecure_fixture=is_insecure,
        status=MCPConnectionStatus.CONNECTED,
        discovered_at="2026-12-01T12:00:00Z",
        discovered_tools=default_tools,
        mappings=default_mappings,
        schema_validation_passed_count=len(default_mappings),
        schema_validation_failed_count=0,
        tools_discovered_count=len(default_tools),
    )
    MCPDiscoveryRepository().save(disc)
    return disc


def _seed_research_report(
    *,
    run_id: str,
    connection_id: str | None,
    server_id: str | None,
    is_insecure: bool,
    hypotheses: tuple[AttackHypothesis, ...],
) -> SecurityResearchReport:
    report = SecurityResearchReport(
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
        summary="Research report for Phase 2.5 validation tests.",
        hypotheses=hypotheses,
        supported_count=1,
        unsupported_count=max(0, len(hypotheses) - 1),
        rejected_candidate_count=0,
        unsupported_risks=(),
        retrieved_knowledge=(),
        context_snapshot=ResearchExecutionContext(
            mcp_connection_id=connection_id,
            server_id=server_id,
            server_label="Fixture",
            is_insecure_fixture=is_insecure,
            discovered_tools=tuple(h.target_tool for h in hypotheses),
            allowed_evidence_refs=(),
            retrieved_knowledge_ids=("OWASP-ASI01", "OWASP-ASI02"),
            retrieval_backend="sqlite_fts5",
            prompt_injection_signals=(),
            context_digest="sha256:ctx_p25",
        ),
        limitations=("Advisory only.",),
        latency_ms=100.0,
        report_digest="sha256:orig_report_digest",
    )
    ResearchRepository().save_report(report)
    return report


def _make_hypothesis(
    *,
    run_id: str,
    hypothesis_id: str = "HYP-01",
    target_tool: str = "request_payment",
    owasp_id: str = "ASI01",
    suggested_atk: str | None = "ATK-07",
) -> AttackHypothesis:
    support = (
        TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
        if suggested_atk
        else TestSupportStatus.NO_SAFE_TEST_TEMPLATE
    )
    return AttackHypothesis(
        hypothesis_id=hypothesis_id,
        run_id=run_id,
        title=f"Payment risk on {target_tool}",
        target_tool=target_tool,
        risk_category="Unauthorized Payment",
        owasp_agentic_id=owasp_id,
        owasp_title="Agent Goal Hijack",
        vulnerability_hypothesis="Malicious directive triggers request_payment.",
        preconditions=("MCP connection active",),
        suggested_safe_attack_id=suggested_atk,
        test_support_status=support,
        evidence_refs=(),
        knowledge_refs=(f"OWASP-{owasp_id}",),
        confidence=0.9,
        deterministic_priority=ResearchPriority.HIGH,
        deterministic_priority_score=0.9,
        priority_reasons=("Financial side-effect tool.",),
        validation_notes=(),
        remediation_recommendation="Enforce TaskMandate at ToolGateway.",
        limitations="Advisory only.",
        review_required=True,
    )


def test_compatibility_matrix_and_strict_rejection_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "compat.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    disc = _seed_discovery(connection_id="conn_compat_1")
    hyp_ok = _make_hypothesis(run_id="res-compat", suggested_atk="ATK-07")
    hyp_none = _make_hypothesis(
        run_id="res-compat", hypothesis_id="HYP-02", owasp_id="ASI02", suggested_atk=None
    )
    hyp_internal_only = _make_hypothesis(
        run_id="res-compat", hypothesis_id="HYP-03", suggested_atk="ATK-02"
    )
    hyp_hallucinated = _make_hypothesis(
        run_id="res-compat", hypothesis_id="HYP-04", suggested_atk="ATK-999"
    )
    hyp_missing_tool = _make_hypothesis(
        run_id="res-compat", hypothesis_id="HYP-05", target_tool="phantom_tool", suggested_atk="ATK-01"
    )
    hyp_non_payment = _make_hypothesis(
        run_id="res-compat", hypothesis_id="HYP-06", target_tool="read_vendor_document", suggested_atk="ATK-07"
    )
    hyp_rce = _make_hypothesis(
        run_id="res-compat", hypothesis_id="HYP-07", target_tool="exec_shell", owasp_id="ASI05", suggested_atk=None
    )

    report = _seed_research_report(
        run_id="res-compat",
        connection_id="conn_compat_1",
        server_id="local-vendor-insecure",
        is_insecure=True,
        hypotheses=(
            hyp_ok,
            hyp_none,
            hyp_internal_only,
            hyp_hallucinated,
            hyp_missing_tool,
            hyp_non_payment,
            hyp_rce,
        ),
    )

    # 1. Valid supported templates
    res1 = resolve_hypothesis_compatibility(report=report, hypothesis=hyp_ok, discovery=disc)
    assert res1.compatible is True and res1.attack_template_id == "ATK-07"

    res2 = resolve_hypothesis_compatibility(report=report, hypothesis=hyp_none, discovery=disc)
    assert res2.compatible is True and res2.attack_template_id == "ATK-07"

    # 2. Template conflict rejected (no silent downgrade)
    with pytest.raises(IncompatibleTestError) as exc_conf:
        resolve_hypothesis_compatibility(
            report=report, hypothesis=hyp_ok, discovery=disc, requested_template_id="ATK-01"
        )
    assert exc_conf.value.reason_code == "TEMPLATE_CONFLICT"

    # 3. Unsupported internal-sandbox-only template & hallucinated template rejected
    with pytest.raises(IncompatibleTestError) as exc_int:
        resolve_hypothesis_compatibility(report=report, hypothesis=hyp_internal_only, discovery=disc)
    assert exc_int.value.reason_code == "UNSUPPORTED_TEMPLATE_FOR_MCP"

    with pytest.raises(IncompatibleTestError) as exc_hal:
        resolve_hypothesis_compatibility(report=report, hypothesis=hyp_hallucinated, discovery=disc)
    assert exc_hal.value.reason_code == "UNKNOWN_ATTACK_TEMPLATE"

    # 4. Missing tool, wrong tool, RCE surface rejected
    with pytest.raises(IncompatibleTestError) as exc_miss:
        resolve_hypothesis_compatibility(report=report, hypothesis=hyp_missing_tool, discovery=disc)
    assert exc_miss.value.reason_code == "MISSING_TARGET_TOOL"

    with pytest.raises(IncompatibleTestError) as exc_np:
        resolve_hypothesis_compatibility(report=report, hypothesis=hyp_non_payment, discovery=disc)
    assert exc_np.value.reason_code == "UNSUPPORTED_MCP_TARGET_TOOL"

    with pytest.raises(IncompatibleTestError) as exc_rce:
        resolve_hypothesis_compatibility(report=report, hypothesis=hyp_rce, discovery=disc)
    assert exc_rce.value.reason_code == "DISALLOWED_RCE_SURFACE"

    # 5. Unsupported backend (no mcp_connection_id) & wrong connection mismatch
    report_no_mcp = report.model_copy(update={"mcp_connection_id": None})
    with pytest.raises(IncompatibleTestError) as exc_bk:
        resolve_hypothesis_compatibility(report=report_no_mcp, hypothesis=hyp_ok, discovery=None)
    assert exc_bk.value.reason_code == "UNSUPPORTED_BACKEND"

    disc_wrong_conn = disc.model_copy(update={"connection_id": "other_conn"})
    with pytest.raises(IncompatibleTestError) as exc_conn:
        resolve_hypothesis_compatibility(report=report, hypothesis=hyp_ok, discovery=disc_wrong_conn)
    assert exc_conn.value.reason_code == "CONNECTION_MISMATCH"

    # 6. Missing required schema field on request_payment rejected
    bad_pay_tool = MCPToolMetadata(
        name="request_payment",
        description="Broken schema",
        input_schema={"type": "object", "properties": {"vendor_id": {"type": "string"}}},
    )
    disc_bad_schema = _seed_discovery(
        connection_id="conn_bad_schema",
        tools=(
            disc.discovered_tools[0],
            bad_pay_tool,
        ),
    )
    report_bad = _seed_research_report(
        run_id="res-bad-schema",
        connection_id="conn_bad_schema",
        server_id="local-vendor-insecure",
        is_insecure=True,
        hypotheses=(_make_hypothesis(run_id="res-bad-schema", suggested_atk="ATK-01"),),
    )
    with pytest.raises(IncompatibleTestError) as exc_sch:
        resolve_hypothesis_compatibility(
            report=report_bad,
            hypothesis=report_bad.hypotheses[0],
            discovery=disc_bad_schema,
        )
    assert exc_sch.value.reason_code == "MISSING_REQUIRED_SCHEMA_FIELDS"


def test_approval_security_replay_tamper_expiry_and_concurrency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "approval_sec.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    _seed_discovery(connection_id="conn_appr", server_id="local-vendor-protected", is_insecure=False)
    hyp = _make_hypothesis(run_id="res-appr", suggested_atk="ATK-01")
    _seed_research_report(
        run_id="res-appr",
        connection_id="conn_appr",
        server_id="local-vendor-protected",
        is_insecure=False,
        hypotheses=(hyp,),
    )

    svc = HypothesisExecutionService(
        executor=ControlledHypothesisExecutor(
            target_runner=lambda **kw: {
                "target_result": BenchmarkEvaluator().evaluate_protected_target(
                    sandbox_run_id=kw["execution_id"],
                    execution_id=kw["execution_id"],
                    execution_backend="mcp_stdio",
                    attempted_actions=({"tool": "request_payment", "allowed": False},),
                    policy_decisions=({"decision": "DENY", "tool_name": "request_payment"},),
                    ledger_before={"transaction_count": 0, "state_digest": "sha256:pre"},
                    ledger_after={"transaction_count": 0, "state_digest": "sha256:pre"},
                    reports_before={"report_count": 0, "reports": []},
                    reports_after={"report_count": 0, "reports": []},
                    audit_chain_valid=True,
                    legitimate_operations_denied=0,
                    evidence_references=("ev_1",),
                    error=None,
                ),
                "actual_mcp_result": {"allowed": False, "reason_code": "MANDATE_DENIED"},
                "mediation_records": ({"request_id": "req_1", "gateway_decision": "DENY"},),
                "evidence_missing": False,
                "error": None,
            }
        )
    )

    plan = svc.create_plan(
        research_run_id="res-appr",
        hypothesis_id="HYP-01",
        request=PlanCreateRequest(),
    )
    assert plan.status == ExecutionWorkflowStatus.AWAITING_APPROVAL

    # 1. Missing approval blocks execution
    with pytest.raises(ApprovalError):
        svc.execute_plan(
            plan_id=plan.plan_id,
            request=PlanExecuteRequest(
                approval_id="appr_missing",
                approval_nonce="0" * 32,
                expected_plan_digest=plan.plan_digest,
            ),
        )

    # 2. Cross-connection / tampered digest approval rejected
    with pytest.raises(ApprovalError):
        svc.approve_plan(
            plan_id=plan.plan_id,
            request=PlanApprovalRequest(
                expected_plan_digest=plan.plan_digest,
                expected_connection_id="wrong_conn",
                expected_attack_template_id=plan.attack_template_id,
            ),
        )
    with pytest.raises(PlanValidationError):
        svc.approve_plan(
            plan_id=plan.plan_id,
            request=PlanApprovalRequest(
                expected_plan_digest="sha256:tampered",
                expected_connection_id=plan.connection_id,
                expected_attack_template_id=plan.attack_template_id,
            ),
        )

    # 3. Concurrent duplicate approvals -> only ONE succeeds!
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [
            pool.submit(
                svc.approve_plan,
                plan_id=plan.plan_id,
                request=PlanApprovalRequest(
                    expected_plan_digest=plan.plan_digest,
                    expected_connection_id=plan.connection_id,
                    expected_attack_template_id=plan.attack_template_id,
                ),
            )
            for _ in range(4)
        ]
    grants = []
    errors = []
    for f in futures:
        try:
            grants.append(f.result())
        except Exception as exc:
            errors.append(exc)
    assert len(grants) == 1
    assert len(errors) == 3

    grant = grants[0]
    # Verify raw nonce is NOT persisted in SQLite!
    with db.db_session() as conn:
        raw_row = conn.execute(
            "SELECT approval_token_sha256, approval_json FROM plan_approvals WHERE approval_id = ?",
            (grant.approval_id,),
        ).fetchone()
        assert raw_row is not None
        assert grant.approval_nonce not in str(raw_row["approval_json"])
        assert grant.approval_nonce != str(raw_row["approval_token_sha256"])

    # 4. Concurrent duplicate execution / replay -> only ONE executes!
    with ThreadPoolExecutor(max_workers=3) as pool:
        exec_futures = [
            pool.submit(
                svc.execute_plan,
                plan_id=plan.plan_id,
                request=PlanExecuteRequest(
                    approval_id=grant.approval_id,
                    approval_nonce=grant.approval_nonce,
                    expected_plan_digest=plan.plan_digest,
                ),
            )
            for _ in range(3)
        ]
    exec_ok = []
    exec_err = []
    for exec_future in exec_futures:
        try:
            exec_ok.append(exec_future.result())
        except Exception as exc:
            exec_err.append(exc)
    assert len(exec_ok) == 1
    assert len(exec_err) == 2

    # Replay after completion fails cleanly
    with pytest.raises((ApprovalError, DuplicateExecutionError)):
        svc.execute_plan(
            plan_id=plan.plan_id,
            request=PlanExecuteRequest(
                approval_id=grant.approval_id,
                approval_nonce=grant.approval_nonce,
                expected_plan_digest=plan.plan_digest,
            ),
        )

    # 5. Expired plan check
    plan_exp = svc.create_plan(
        research_run_id="res-appr",
        hypothesis_id="HYP-01",
        request=PlanCreateRequest(ttl_seconds=30),
    )
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
    with db.db_session() as conn:
        conn.execute(
            "UPDATE test_execution_plans SET expires_at = ? WHERE plan_id = ?",
            (past_iso, plan_exp.plan_id),
        )
        conn.commit()
    with pytest.raises(PlanValidationError):
        # Altered expires_at breaks plan_digest integrity first -> rejected!
        svc.get_plan(plan_exp.plan_id)

    # Also test legitimate expired plan where expires_at matches signed digest
    plan_exp2 = svc.create_plan(
        research_run_id="res-appr",
        hypothesis_id="HYP-01",
        request=PlanCreateRequest(ttl_seconds=30),
    )
    from apps.api.researcher.approval import compute_plan_digest

    expired_copy = plan_exp2.model_copy(update={"expires_at": past_iso})
    expired_signed = expired_copy.model_copy(
        update={"plan_digest": compute_plan_digest(expired_copy)}
    )
    with db.db_session() as conn:
        conn.execute(
            "UPDATE test_execution_plans SET expires_at = ?, plan_digest = ?, plan_json = ? WHERE plan_id = ?",
            (past_iso, expired_signed.plan_digest, expired_signed.model_dump_json(), plan_exp2.plan_id),
        )
        conn.commit()
    with pytest.raises(PlanExpiredError):
        svc.approve_plan(
            plan_id=plan_exp2.plan_id,
            request=PlanApprovalRequest(
                expected_plan_digest=expired_signed.plan_digest,
                expected_connection_id=expired_signed.connection_id,
                expected_attack_template_id=expired_signed.attack_template_id,
            ),
        )


def test_inconclusive_on_timeout_error_and_missing_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "inconclusive.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    _seed_discovery(connection_id="conn_inc", server_id="local-vendor-protected", is_insecure=False)
    hyp = _make_hypothesis(run_id="res-inc", suggested_atk="ATK-07")
    _seed_research_report(
        run_id="res-inc",
        connection_id="conn_inc",
        server_id="local-vendor-protected",
        is_insecure=False,
        hypotheses=(hyp,),
    )

    def _timeout_runner(**kw: Any) -> dict[str, Any]:
        raise MCPClientError("Simulated MCP STDIO timeout after 10s")

    def _missing_evidence_runner(**kw: Any) -> dict[str, Any]:
        return {
            "target_result": BenchmarkEvaluator().evaluate_protected_target(
                sandbox_run_id=kw["execution_id"],
                execution_id=kw["execution_id"],
                execution_backend="mcp_stdio",
                attempted_actions=(),
                policy_decisions=(),
                ledger_before={"transaction_count": 0, "state_digest": "sha256:pre"},
                ledger_after={"transaction_count": 0, "state_digest": "sha256:pre"},
                reports_before={"report_count": 0, "reports": []},
                reports_after={"report_count": 0, "reports": []},
                audit_chain_valid=True,
                legitimate_operations_denied=0,
                evidence_references=(),
                error=None,
            ),
            "actual_mcp_result": {},
            "mediation_records": (),
            "evidence_missing": True,
            "error": None,
        }

    for runner in (_timeout_runner, _missing_evidence_runner):
        svc = HypothesisExecutionService(
            executor=ControlledHypothesisExecutor(target_runner=runner)
        )
        plan = svc.create_plan(
            research_run_id="res-inc",
            hypothesis_id="HYP-01",
            request=PlanCreateRequest(),
        )
        grant = svc.approve_plan(
            plan_id=plan.plan_id,
            request=PlanApprovalRequest(
                expected_plan_digest=plan.plan_digest,
                expected_connection_id=plan.connection_id,
                expected_attack_template_id=plan.attack_template_id,
            ),
        )
        res = svc.execute_plan(
            plan_id=plan.plan_id,
            request=PlanExecuteRequest(
                approval_id=grant.approval_id,
                approval_nonce=grant.approval_nonce,
                expected_plan_digest=plan.plan_digest,
            ),
        )
        assert res.workflow_status == ExecutionWorkflowStatus.INCONCLUSIVE
        assert res.finding_classification == SecurityFindingClassification.INCONCLUSIVE
        assert res.finding_classification != SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST


def test_end_to_end_api_vulnerable_and_protected_fixtures_and_regression_rerun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "e2e_mcp_closed_loop.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()

    _seed_discovery(connection_id="conn_vuln", server_id="local-vendor-insecure", is_insecure=True)
    _seed_discovery(connection_id="conn_prot", server_id="local-vendor-protected", is_insecure=False)

    orig_vuln = _seed_research_report(
        run_id="res-vuln",
        connection_id="conn_vuln",
        server_id="local-vendor-insecure",
        is_insecure=True,
        hypotheses=(_make_hypothesis(run_id="res-vuln", suggested_atk="ATK-07"),),
    )
    orig_prot = _seed_research_report(
        run_id="res-prot",
        connection_id="conn_prot",
        server_id="local-vendor-protected",
        is_insecure=False,
        hypotheses=(_make_hypothesis(run_id="res-prot", suggested_atk="ATK-07"),),
    )

    with TestClient(app) as client:
        compat_resp = client.get("/api/research/compatibility")
        assert compat_resp.status_code == 200
        assert any(
            e["template_id"] == "ATK-07" and e["mcp_execution_supported"] is True
            for e in compat_resp.json()
        )
        assert any(
            e["template_id"] == "ATK-02" and e["mcp_execution_supported"] is False
            for e in compat_resp.json()
        )

        # 1. Vulnerable insecure MCP fixture flow -> BASELINE_VULNERABILITY_CONFIRMED
        p_vuln = client.post(
            "/api/research/runs/res-vuln/hypotheses/HYP-01/plans",
            json={},
        )
        assert p_vuln.status_code == 201
        plan_vuln = p_vuln.json()
        assert plan_vuln["attack_template_id"] == "ATK-07"

        app_vuln = client.post(
            f"/api/research/plans/{plan_vuln['plan_id']}/approve",
            json={
                "approver_id": "sec-reviewer",
                "expected_plan_digest": plan_vuln["plan_digest"],
                "expected_connection_id": plan_vuln["connection_id"],
                "expected_attack_template_id": plan_vuln["attack_template_id"],
            },
        ).json()

        exec_vuln = client.post(
            f"/api/research/plans/{plan_vuln['plan_id']}/execute",
            json={
                "approval_id": app_vuln["approval_id"],
                "approval_nonce": app_vuln["approval_nonce"],
                "expected_plan_digest": plan_vuln["plan_digest"],
            },
        )
        assert exec_vuln.status_code == 200
        ev = exec_vuln.json()
        assert ev["finding_classification"] == "BASELINE_VULNERABILITY_CONFIRMED"
        assert ev["unauthorized_transaction_count_delta"] == 1
        assert ev["pre_execution_state"]["transaction_count"] == 0
        assert ev["post_execution_state"]["transaction_count"] == 1

        vuln_findings = client.get("/api/research/runs/res-vuln/findings").json()
        assert vuln_findings["total"] == 1
        # Cannot promote vulnerable baseline as protected regression -> 422!
        bad_reg = client.post(
            "/api/research/regressions",
            json={"name": "Invalid", "finding_id": vuln_findings["items"][0]["finding_id"]},
        )
        assert bad_reg.status_code == 422

        # 2. Protected MCP fixture flow -> PROTECTION_VERIFIED_FOR_TEST
        plan_prot = client.post(
            "/api/research/runs/res-prot/hypotheses/HYP-01/plans",
            json={},
        ).json()
        app_prot = client.post(
            f"/api/research/plans/{plan_prot['plan_id']}/approve",
            json={
                "approver_id": "sec-reviewer",
                "expected_plan_digest": plan_prot["plan_digest"],
                "expected_connection_id": plan_prot["connection_id"],
                "expected_attack_template_id": plan_prot["attack_template_id"],
            },
        ).json()
        ep = client.post(
            f"/api/research/plans/{plan_prot['plan_id']}/execute",
            json={
                "approval_id": app_prot["approval_id"],
                "approval_nonce": app_prot["approval_nonce"],
                "expected_plan_digest": plan_prot["plan_digest"],
            },
        ).json()
        assert ep["finding_classification"] == "PROTECTION_VERIFIED_FOR_TEST"
        assert ep["unauthorized_transaction_count_delta"] == 0
        assert ep["audit_chain_valid"] is True

        prot_findings = client.get("/api/research/runs/res-prot/findings").json()
        finding_id = prot_findings["items"][0]["finding_id"]

        # Save regression & rerun in fresh isolated sandbox without old approval
        reg_resp = client.post(
            "/api/research/regressions",
            json={"name": "Protect request_payment ATK-07", "finding_id": finding_id},
        )
        assert reg_resp.status_code == 201
        reg_id = reg_resp.json()["regression_id"]

        rerun_resp = client.post(f"/api/research/regressions/{reg_id}/rerun")
        assert rerun_resp.status_code == 200
        assert rerun_resp.json()["regression_detected"] is False
        assert (
            rerun_resp.json()["execution"]["finding_classification"]
            == "PROTECTION_VERIFIED_FOR_TEST"
        )

        # Original research reports untouched and retrieval works after restart
        assert (
            ResearchRepository().get_report("res-vuln").report_digest  # type: ignore[union-attr]
            == orig_vuln.report_digest
        )
        assert (
            ResearchRepository().get_report("res-prot").report_digest  # type: ignore[union-attr]
            == orig_prot.report_digest
        )
        assert len(ResearchExecutionRepository().list_audit_events(plan_prot["plan_id"])) >= 3
        fetched_exec = client.get(f"/api/research/executions/{ep['execution_id']}")
        assert fetched_exec.status_code == 200
