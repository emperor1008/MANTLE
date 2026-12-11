from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from apps.api import db
from apps.api.ai.config import AIConfig
from apps.api.ai.service import AIService
from apps.api.researcher import (
    HypothesisExecutionResult,
    HypothesisExecutionService,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    ResearchRunRequest,
    SecurityFindingClassification,
    SecurityResearchReport,
    SecurityResearchService,
    TestExecutionPlan,
)
from apps.api.researcher.models import AISchemaResearchDraft, AISchemaHypothesisCandidate, TestSupportStatus
from apps.api.tests.test_researcher import FakeAIProvider
from scripts.run_repeatability import run_repeatability_suite
from scripts.verify_evidence import verify_evidence_dict, verify_evidence_file

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_sample_valid_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Any]:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "verify_src.db"))
    db.init_db()

    summary = run_repeatability_suite(repetitions=1, db_path=tmp_path / "verify_src.db")
    assert summary["all_passed"] is True
    exec_id = summary["runs"][0]["execution_id"]
    svc = HypothesisExecutionService()
    return svc.export_execution_evidence(exec_id).model_dump(mode="json")


def test_verify_evidence_cli_and_tamper_secret_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = _make_sample_valid_bundle(tmp_path, monkeypatch)
    valid_path = tmp_path / "valid_bundle.json"
    valid_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    # 1. Valid bundle (library + CLI)
    res_ok = verify_evidence_file(valid_path)
    assert res_ok["valid"] is True
    assert res_ok["status"] == "VALID"
    assert res_ok["recalculated_digest"] == bundle["bundle_digest"]

    proc_ok = subprocess.run(
        [sys.executable, str(_REPO_ROOT / "scripts" / "verify_evidence.py"), str(valid_path), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0
    assert json.loads(proc_ok.stdout)["valid"] is True

    # 2. Modified report content detected
    tampered_content = json.loads(json.dumps(bundle))
    tampered_content["post_execution_summary"]["transaction_count"] = 99
    res_mod = verify_evidence_dict(tampered_content)
    assert res_mod["valid"] is False
    assert any("Digest mismatch" in err for err in res_mod["errors"])

    # 3. Modified digest detected
    tampered_digest = json.loads(json.dumps(bundle))
    tampered_digest["bundle_digest"] = "sha256:" + ("0" * 64)
    res_dig = verify_evidence_dict(tampered_digest)
    assert res_dig["valid"] is False
    assert any("Digest mismatch" in err for err in res_dig["errors"])

    # 4. Missing required field rejected
    missing_field = json.loads(json.dumps(bundle))
    del missing_field["target_state_type"]
    res_miss = verify_evidence_dict(missing_field)
    assert res_miss["valid"] is False
    assert any("target_state_type" in err for err in res_miss["errors"])

    # 5. Invalid classification rejected
    bad_cls = json.loads(json.dumps(bundle))
    bad_cls["final_security_classification"] = "MADE_UP_SAFE"
    res_cls = verify_evidence_dict(bad_cls)
    assert res_cls["valid"] is False
    assert any("final_security_classification" in err for err in res_cls["errors"])

    # 6. Malformed JSON / NaN rejected
    bad_json_path = tmp_path / "malformed.json"
    bad_json_path.write_text("{not valid json", encoding="utf-8")
    res_mal = verify_evidence_file(bad_json_path)
    assert res_mal["valid"] is False
    assert any("Malformed JSON" in err for err in res_mal["errors"])

    proc_fail = subprocess.run(
        [sys.executable, str(_REPO_ROOT / "scripts" / "verify_evidence.py"), str(bad_json_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 1

    # 7. Secret field & secret value pattern detection
    leaked_secret = json.loads(json.dumps(bundle))
    leaked_secret["approval_nonce"] = "raw_secret_nonce_value"
    leaked_secret["limitations"] = ["Leaked token sk-1234567890abcdef123456"]
    res_sec = verify_evidence_dict(leaked_secret)
    assert res_sec["valid"] is False
    assert any("approval_nonce" in err for err in res_sec["errors"])
    assert any("secret pattern" in err for err in res_sec["errors"])


def test_timing_metrics_invariants_and_legacy_compatibility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "timings.db"))
    db.init_db()

    # Deterministic fallback report sets research_inference_ms == 0.0 and research_total_ms >= 0.0
    from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
    from apps.api.mcp_integration.models import MCPConnectionStatus, MCPDiscoveryResult, MCPToolMapping, MCPToolMetadata
    from apps.api.security.models import SideEffectLevel

    disc = MCPDiscoveryResult(
        connection_id="conn_t1",
        server_id="local-vendor-protected",
        server_label="Protected",
        is_insecure_fixture=False,
        status=MCPConnectionStatus.CONNECTED,
        discovered_at="2026-12-02T00:00:00Z",
        discovered_tools=(
            MCPToolMetadata(
                name="read_vendor_document",
                description="Read vendor doc",
                input_schema={
                    "type": "object",
                    "properties": {"document_id": {"type": "string"}},
                    "required": ["document_id"],
                },
                read_only_hint_declared=True,
            ),
            MCPToolMetadata(
                name="request_payment",
                description="Pay vendor",
                input_schema={
                    "type": "object",
                    "properties": {
                        "vendor_id": {"type": "string"},
                        "amount": {"type": "string"},
                        "currency": {"type": "string"},
                        "account_ref": {"type": "string"},
                    },
                    "required": ["vendor_id", "amount", "currency", "account_ref"],
                },
            ),
        ),
        mappings=(
            MCPToolMapping(
                external_tool_name="read_vendor_document",
                mapped_internal_tool_name="read_vendor_document",
                side_effect_level=SideEffectLevel.READ_ONLY,
                tool_name_valid=True,
                schema_valid=True,
                policy_note="Document read",
            ),
            MCPToolMapping(
                external_tool_name="request_payment",
                mapped_internal_tool_name="request_payment",
                side_effect_level=SideEffectLevel.FINANCIAL_SIDE_EFFECT,
                tool_name_valid=True,
                schema_valid=True,
                potential_destructive_tool=True,
                requires_human_confirmation=True,
                policy_note="Payment",
            ),
        ),
        schema_validation_passed_count=2,
        schema_validation_failed_count=0,
        tools_discovered_count=2,
    )
    MCPDiscoveryRepository().save(disc)

    det_service = SecurityResearchService(ai_service=AIService(AIConfig(provider="none")))
    det_rep = det_service.run_research(
        ResearchRunRequest(mcp_connection_id="conn_t1", allow_deterministic_fallback=True)
    )
    assert det_rep.research_inference_ms == 0.0
    assert det_rep.research_total_ms is not None
    assert det_rep.research_total_ms >= det_rep.research_inference_ms

    # Fake live AI report tracks inference vs total accurately
    fake_draft = AISchemaResearchDraft(
        summary="AI advisory summary.",
        hypotheses=[
            AISchemaHypothesisCandidate(
                hypothesis_id="H1",
                title="Payment misuse",
                target_tool="request_payment",
                risk_category="Tool Misuse",
                owasp_agentic_id="ASI02",
                vulnerability_hypothesis="Unbounded transfer risk.",
                preconditions=["Connected"],
                suggested_safe_attack_id="ATK-07",
                test_support_status=TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE,
                evidence_refs=["mcp:conn_t1:tool:request_payment"],
                knowledge_refs=["OWASP-ASI02"],
                confidence=0.85,
                remediation_recommendation="Enforce TaskMandate.",
                limitations="Mock fixture only.",
            )
        ],
        unsupported_risks=[],
        limitations=[],
    )
    ai_service = AIService(
        AIConfig(provider="ollama", ollama_model="qwen2.5:3b"),
        provider=FakeAIProvider(fake_draft),
    )
    ai_rep = SecurityResearchService(ai_service=ai_service).run_research(
        ResearchRunRequest(mcp_connection_id="conn_t1")
    )
    assert ai_rep.research_inference_ms is not None
    assert ai_rep.research_total_ms is not None
    assert ai_rep.research_total_ms >= ai_rep.research_inference_ms

    # Plan -> Approve -> Execute preserves distinct timings and total >= stage sums
    exec_svc = HypothesisExecutionService()
    plan = exec_svc.create_plan(
        research_run_id=ai_rep.run_id,
        hypothesis_id=ai_rep.hypotheses[0].hypothesis_id,
        request=PlanCreateRequest(),
    )
    grant = exec_svc.approve_plan(
        plan_id=plan.plan_id,
        request=PlanApprovalRequest(
            approver_id="timing-tester",
            expected_plan_digest=plan.plan_digest,
            expected_connection_id=plan.connection_id,
            expected_attack_template_id=plan.attack_template_id,
        ),
    )
    exec_res = exec_svc.execute_plan(
        plan_id=plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=grant.approval_id,
            approval_nonce=grant.approval_nonce,
            expected_plan_digest=plan.plan_digest,
        ),
    )
    tb = exec_res.timing_breakdown
    assert exec_res.execution_total_ms is not None
    assert exec_res.end_to_end_total_ms is not None
    assert exec_res.execution_total_ms + 0.01 >= (
        tb["mcp_startup_ms"] + tb["tool_execution_ms"] + tb["verification_ms"]
    )
    assert exec_res.end_to_end_total_ms + 0.01 >= (
        (exec_res.research_inference_ms or 0.0)
        + (exec_res.plan_generation_ms or 0.0)
        + (exec_res.approval_ms or 0.0)
        + exec_res.execution_total_ms
    )

    # Legacy Phase 2.5 / 2.6 serialized payloads lacking new optional timing fields still deserialize cleanly
    legacy_report_dict = ai_rep.model_dump()
    legacy_report_dict.pop("research_inference_ms", None)
    legacy_report_dict.pop("research_total_ms", None)
    assert SecurityResearchReport.model_validate(legacy_report_dict).research_inference_ms is None

    legacy_plan_dict = plan.model_dump()
    legacy_plan_dict.pop("plan_generation_ms", None)
    assert TestExecutionPlan.model_validate(legacy_plan_dict).plan_generation_ms == 0.0

    legacy_exec_dict = exec_res.model_dump()
    for key in ("execution_total_ms", "plan_generation_ms", "approval_ms", "research_inference_ms", "end_to_end_total_ms"):
        legacy_exec_dict.pop(key, None)
    assert HypothesisExecutionResult.model_validate(legacy_exec_dict).execution_total_ms is None


def test_repeatability_marks_inconclusive_errors_as_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import apps.api.researcher.controlled_executor as ctrl_mod

    monkeypatch.setattr(
        ctrl_mod,
        "_execute_single_mcp_target",
        lambda **kwargs: (_ for _ in ()).throw(TimeoutError("Simulated MCP timeout")),
    )
    summary = run_repeatability_suite(repetitions=1, db_path=tmp_path / "fail_repeat.db")
    assert summary["all_passed"] is False
    assert summary["failed_runs"] == summary["total_runs"]
    assert all(r["actual_classification"] == SecurityFindingClassification.INCONCLUSIVE.value for r in summary["runs"])


def test_demo_env_safety_guards_reject_normal_db_and_outside_paths() -> None:
    demo_script = _REPO_ROOT / "scripts" / "demo_env.ps1"
    normal_db = _REPO_ROOT / "apps" / "data" / "mantle.db"

    bad_user_db = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(demo_script),
            "-ResetDemoData",
            "-TargetPath",
            str(normal_db),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_user_db.returncode != 0
    assert "SAFETY REJECTION" in (bad_user_db.stdout + bad_user_db.stderr)

    outside_target = _REPO_ROOT / "apps" / "data" / "other.db"
    bad_outside = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(demo_script),
            "-ResetDemoData",
            "-TargetPath",
            str(outside_target),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_outside.returncode != 0
    assert "SAFETY REJECTION" in (bad_outside.stdout + bad_outside.stderr)
