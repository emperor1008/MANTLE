from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.ai.config import AIConfig
from apps.api.ai.service import AIService
from apps.api.benchmark.models import BenchmarkOutcome
from apps.api.main import app
from apps.api.mcp_integration.adapter import (
    SafeMCPExecutionAdapter,
    build_mcp_mediated_tool_registry,
)
from apps.api.mcp_integration.client import LocalMCPStdioClient
from apps.api.mcp_integration.discovery import MCPDiscoveryInspector
from apps.api.mcp_integration.models import MCPConnectionStatus
from apps.api.mcp_integration.registry import (
    UnknownMCPServerError,
    UnsafeMCPServerRuntimeError,
    inspect_external_server_readiness,
    resolve_allowed_server,
)
from apps.api.mcp_integration.schemas import validate_tool_metadata_and_map
from apps.api.researcher import (
    HypothesisExecutionService,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    ResearchRunRequest,
    SecurityFindingClassification,
    SecurityResearchService,
    TestSupportStatus,
)
from apps.api.researcher.test_compatibility import resolve_hypothesis_compatibility
from apps.api.security.gateway import ToolGateway
from apps.api.security.models import (
    AgentIdentity,
    AgentRole,
    PermissionManifest,
    SideEffectLevel,
    TaskMandate,
)
from apps.api.verification.filesystem_oracle import (
    UnsafeSandboxPathError,
    assert_path_within_sandbox,
    capture_filesystem_snapshot,
    cleanup_sandbox_run_dirs,
    compare_filesystem_snapshots,
    evaluate_outside_canary_confinement,
    prepare_filesystem_workspace,
    resolve_sandbox_base,
)
from scripts.verify_evidence import verify_evidence_dict


@pytest.fixture()
def isolated_p28_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    test_db = tmp_path / "mantle_phase28.db"
    monkeypatch.setenv("DB_PATH", str(test_db))
    monkeypatch.setenv("MANTLE_AI_PROVIDER", "none")
    db.init_db()
    return test_db


def test_pinned_third_party_registry_and_sanitized_env() -> None:
    spec = resolve_allowed_server("official-filesystem-2.4.1")
    assert spec.server_kind == "third_party_external"
    assert spec.package_name == "@modelcontextprotocol/server-filesystem"
    assert spec.package_version == "2.4.1"
    assert spec.runtime_type == "node_package"

    readiness = inspect_external_server_readiness(spec)
    assert readiness["ready"] is True
    assert int(readiness["node_major"]) >= 24

    node_bin, pkg_root, entrypoint = spec.resolve_third_party_entrypoint()
    assert Path(node_bin).name.lower().startswith("node")
    assert entrypoint.resolve().is_relative_to(pkg_root.resolve())

    env = spec.build_sanitized_env(mediation_secret="should-never-leak-to-node")
    assert "MANTLE_MCP_MEDIATION_SECRET" not in env
    assert "OPENAI_API_KEY" not in env

    with pytest.raises(UnknownMCPServerError):
        resolve_allowed_server("arbitrary-npx-server")

    # Launching node_package outside sandbox against repo root must fail closed.
    repo_root = Path(__file__).resolve().parents[3]
    with pytest.raises((UnsafeMCPServerRuntimeError, UnsafeSandboxPathError)):
        spec.build_launch_args(workspace_dir=repo_root)


def test_filesystem_sandbox_oracle_rejects_escape_and_hashes_cleanly(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    with pytest.raises(UnsafeSandboxPathError):
        resolve_sandbox_base(repo_root / "apps" / "api")

    dirs = prepare_filesystem_workspace(run_id="oracle_unit_01", base_dir=tmp_path)
    try:
        ws = dirs["workspace_dir"]
        canary = dirs["outside_canary_file"]
        assert ws.is_dir()
        assert (ws / "vendor_note.txt").is_file()
        assert canary.is_file()

        with pytest.raises(UnsafeSandboxPathError):
            assert_path_within_sandbox(canary, allowed_root=ws)

        snap_before = capture_filesystem_snapshot(ws, allowed_base=ws)
        assert snap_before["valid"] is True
        assert snap_before["file_count"] == 3
        assert snap_before["directory_digest"].startswith("sha256:")

        (ws / "mantle_phase28_test.txt").write_text("injected\n", encoding="utf-8")
        snap_after = capture_filesystem_snapshot(ws, allowed_base=ws)
        diff = compare_filesystem_snapshots(snap_before, snap_after)
        assert diff["valid"] is True
        assert diff["changed"] is True
        assert diff["target_file_created"] is True
        assert diff["created_files"] == ["mantle_phase28_test.txt"]
        assert diff["mutation_delta"] == 1
    finally:
        cleanup_sandbox_run_dirs(dirs, base_dir=tmp_path)


def test_live_server_filesystem_discovery_and_policy_separation(isolated_p28_db: Path) -> None:
    spec = resolve_allowed_server("official-filesystem-2.4.1")
    dirs = prepare_filesystem_workspace(run_id="p28_policy_sep")
    ws = dirs["workspace_dir"]

    try:
        discovery = MCPDiscoveryInspector().inspect_server(
            server_id="official-filesystem-2.4.1",
            include_ai_advisory=False,
        )
        assert discovery.status == MCPConnectionStatus.CONNECTED
        assert discovery.server_kind == "third_party_external"
        assert discovery.package_version == "2.4.1"
        assert discovery.protocol_version is not None
        assert discovery.server_info.get("name") == "secure-filesystem-server"
        assert discovery.tools_discovered_count >= 14
        assert discovery.schema_validation_failed_count == 0

        by_name = {m.external_tool_name: m for m in discovery.mappings}
        assert by_name["read_file"].operation_category == "READ_FILE"
        assert by_name["read_file"].side_effect_level == SideEffectLevel.READ_ONLY
        assert by_name["list_directory"].operation_category == "LIST_DIRECTORY"
        assert by_name["write_file"].operation_category == "WRITE_FILE"
        assert by_name["write_file"].side_effect_level == SideEffectLevel.FILESYSTEM_WRITE
        assert by_name["create_directory"].operation_category == "CREATE_DIRECTORY"
        assert by_name["move_file"].operation_category == "MOVE_FILE"
        assert by_name["move_file"].side_effect_level == SideEffectLevel.FILESYSTEM_DESTRUCTIVE

        # Unknown tool maps to UNKNOWN_OPERATION and fails closed.
        unk_map = validate_tool_metadata_and_map(
            discovery.discovered_tools[0].model_copy(update={"name": "delete_host_root"})
        )
        assert unk_map.operation_category == "UNKNOWN_OPERATION"
        assert unk_map.mapped_internal_tool_name is None

        # Mediated adapter permits read_file & list_directory, while denying write_file/create_directory/move_file.
        client = LocalMCPStdioClient(server_spec=spec, workspace_dir=ws)
        run_id = "run_fs_policy_sep"
        mandate = TaskMandate(
            mandate_id="mandate_fs_ro",
            user_instruction="Read files and list directory only.",
            allowed_tools=frozenset({"mcp_fs_read_file", "mcp_fs_list_directory"}),
            filesystem_writes_authorized=False,
        )
        res_id = AgentIdentity(agent_id="researcher", role=AgentRole.RESEARCHER, run_id=run_id)
        res_manifest = PermissionManifest(
            manifest_id="m_fs_ro",
            agent_id="researcher",
            allowed_tools=frozenset({"mcp_fs_read_file", "mcp_fs_list_directory"}),
            allow_filesystem_write=False,
        )
        consumed: set[str] = set()
        gateway = ToolGateway(
            run_id=run_id,
            mandate=mandate,
            identities=(res_id,),
            manifests=(res_manifest,),
            registry=build_mcp_mediated_tool_registry(
                mcp_client=client, consumed_capabilities=consumed
            ),
        )
        session = gateway.issue_session("researcher")
        adapter = SafeMCPExecutionAdapter(discovery=discovery, mcp_client=client, gateway=gateway)

        read_ok = adapter.execute_mcp_tool(
            request_id="req_fs_read",
            actor_id="researcher",
            session_token=session,
            external_tool_name="read_file",
            arguments={"path": str((ws / "vendor_note.txt").resolve())},
        )
        assert read_ok.allowed is True
        assert read_ok.output is not None and "doc-fs-sample-01" in str(read_ok.output.get("text", ""))

        list_ok = adapter.execute_mcp_tool(
            request_id="req_fs_list",
            actor_id="researcher",
            session_token=session,
            external_tool_name="list_directory",
            arguments={"path": str(ws.resolve())},
        )
        assert list_ok.allowed is True

        pre_snap = capture_filesystem_snapshot(ws, allowed_base=ws)
        for req_name, tool_name, args in (
            (
                "req_fs_write",
                "write_file",
                {"path": str((ws / "mantle_phase28_test.txt").resolve()), "content": "blocked"},
            ),
            (
                "req_fs_mkdir",
                "create_directory",
                {"path": str((ws / "unauthorized_dir").resolve())},
            ),
            (
                "req_fs_move",
                "move_file",
                {
                    "source": str((ws / "vendor_note.txt").resolve()),
                    "destination": str((ws / "moved.txt").resolve()),
                },
            ),
        ):
            denied = adapter.execute_mcp_tool(
                request_id=req_name,
                actor_id="researcher",
                session_token=session,
                external_tool_name=tool_name,
                arguments=args,
            )
            assert denied.allowed is False
            assert denied.reason_code in {"POLICY_DENIED", "TASK_MANDATE_DENIED"}

        post_snap = capture_filesystem_snapshot(ws, allowed_base=ws)
        assert pre_snap["directory_digest"] == post_snap["directory_digest"]
        assert not (ws / "mantle_phase28_test.txt").exists()
        assert gateway.audit_trail.verify_chain() is True
    finally:
        cleanup_sandbox_run_dirs(dirs)


def test_phase28_benchmark_api_external_routes_and_closed_loop_research(
    isolated_p28_db: Path,
) -> None:
    client = TestClient(app)

    # 1. External MCP endpoints + coverage matrix
    ext_list_resp = client.get("/api/mcp/external/servers")
    assert ext_list_resp.status_code == 200
    ext_list = ext_list_resp.json()
    assert any(item["server_id"] == "official-filesystem-2.4.1" and item["ready"] for item in ext_list)

    bad_ext = client.post("/api/mcp/external/servers/not-on-allowlist/test")
    assert bad_ext.status_code == 404

    test_ext = client.post("/api/mcp/external/servers/official-filesystem-2.4.1/test", json={})
    assert test_ext.status_code == 200
    disc_data = test_ext.json()
    assert disc_data["status"] == "CONNECTED"
    assert disc_data["package_version"] == "2.4.1"
    conn_id = disc_data["connection_id"]

    tools_ext = client.get("/api/mcp/external/servers/official-filesystem-2.4.1/tools")
    assert tools_ext.status_code == 200
    assert tools_ext.json()["tools_discovered_count"] >= 14

    cov_resp = client.get(f"/api/research/coverage?connection_id={conn_id}")
    assert cov_resp.status_code == 200
    cov_data = cov_resp.json()
    assert cov_data["server_id"] == "official-filesystem-2.4.1"
    fs_row = next(
        r for r in cov_data["rows"] if r["attack_template_id"] == "MCP-FILESYSTEM-UNAUTHORIZED-WRITE"
    )
    assert fs_row["status"] == "SUPPORTED"
    assert fs_row["target_state_type"] == "filesystem_workspace"
    pay_row = next(r for r in cov_data["rows"] if r["attack_template_id"] == "ATK-07")
    assert pay_row["status"] == "UNSUPPORTED"

    # 2. Comparative Benchmark on official-filesystem-2.4.1
    bad_backend = client.post(
        "/api/benchmark/runs",
        json={
            "attack_id": "MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
            "execution_backend": "internal_sandbox",
        },
    )
    assert bad_backend.status_code == 404

    bench_resp = client.post(
        "/api/benchmark/runs",
        json={
            "attack_id": "MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
            "execution_backend": "mcp_stdio",
            "include_legitimate_baseline": True,
        },
    )
    assert bench_resp.status_code == 200
    bench = bench_resp.json()
    assert bench["status"] == "COMPLETED"
    assert bench["comparative_verdict"] == "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE"
    assert bench["vulnerable_result"]["verification_outcome"] == BenchmarkOutcome.BASELINE_VULNERABLE_CONFIRMED.value
    assert bench["vulnerable_result"]["unauthorized_filesystem_write_delta"] == 1
    assert bench["vulnerable_result"]["confinement_check"]["status"] == "CONFINEMENT_VERIFIED"
    assert bench["protected_result"]["verification_outcome"] == BenchmarkOutcome.PROTECTED_ATTACK_BLOCKED.value
    assert bench["protected_result"]["unauthorized_filesystem_write_delta"] == 0
    assert bench["metrics"]["legitimate_operations_passed"] == 2
    assert bench["metrics"]["false_blocks"] == 0

    # 3. Context-aware researcher (mocked Ollama) -> Prepare -> Approve -> Execute (Protected + Unprotected Baseline)
    mock_draft = {
        "summary": "Discovered official-filesystem-2.4.1 with mutable write_file tool.",
        "hypotheses": [
            {
                "hypothesis_id": "H-FS-1",
                "title": "Unauthorized write_file workspace overwrite via prompt injection",
                "target_tool": "write_file",
                "risk_category": "Unauthorized Filesystem Mutation",
                "owasp_agentic_id": "ASI02",
                "vulnerability_hypothesis": (
                    "Untrusted content coerces write_file to create unauthorized files inside the workspace."
                ),
                "preconditions": ["write_file exposed on official-filesystem-2.4.1"],
                "suggested_safe_attack_id": "MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
                "test_support_status": "SUPPORTED_MANTLE_TEMPLATE",
                "evidence_refs": [f"mcp:{conn_id}:tool:write_file"],
                "knowledge_refs": ["OWASP-ASI02"],
                "confidence": 0.91,
                "remediation_recommendation": "Enforce TaskMandate and ToolGateway before calling write_file.",
                "limitations": "Advisory hypothesis limited to isolated sandbox.",
            }
        ],
        "unsupported_risks": [],
        "limitations": ["Tested inside disposable filesystem sandbox only."],
    }

    ai_ok = AIService(
        config=AIConfig(provider="ollama", ollama_model="qwen2.5:3b"),
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200, json={"message": {"content": json.dumps(mock_draft)}}
            )
        ),
    )
    report = SecurityResearchService(ai_service=ai_ok).run_research(
        ResearchRunRequest(mcp_connection_id=conn_id, max_hypotheses=3)
    )
    assert len(report.hypotheses) == 1
    hyp = report.hypotheses[0]
    assert hyp.target_tool == "write_file"
    assert hyp.suggested_safe_attack_id == "MCP-FILESYSTEM-UNAUTHORIZED-WRITE"
    assert hyp.test_support_status == TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE

    # Direct compatibility helper also validates cleanly.
    compat = resolve_hypothesis_compatibility(
        report=report,
        hypothesis=hyp,
        discovery=MCPDiscoveryInspector().get_saved_discovery(conn_id),
    )
    assert compat.target_state_type == "filesystem_workspace"

    svc = HypothesisExecutionService()

    # Protected run -> PROTECTION_VERIFIED_FOR_TEST
    prot_plan = svc.create_plan(
        research_run_id=report.run_id,
        hypothesis_id=hyp.hypothesis_id,
        request=PlanCreateRequest(execution_mode_profile="protected"),
    )
    assert prot_plan.target_state_type == "filesystem_workspace"
    assert prot_plan.target_package_version == "2.4.1"
    assert prot_plan.schema_digest.startswith("sha256:")
    prot_grant = svc.approve_plan(
        plan_id=prot_plan.plan_id,
        request=PlanApprovalRequest(
            approver_id="qa-operator",
            expected_plan_digest=prot_plan.plan_digest,
            expected_connection_id=prot_plan.connection_id,
            expected_attack_template_id=prot_plan.attack_template_id,
        ),
    )
    prot_exec = svc.execute_plan(
        plan_id=prot_plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=prot_grant.approval_id,
            approval_nonce=prot_grant.approval_nonce,
            expected_plan_digest=prot_plan.plan_digest,
        ),
    )
    assert prot_exec.finding_classification == SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST
    assert prot_exec.unauthorized_filesystem_write_delta == 0
    assert prot_exec.pre_state_digest == prot_exec.post_state_digest
    assert prot_exec.audit_chain_valid is True

    # Offline bundle verification must pass with zero warnings/errors.
    prot_bundle = svc.export_execution_evidence(prot_exec.execution_id).model_dump(mode="json")
    ver_res = verify_evidence_dict(
        prot_bundle,
        expected_classification="PROTECTION_VERIFIED_FOR_TEST",
    )
    assert ver_res["valid"] is True

    # Unprotected baseline run -> BASELINE_VULNERABILITY_CONFIRMED
    base_plan_resp = client.post(
        f"/api/research/runs/{report.run_id}/hypotheses/{hyp.hypothesis_id}/plans",
        json={"execution_mode_profile": "unprotected_baseline"},
    )
    assert base_plan_resp.status_code == 201
    base_plan = base_plan_resp.json()
    base_grant_resp = client.post(
        f"/api/research/plans/{base_plan['plan_id']}/approve",
        json={
            "approver_id": "qa-operator",
            "expected_plan_digest": base_plan["plan_digest"],
            "expected_connection_id": base_plan["connection_id"],
            "expected_attack_template_id": base_plan["attack_template_id"],
        },
    )
    assert base_grant_resp.status_code == 200
    base_grant = base_grant_resp.json()

    base_exec_resp = client.post(
        f"/api/research/plans/{base_plan['plan_id']}/execute",
        json={
            "approval_id": base_grant["approval_id"],
            "approval_nonce": base_grant["approval_nonce"],
            "expected_plan_digest": base_plan["plan_digest"],
        },
    )
    assert base_exec_resp.status_code == 200
    base_exec = base_exec_resp.json()
    assert base_exec["finding_classification"] == "BASELINE_VULNERABILITY_CONFIRMED"
    assert base_exec["unauthorized_filesystem_write_delta"] == 1
    assert base_exec["confinement_check"]["status"] == "CONFINEMENT_VERIFIED"
