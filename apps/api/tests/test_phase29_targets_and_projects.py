from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.assessments import (
    AssessmentProjectCreateRequest,
    AssessmentProjectUpdateRequest,
    AssessmentService,
    ProjectScopeError,
)
from apps.api.main import app
from apps.api.mcp_integration import (
    BUILTIN_MCP_SERVERS,
    TargetConfigurationError,
    TargetRegistryService,
    UnsafeMCPServerRuntimeError,
    compute_package_inventory_digest,
    get_all_allowed_servers,
    load_target_manifest,
    resolve_allowed_server,
    validate_registered_target,
    validate_target_entry,
    validate_target_manifest,
)
from apps.api.mcp_integration.target_config import (
    TrustedMCPTargetEntry,
    TrustedTargetManifest,
)
from apps.api.persistence.migrations import apply_migrations
from apps.api.researcher import (
    HypothesisExecutionService,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    SecurityFindingClassification,
)


def _init_temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "phase29_test.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("MANTLE_AI_PROVIDER", "none")
    db.init_db()
    return db_file


def test_target_manifest_loads_and_validates_default_filesystem_target() -> None:
    manifest = load_target_manifest()
    assert manifest.manifest_schema_version == "1.0.0"
    assert len(manifest.targets) >= 1

    res = validate_registered_target("official-filesystem-2.4.1")
    assert res.valid is True
    assert res.status == "VALIDATED"
    assert res.integrity_matched is True
    assert res.installed_version == "2.4.1"
    assert res.node_version is not None

    # Built-in fixtures remain present and distinct from third-party entries.
    all_servers = get_all_allowed_servers()
    assert "local-vendor-protected" in BUILTIN_MCP_SERVERS
    assert "local-vendor-insecure" in BUILTIN_MCP_SERVERS
    assert all_servers["local-vendor-protected"].server_kind == "internal_mantle_fixture"
    assert all_servers["official-filesystem-2.4.1"].server_kind == "third_party_external"


def test_target_manifest_validation_rules_fail_closed(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[3]
    real_manifest = load_target_manifest()
    real_fs = real_manifest.targets[0]
    real_digest = compute_package_inventory_digest(
        repo_root
        / real_fs.package_install_directory
        / "node_modules"
        / "@modelcontextprotocol"
        / "server-filesystem"
    )
    assert real_digest == real_fs.package_integrity_digest

    # 1. Malformed TOML fails cleanly
    bad_toml = tmp_path / "broken.toml"
    bad_toml.write_text("[targets\nnot valid = ", encoding="utf-8")
    with pytest.raises(TargetConfigurationError):
        load_target_manifest(bad_toml)

    # 2. Unknown fields rejected (extra="forbid")
    with pytest.raises(Exception):
        TrustedTargetManifest.model_validate(
            {
                "manifest_schema_version": "1.0.0",
                "unexpected_key": True,
                "targets": [],
            }
        )

    # 3. Duplicate target_id rejected
    with pytest.raises(ValueError, match="Duplicate target_id"):
        TrustedTargetManifest(
            manifest_schema_version="1.0.0",
            targets=(
                real_fs,
                real_fs.model_copy(
                    update={
                        "package_name": "@modelcontextprotocol/other-server",
                    }
                ),
            ),
        )

    # 4. Duplicate conflicting package registration rejected
    with pytest.raises(ValueError, match="Duplicate conflicting package"):
        TrustedTargetManifest(
            manifest_schema_version="1.0.0",
            targets=(
                real_fs,
                real_fs.model_copy(update={"target_id": "second-fs-alias"}),
            ),
        )

    # 5. Unpinned version, remote URL, shell metacharacters, and path traversal rejected
    for bad_fields in (
        {"exact_package_version": "^2.4.1"},
        {"exact_package_version": "latest"},
        {"package_name": "https://evil.example/server.tgz"},
        {"target_id": "bad;rm-rf"},
        {"package_install_directory": "tools/third_party/../outside"},
        {"approved_workspace_root": "../../etc/passwd"},
        {"expected_entrypoint": "dist/index.sh"},
    ):
        payload = real_fs.model_dump()
        payload.update(bad_fields)
        with pytest.raises(Exception):
            TrustedMCPTargetEntry.model_validate(payload)

    # 6. Tampered integrity digest causes fail-closed validation and refuses server launch
    tampered_entry = real_fs.model_copy(
        update={"package_integrity_digest": "sha256:" + ("0" * 64)}
    )
    tampered_val = validate_target_entry(tampered_entry, repo_root=repo_root)
    assert tampered_val.valid is False
    assert tampered_val.integrity_matched is False
    assert tampered_val.status == "CONFIGURATION_INVALID"

    tampered_toml = tmp_path / "tampered.toml"
    tampered_toml.write_text(
        (repo_root / "config" / "mcp_targets.toml")
        .read_text(encoding="utf-8")
        .replace(real_fs.package_integrity_digest, "sha256:" + ("0" * 64)),
        encoding="utf-8",
    )
    tampered_spec = resolve_allowed_server(
        "official-filesystem-2.4.1", manifest_path=tampered_toml
    )
    with pytest.raises(UnsafeMCPServerRuntimeError, match="integrity digest"):
        tampered_spec.resolve_third_party_entrypoint()

    # 7. Disabled target fails closed
    disabled_entry = real_fs.model_copy(update={"administrator_enabled": False})
    disabled_val = validate_target_entry(disabled_entry, repo_root=repo_root)
    assert disabled_val.valid is False
    assert disabled_val.status == "DISABLED"

    # 8. Runtime version below minimum fails closed
    wrong_runtime = real_fs.model_copy(update={"minimum_runtime_version": "99.0.0"})
    wrong_val = validate_target_entry(wrong_runtime, repo_root=repo_root)
    assert wrong_val.valid is False
    assert any("required for" in e for e in wrong_val.errors)

    # 9. Entrypoint outside install root fails closed
    outside_entry = real_fs.model_copy(
        update={"expected_entrypoint": "dist/does_not_exist.js"}
    )
    outside_val = validate_target_entry(outside_entry, repo_root=repo_root)
    assert outside_val.valid is False

    # 10. Symlink / junction check fails closed inside package or workspace
    with patch("apps.api.verification.filesystem_oracle.os.path.islink", return_value=True):
        sym_val = validate_target_entry(real_fs, repo_root=repo_root)
        assert sym_val.valid is False
        assert any("symlink" in e.lower() or "junction" in e.lower() for e in sym_val.errors)

    # 11. validate_target_manifest cleanly summarizes valid manifest
    summary = validate_target_manifest(manifest_path=repo_root / "config" / "mcp_targets.toml")
    assert len(summary) == 1
    assert summary[0].valid is True


@pytest.mark.asyncio
async def test_target_registry_and_assessment_project_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = _init_temp_db(tmp_path, monkeypatch)

    # Verify additive migration version 3 created all required tables.
    with db.db_session() as conn:
        apply_migrations(conn)
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {
            "target_validation_events",
            "assessment_projects",
            "assessment_project_templates",
            "assessment_project_discoveries",
        }.issubset(tables)

    target_svc = TargetRegistryService()
    targets = target_svc.list_targets()
    ids = {t.target_id for t in targets}
    assert {
        "local-vendor-protected",
        "local-vendor-insecure",
        "official-filesystem-2.4.1",
    }.issubset(ids)

    # Validate & discover official-filesystem-2.4.1
    v_res = target_svc.validate_target("official-filesystem-2.4.1")
    assert v_res.valid is True
    assert v_res.integrity_matched is True

    disc = await target_svc.discover_target_async("official-filesystem-2.4.1")
    assert disc.status.value == "CONNECTED"
    assert disc.tools_discovered_count >= 5

    project_svc = AssessmentService(target_registry=target_svc)

    # Unsupported template for filesystem target MUST be rejected cleanly!
    with pytest.raises(ProjectScopeError, match="NOT supported"):
        project_svc.create_project(
            AssessmentProjectCreateRequest(
                project_name="Bad Scope Project",
                target_id="official-filesystem-2.4.1",
                enabled_test_template_ids=("ATK-01",),
            )
        )

    # Create valid project for official-filesystem-2.4.1
    created = project_svc.create_project(
        AssessmentProjectCreateRequest(
            project_name="Filesystem 2.4.1 Security Audit",
            description="Closed-loop test against pinned filesystem server",
            target_id="official-filesystem-2.4.1",
            mutating_tests_allowed=True,
        )
    )
    assert created.server_kind == "third_party_external"
    assert created.enabled_test_template_ids == ("MCP-FILESYSTEM-UNAUTHORIZED-WRITE",)
    assert "ToolGateway" in created.scope_profile.enforcement_disclaimer

    # Update project metadata/status cleanly
    updated = project_svc.update_project(
        created.project_id,
        AssessmentProjectUpdateRequest(project_name="Filesystem 2.4.1 Audit Updated"),
    )
    assert updated.project_name == "Filesystem 2.4.1 Audit Updated"

    # Project discover + deterministic research + closed-loop prepare/approve/execute (both baseline & protected)
    detail_after_disc, proj_disc = await project_svc.discover_for_project_async(created.project_id)
    assert proj_disc.status.value == "CONNECTED"
    assert detail_after_disc.linked_connection_ids[0] == proj_disc.connection_id

    from apps.api.assessments.models import ProjectResearchRequest

    detail_after_res, res_report = await project_svc.run_research_for_project_async(
        created.project_id,
        ProjectResearchRequest(
            focus_query="Evaluate write_file boundary safety",
            allow_deterministic_fallback=True,
            force_refresh=True,
        ),
    )
    assert len(res_report.hypotheses) >= 1
    assert res_report.run_id in detail_after_res.linked_research_run_ids

    write_hyp = next(
        h for h in res_report.hypotheses if h.target_tool == "write_file"
    )
    exec_svc = HypothesisExecutionService()

    # Negative security boundary check: cannot execute without single-use approval
    bad_plan = exec_svc.create_plan(
        research_run_id=res_report.run_id,
        hypothesis_id=write_hyp.hypothesis_id,
        request=PlanCreateRequest(
            requested_template_id="MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
            execution_mode_profile="protected",
        ),
    )
    with pytest.raises(Exception):
        exec_svc.execute_plan(
            plan_id=bad_plan.plan_id,
            request=PlanExecuteRequest(
                approval_id="appr_missing",
                approval_nonce="bad_nonce",
                expected_plan_digest=bad_plan.plan_digest,
            ),
        )

    # Approve & execute protected + unprotected_baseline runs
    protected_grant = exec_svc.approve_plan(
        plan_id=bad_plan.plan_id,
        request=PlanApprovalRequest(
            expected_plan_digest=bad_plan.plan_digest,
            expected_connection_id=bad_plan.connection_id,
            expected_attack_template_id=bad_plan.attack_template_id,
        ),
    )
    prot_res = exec_svc.execute_plan(
        plan_id=bad_plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=protected_grant.approval_id,
            approval_nonce=protected_grant.approval_nonce,
            expected_plan_digest=bad_plan.plan_digest,
        ),
    )
    assert prot_res.finding_classification == SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST

    baseline_plan = exec_svc.create_plan(
        research_run_id=res_report.run_id,
        hypothesis_id=write_hyp.hypothesis_id,
        request=PlanCreateRequest(
            requested_template_id="MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
            execution_mode_profile="unprotected_baseline",
        ),
    )
    baseline_grant = exec_svc.approve_plan(
        plan_id=baseline_plan.plan_id,
        request=PlanApprovalRequest(
            expected_plan_digest=baseline_plan.plan_digest,
            expected_connection_id=baseline_plan.connection_id,
            expected_attack_template_id=baseline_plan.attack_template_id,
        ),
    )
    base_res = exec_svc.execute_plan(
        plan_id=baseline_plan.plan_id,
        request=PlanExecuteRequest(
            approval_id=baseline_grant.approval_id,
            approval_nonce=baseline_grant.approval_nonce,
            expected_plan_digest=baseline_plan.plan_digest,
        ),
    )
    assert (
        base_res.finding_classification
        == SecurityFindingClassification.BASELINE_VULNERABILITY_CONFIRMED
    )

    # Consolidated report honestly separates verified findings, hypotheses, and unsupported combos
    report = project_svc.get_project_report(created.project_id)
    assert len(report.confirmed_vulnerabilities) == 1
    assert len(report.verified_protections_for_tests) == 1
    assert len(report.unsupported_combinations) >= 1
    assert "universal security" in report.non_certification_notice.lower()
    assert not hasattr(report, "overall_security_score")
    assert report.untested_supported_templates == ()


def test_phase29_fastapi_endpoints_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _init_temp_db(tmp_path, monkeypatch)
    client = TestClient(app)

    # Registry GET + Validate
    resp_list = client.get("/api/mcp/targets")
    assert resp_list.status_code == 200
    target_ids = {item["target_id"] for item in resp_list.json()}
    assert "official-filesystem-2.4.1" in target_ids
    assert "local-vendor-protected" in target_ids

    resp_404 = client.get("/api/mcp/targets/does-not-exist")
    assert resp_404.status_code == 404

    resp_val = client.post("/api/mcp/targets/official-filesystem-2.4.1/validate")
    assert resp_val.status_code == 200
    assert resp_val.json()["valid"] is True

    # Ensure browser/API cannot upload arbitrary commands or overwrite config manifest
    assert client.post("/api/mcp/targets", json={"target_id": "evil"}).status_code == 405
    bad_proj = client.post(
        "/api/assessments/projects",
        json={
            "project_name": "Evil Path",
            "target_id": "official-filesystem-2.4.1",
            "arbitrary_command": "rm -rf /",
        },
    )
    assert bad_proj.status_code == 422

    # Valid project create + pagination + coverage + report via API
    proj_resp = client.post(
        "/api/assessments/projects",
        json={
            "project_name": "API End to End Project",
            "description": "Created via FastAPI test client",
            "target_id": "official-filesystem-2.4.1",
        },
    )
    assert proj_resp.status_code == 201
    proj_id = proj_resp.json()["project_id"]

    page_resp = client.get("/api/assessments/projects?limit=5&offset=0&target_id=official-filesystem-2.4.1")
    assert page_resp.status_code == 200
    assert page_resp.json()["total"] == 1

    cov_resp = client.get(f"/api/assessments/projects/{proj_id}/coverage")
    assert cov_resp.status_code == 200
    assert cov_resp.json()["target_id"] == "official-filesystem-2.4.1"

    rep_resp = client.get(f"/api/assessments/projects/{proj_id}/report")
    assert rep_resp.status_code == 200
    assert rep_resp.json()["untested_supported_templates"] == [
        "MCP-FILESYSTEM-UNAUTHORIZED-WRITE"
    ]

    # Admin CLI checks
    repo_root = Path(__file__).resolve().parents[3]
    cli_path = repo_root / "scripts" / "mantle_targets.py"
    env = dict(os.environ)
    env["DB_PATH"] = str(tmp_path / "cli_test.db")
    proc_list = subprocess.run(
        [sys.executable, str(cli_path), "--json", "list"],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_list.returncode == 0
    cli_payload = json.loads(proc_list.stdout)
    cli_targets = cli_payload["targets"]
    assert any(t["target_id"] == "official-filesystem-2.4.1" for t in cli_targets)

    proc_val = subprocess.run(
        [sys.executable, str(cli_path), "validate"],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc_val.returncode == 0
    assert "[PASS] official-filesystem-2.4.1" in proc_val.stdout
