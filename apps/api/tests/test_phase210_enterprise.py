from __future__ import annotations

import io
import json
import shutil
import sqlite3
import subprocess
from contextlib import ExitStack
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.assessments import AssessmentProjectCreateRequest, AssessmentService
from apps.api.auth import bootstrap_admin
from apps.api.auth.rate_limit import LOGIN_RATE_LIMITER
from apps.api.config import RuntimeConfigurationError, load_runtime_settings
from apps.api.main import app

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _set_prod_env(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> None:
    monkeypatch.setenv("MANTLE_ENV", "production")
    monkeypatch.setenv("MANTLE_AUTH_REQUIRED", "true")
    monkeypatch.setenv("MANTLE_ALLOW_DEV_SELF_APPROVAL", "false")
    monkeypatch.setenv("MANTLE_DEPLOYMENT_HTTPS", "false")
    monkeypatch.setenv("MANTLE_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("MANTLE_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("MANTLE_SESSION_SECRET", "a" * 64)
    monkeypatch.setenv("MANTLE_CSRF_SECRET", "b" * 64)


def _login_session(
    stack: ExitStack, username: str, password: str
) -> tuple[TestClient, dict[str, str]]:
    LOGIN_RATE_LIMITER.clear_all()
    client = stack.enter_context(TestClient(app))
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    csrf = client.cookies.get("mantle_csrf") or ""
    assert csrf
    return client, {"X-MANTLE-CSRF": csrf}


def test_production_config_fails_closed_without_distinct_strong_secrets(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "cfg.db"

    with pytest.raises(RuntimeConfigurationError):
        load_runtime_settings(
            {"MANTLE_ENV": "production", "MANTLE_DATABASE_PATH": str(db_file)}
        )

    with pytest.raises(RuntimeConfigurationError):
        load_runtime_settings(
            {
                "MANTLE_ENV": "production",
                "MANTLE_DATABASE_PATH": str(db_file),
                "MANTLE_SESSION_SECRET": "short",
                "MANTLE_CSRF_SECRET": "also-short",
            }
        )

    with pytest.raises(RuntimeConfigurationError):
        load_runtime_settings(
            {
                "MANTLE_ENV": "production",
                "MANTLE_DATABASE_PATH": str(db_file),
                "MANTLE_SESSION_SECRET": "x" * 64,
                "MANTLE_CSRF_SECRET": "x" * 64,
            }
        )

    with pytest.raises(RuntimeConfigurationError):
        load_runtime_settings(
            {
                "MANTLE_ENV": "production",
                "MANTLE_DATABASE_PATH": str(db_file),
                "MANTLE_SESSION_SECRET": "x" * 64,
                "MANTLE_CSRF_SECRET": "y" * 64,
                "MANTLE_DEPLOYMENT_HTTPS": "true",
                "MANTLE_SESSION_COOKIE_SECURE": "false",
            }
        )

    ok_cfg = load_runtime_settings(
        {
            "MANTLE_ENV": "production",
            "MANTLE_DATABASE_PATH": str(db_file),
            "MANTLE_SESSION_SECRET": "x" * 64,
            "MANTLE_CSRF_SECRET": "y" * 64,
            "MANTLE_ALLOW_DEV_SELF_APPROVAL": "true",
        }
    )
    assert ok_cfg.auth_required is True
    assert ok_cfg.allow_dev_self_approval is False


def test_bootstrap_admin_cli_and_password_reset_and_duplicate_owner_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_file = tmp_path / "boot.db"
    _set_prod_env(monkeypatch, db_file)

    monkeypatch.setattr("sys.stdin", io.StringIO("tooshort\n"))
    rc_weak = bootstrap_admin.main(
        ["--username", "org_owner", "--display-name", "Org Owner", "--password-stdin"]
    )
    assert rc_weak != 0

    pw1 = "StrongEnterprisePass#2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw1}\n"))
    rc_ok = bootstrap_admin.main(
        ["--username", "org_owner", "--display-name", "Org Owner", "--password-stdin"]
    )
    assert rc_ok == 0
    out = capsys.readouterr().out
    assert pw1 not in out

    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw1}\n"))
    rc_dup = bootstrap_admin.main(
        ["--username", "second_owner", "--display-name", "Dup", "--password-stdin"]
    )
    assert rc_dup != 0

    conn = sqlite3.connect(db_file)
    try:
        row = conn.execute(
            "SELECT username, role, password_hash FROM users WHERE username = 'org_owner'"
        ).fetchone()
    finally:
        conn.close()
    assert row is not None
    assert row[1] == "OWNER"
    assert row[2].startswith("$argon2id$")
    assert pw1 not in row[2]

    with ExitStack() as stack:
        c1, _ = _login_session(stack, "org_owner", pw1)
        assert c1.get("/api/admin/users").status_code == 200

        pw2 = "RotatedEnterprisePass#999"
        monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw2}\n"))
        rc_reset = bootstrap_admin.main(
            ["--username", "org_owner", "--reset-password", "--password-stdin"]
        )
        assert rc_reset == 0

        # Old session cookie must now be invalid (401)
        assert c1.get("/api/admin/users").status_code == 401
        c2, _ = _login_session(stack, "org_owner", pw2)
        assert c2.get("/api/admin/users").status_code == 200


def test_authentication_cookies_csrf_rate_limit_and_logout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "auth.db"
    _set_prod_env(monkeypatch, db_file)
    pw = "OwnerStrongSecret!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert (
        bootstrap_admin.main(
            ["--username", "secowner", "--display-name", "Sec Owner", "--password-stdin"]
        )
        == 0
    )

    LOGIN_RATE_LIMITER.clear_all()
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/api/redteam/runs").status_code == 401
        assert client.get("/api/admin/users").status_code == 401
        sess = client.get("/api/auth/session").json()
        assert sess["authenticated"] is False
        assert sess["auth_required"] is True

        for _ in range(5):
            r_bad = client.post(
                "/api/auth/login",
                json={"username": "secowner", "password": "wrong-password-xx"},
            )
            assert r_bad.status_code == 401
        r_limited = client.post(
            "/api/auth/login", json={"username": "secowner", "password": pw}
        )
        assert r_limited.status_code == 429

        LOGIN_RATE_LIMITER.clear_all()
        login_resp = client.post(
            "/api/auth/login", json={"username": "secowner", "password": pw}
        )
        assert login_resp.status_code == 200
        set_cookie_headers = login_resp.headers.get_list("set-cookie")
        session_hdr = [h for h in set_cookie_headers if h.startswith("mantle_session=")]
        assert (
            session_hdr
            and "httponly" in session_hdr[0].lower()
            and "samesite=lax" in session_hdr[0].lower()
        )
        csrf_val = client.cookies.get("mantle_csrf") or ""
        assert csrf_val

        # Unsafe POST without CSRF header fails with 403
        assert client.post("/api/admin/settings/validate").status_code == 403

        # Wrong CSRF header fails with 403
        assert (
            client.post(
                "/api/admin/settings/validate",
                headers={"X-MANTLE-CSRF": "forged-token"},
            ).status_code
            == 403
        )

        # Valid CSRF header succeeds
        assert (
            client.post(
                "/api/admin/settings/validate",
                headers={"X-MANTLE-CSRF": csrf_val},
            ).status_code
            == 200
        )

        # Logout revokes session
        assert (
            client.post(
                "/api/auth/logout",
                headers={"X-MANTLE-CSRF": csrf_val},
            ).status_code
            == 200
        )
        assert client.get("/api/admin/users").status_code == 401


def test_rbac_four_roles_and_last_owner_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rbac.db"
    _set_prod_env(monkeypatch, db_file)
    pw_owner = "OwnerPassSecret!2026"
    pw_role = "RoleUserSecret!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw_owner}\n"))
    assert (
        bootstrap_admin.main(
            ["--username", "owner_main", "--display-name", "Owner", "--password-stdin"]
        )
        == 0
    )

    with ExitStack() as stack:
        owner_client, owner_h = _login_session(stack, "owner_main", pw_owner)

        created_ids: dict[str, str] = {}
        for uname, role in [
            ("analyst_u", "SECURITY_ANALYST"),
            ("approver_u", "APPROVER"),
            ("auditor_u", "AUDITOR"),
        ]:
            resp = owner_client.post(
                "/api/admin/users",
                headers=owner_h,
                json={
                    "username": uname,
                    "display_name": uname,
                    "role": role,
                    "password": pw_role,
                },
            )
            assert resp.status_code == 201, resp.text
            created_ids[uname] = resp.json()["user_id"]

        users = owner_client.get("/api/admin/users").json()["items"]
        owner_id = [u["user_id"] for u in users if u["username"] == "owner_main"][0]
        assert (
            owner_client.post(
                f"/api/admin/users/{owner_id}/deactivate", headers=owner_h
            ).status_code
            == 409
        )
        assert (
            owner_client.patch(
                f"/api/admin/users/{owner_id}",
                headers=owner_h,
                json={"role": "AUDITOR"},
            ).status_code
            == 409
        )

        # SECURITY_ANALYST: cannot view admin users/audit, CAN create redteam runs
        analyst_client, analyst_h = _login_session(stack, "analyst_u", pw_role)
        assert analyst_client.get("/api/admin/users").status_code == 403
        assert analyst_client.get("/api/admin/audit").status_code == 403
        assert (
            analyst_client.post(
                "/api/redteam/runs",
                headers=analyst_h,
                json={"attack_id": "ATK-01", "include_legitimate_baseline": True},
            ).status_code
            == 200
        )

        # AUDITOR: read-only
        auditor_client, auditor_h = _login_session(stack, "auditor_u", pw_role)
        assert auditor_client.get("/api/redteam/runs").status_code == 200
        assert auditor_client.get("/api/admin/audit").status_code == 200
        assert auditor_client.get("/api/admin/users").status_code == 403
        assert (
            auditor_client.post(
                "/api/redteam/runs",
                headers=auditor_h,
                json={"attack_id": "ATK-01", "include_legitimate_baseline": True},
            ).status_code
            == 403
        )

        # APPROVER: cannot run redteam attacks
        approver_client, approver_h = _login_session(stack, "approver_u", pw_role)
        assert approver_client.get("/api/research/plans/pending").status_code == 200
        assert (
            approver_client.post(
                "/api/redteam/runs",
                headers=approver_h,
                json={"attack_id": "ATK-01", "include_legitimate_baseline": True},
            ).status_code
            == 403
        )

        # Deactivating user immediately revokes existing session cookie
        deact = owner_client.post(
            f"/api/admin/users/{created_ids['auditor_u']}/deactivate",
            headers=owner_h,
        )
        assert deact.status_code == 200
        assert auditor_client.get("/api/admin/audit").status_code == 401


def test_separated_approval_and_reject_workflow_in_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "sep.db"
    _set_prod_env(monkeypatch, db_file)
    pw = "SeparatedPass!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert (
        bootstrap_admin.main(
            ["--username", "sep_owner", "--display-name", "Sep Owner", "--password-stdin"]
        )
        == 0
    )

    with ExitStack() as stack:
        owner_c, owner_h = _login_session(stack, "sep_owner", pw)
        for uname, role in [
            ("sep_analyst", "SECURITY_ANALYST"),
            ("sep_approver", "APPROVER"),
        ]:
            r = owner_c.post(
                "/api/admin/users",
                headers=owner_h,
                json={"username": uname, "display_name": uname, "role": role, "password": pw},
            )
            assert r.status_code == 201

        analyst_c, analyst_h = _login_session(stack, "sep_analyst", pw)
        approver_c, approver_h = _login_session(stack, "sep_approver", pw)

        disc = analyst_c.post(
            "/api/mcp/connections/test",
            headers=analyst_h,
            json={"server_id": "local-vendor-insecure", "include_ai_advisory": False},
        )
        assert disc.status_code == 200, disc.text
        conn_id = disc.json()["connection_id"]

        res_run = analyst_c.post(
            "/api/research/runs",
            headers=analyst_h,
            json={"mcp_connection_id": conn_id, "allow_deterministic_fallback": True},
        )
        assert res_run.status_code == 201, res_run.text
        report = res_run.json()
        hyp_id = report["hypotheses"][0]["hypothesis_id"]
        run_id = report["run_id"]

        prep = analyst_c.post(
            f"/api/research/runs/{run_id}/hypotheses/{hyp_id}/plans",
            headers=analyst_h,
            json={},
        )
        assert prep.status_code == 201, prep.text
        plan = prep.json()
        assert plan["created_by_username"] == "sep_analyst"

        pending = approver_c.get("/api/research/plans/pending").json()
        assert any(p["plan_id"] == plan["plan_id"] for p in pending)

        # Analyst cannot approve
        assert (
            analyst_c.post(
                f"/api/research/plans/{plan['plan_id']}/approve",
                headers=analyst_h,
                json={
                    "expected_plan_digest": plan["plan_digest"],
                    "expected_connection_id": plan["connection_id"],
                    "expected_attack_template_id": plan["attack_template_id"],
                },
            ).status_code
            == 403
        )

        # Even OWNER cannot self-approve a plan they created in production
        owner_prep = owner_c.post(
            f"/api/research/runs/{run_id}/hypotheses/{hyp_id}/plans",
            headers=owner_h,
            json={},
        ).json()
        owner_self = owner_c.post(
            f"/api/research/plans/{owner_prep['plan_id']}/approve",
            headers=owner_h,
            json={
                "expected_plan_digest": owner_prep["plan_digest"],
                "expected_connection_id": owner_prep["connection_id"],
                "expected_attack_template_id": owner_prep["attack_template_id"],
            },
        )
        assert owner_self.status_code == 403

        # Reject owner_prep as separated Approver
        rej = approver_c.post(
            f"/api/research/plans/{owner_prep['plan_id']}/reject",
            headers=approver_h,
            json={"reason": "Duplicate test plan"},
        )
        assert rej.status_code == 200
        assert rej.json()["status"] == "REJECTED"

        # Approver approves analyst's plan
        app_resp = approver_c.post(
            f"/api/research/plans/{plan['plan_id']}/approve",
            headers=approver_h,
            json={
                "approval_note": "Approved after bounded review",
                "expected_plan_digest": plan["plan_digest"],
                "expected_connection_id": plan["connection_id"],
                "expected_attack_template_id": plan["attack_template_id"],
            },
        )
        assert app_resp.status_code == 200, app_resp.text
        grant = app_resp.json()
        assert grant["approver_username"] == "sep_approver"

        # Approver cannot execute; Analyst executes with single-use approval
        assert (
            approver_c.post(
                f"/api/research/plans/{plan['plan_id']}/execute",
                headers=approver_h,
                json={
                    "approval_id": grant["approval_id"],
                    "approval_nonce": grant["approval_nonce"],
                    "expected_plan_digest": plan["plan_digest"],
                },
            ).status_code
            == 403
        )

        exec_resp = analyst_c.post(
            f"/api/research/plans/{plan['plan_id']}/execute",
            headers=analyst_h,
            json={
                "approval_id": grant["approval_id"],
                "approval_nonce": grant["approval_nonce"],
                "expected_plan_digest": plan["plan_digest"],
            },
        )
        assert exec_resp.status_code == 200, exec_resp.text

        # Replay reuse fails
        replay = analyst_c.post(
            f"/api/research/plans/{plan['plan_id']}/execute",
            headers=analyst_h,
            json={
                "approval_id": grant["approval_id"],
                "approval_nonce": grant["approval_nonce"],
                "expected_plan_digest": plan["plan_digest"],
            },
        )
        assert replay.status_code == 409


def test_audit_immutability_and_legacy_null_attribution_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "audit_immut.db"
    _set_prod_env(monkeypatch, db_file)
    pw = "AuditImmutable!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert (
        bootstrap_admin.main(
            ["--username", "immut_owner", "--display-name", "Owner", "--password-stdin"]
        )
        == 0
    )

    # Create legacy pre-2.10 NULL-attributed assessment project via service without actor_user_id
    legacy_proj = AssessmentService().create_project(
        AssessmentProjectCreateRequest(
            project_name="Legacy Pre-2.10 Assessment",
            target_id="local-vendor-protected",
        )
    )
    assert legacy_proj.created_by_user_id is None

    with ExitStack() as stack:
        owner_c, owner_h = _login_session(stack, "immut_owner", pw)
        analyst_r = owner_c.post(
            "/api/admin/users",
            headers=owner_h,
            json={
                "username": "role_changer",
                "display_name": "Role Changer",
                "role": "SECURITY_ANALYST",
                "password": pw,
            },
        )
        uid = analyst_r.json()["user_id"]

        legacy = owner_c.get(f"/api/assessments/projects/{legacy_proj.project_id}")
        assert legacy.status_code == 200
        assert legacy.json()["project"]["created_by_user_id"] is None

        rc_client, rc_h = _login_session(stack, "role_changer", pw)
        assert (
            rc_client.post(
                "/api/redteam/runs",
                headers=rc_h,
                json={"attack_id": "ATK-01", "include_legitimate_baseline": True},
            ).status_code
            == 200
        )

        # Promote/demote role later and verify earlier audit snapshot stays SECURITY_ANALYST
        owner_c.patch(
            f"/api/admin/users/{uid}",
            headers=owner_h,
            json={"role": "AUDITOR"},
        )
        events = owner_c.get("/api/admin/audit").json()["items"]
        rt_events = [e for e in events if e["action"] == "REDTEAM_RUN_EXECUTED"]
        assert rt_events
        assert rt_events[0]["actor_username"] == "role_changer"
        assert rt_events[0]["actor_role"] == "SECURITY_ANALYST"
        assert rt_events[0]["event_hash"].startswith("sha256:")
        assert len(rt_events[0]["event_hash"]) == 71


def test_operational_readiness_redacts_paths_and_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "ops.db"
    _set_prod_env(monkeypatch, db_file)
    secret_a = "super_secret_session_key_do_not_leak_001122334455"
    secret_b = "super_secret_csrf_key_do_not_leak_6677889900aabbcc"
    monkeypatch.setenv("MANTLE_SESSION_SECRET", secret_a)
    monkeypatch.setenv("MANTLE_CSRF_SECRET", secret_b)
    pw = "OpsCheckSecret!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert (
        bootstrap_admin.main(
            ["--username", "ops_owner", "--display-name", "Owner", "--password-stdin"]
        )
        == 0
    )

    with ExitStack() as stack:
        owner_c, _ = _login_session(stack, "ops_owner", pw)
        resp = owner_c.get("/api/health/operations")
        assert resp.status_code == 200
        raw_text = resp.text
        assert secret_a not in raw_text
        assert secret_b not in raw_text
        assert str(tmp_path) not in raw_text
        data = resp.json()
        assert data["env"] == "production"
        assert data["separated_approval_enforced"] is True
        assert data["owner_bootstrapped"] is True
        assert len(data["checks"]) >= 6


def test_backup_and_restore_powershell_scripts_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "live_data" / "mantle.db"
    db_file.parent.mkdir(parents=True, exist_ok=True)
    _set_prod_env(monkeypatch, db_file)
    pw = "BackupRestorePass!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert (
        bootstrap_admin.main(
            ["--username", "bak_owner", "--display-name", "Backup Owner", "--password-stdin"]
        )
        == 0
    )
    with ExitStack() as stack:
        owner_c, _ = _login_session(stack, "bak_owner", pw)
        assert owner_c.get("/api/admin/users").status_code == 200

    env_out = tmp_path / ".env.prod.test"
    cfg_cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(_REPO_ROOT / "scripts" / "create_production_config.ps1"),
        "-OutputPath",
        str(env_out),
    ]
    cfg_res = subprocess.run(cfg_cmd, capture_output=True, text=True, check=False)
    assert cfg_res.returncode == 0, cfg_res.stderr
    assert env_out.exists()
    env_txt = env_out.read_text(encoding="utf-8")
    assert "MANTLE_SESSION_SECRET=" in env_txt
    assert "MANTLE_CSRF_SECRET=" in env_txt

    backup_root = tmp_path / "backups"
    bak_cmd = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(_REPO_ROOT / "scripts" / "backup_mantle.ps1"),
        "-DatabasePath",
        str(db_file),
        "-ManifestPath",
        str(_REPO_ROOT / "config" / "mcp_targets.toml"),
        "-OutputDir",
        str(backup_root),
    ]
    bak_res = subprocess.run(bak_cmd, capture_output=True, text=True, check=False)
    assert bak_res.returncode == 0, bak_res.stderr
    bundles = list(backup_root.glob("mantle_backup_*"))
    assert len(bundles) == 1
    bundle = bundles[0]
    manifest_data = json.loads((bundle / "backup_manifest.json").read_text(encoding="utf-8"))
    assert manifest_data["schema_migration_version"] == 5
    assert "mantle.db" in manifest_data["files"]

    # Ensure ephemeral user_sessions are cleared inside backup DB snapshot and release lock
    bak_conn = sqlite3.connect(bundle / "mantle.db")
    try:
        sess_cnt = bak_conn.execute("SELECT COUNT(*) FROM user_sessions").fetchone()[0]
        owner_cnt = bak_conn.execute(
            "SELECT COUNT(*) FROM users WHERE username='bak_owner'"
        ).fetchone()[0]
    finally:
        bak_conn.close()
    assert sess_cnt == 0
    assert owner_cnt == 1

    # Tampered copy fails checksum verification
    tampered_dir = tmp_path / "tampered_bundle"
    shutil.copytree(bundle, tampered_dir)
    (tampered_dir / "config" / "mcp_targets.toml").write_text("# tampered\n", encoding="utf-8")
    bad_restore = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(_REPO_ROOT / "scripts" / "restore_mantle.ps1"),
            "-BackupDir",
            str(tampered_dir),
            "-TargetDatabasePath",
            str(tmp_path / "should_not_exist.db"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_restore.returncode != 0
    assert not (tmp_path / "should_not_exist.db").exists()

    # Valid restore succeeds cleanly
    restored_db = tmp_path / "restored" / "mantle.db"
    good_restore = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(_REPO_ROOT / "scripts" / "restore_mantle.ps1"),
            "-BackupDir",
            str(bundle),
            "-TargetDatabasePath",
            str(restored_db),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert good_restore.returncode == 0, good_restore.stderr
    assert restored_db.exists()
    rconn = sqlite3.connect(restored_db)
    try:
        assert rconn.execute("SELECT username FROM users WHERE role='OWNER'").fetchone()[0] == "bak_owner"
    finally:
        rconn.close()


def test_deploy_compose_and_dockerfiles_hardening_invariants() -> None:
    compose = (_REPO_ROOT / "deploy" / "compose.yaml").read_text(encoding="utf-8")
    api_df = (_REPO_ROOT / "deploy" / "docker" / "Dockerfile.api").read_text(encoding="utf-8")
    web_df = (_REPO_ROOT / "deploy" / "docker" / "Dockerfile.web").read_text(encoding="utf-8")
    reqs = (_REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")

    assert "USER mantle" in api_df
    assert "USER nextjs" in web_df
    assert ":latest" not in api_df
    assert ":latest" not in web_df

    assert "127.0.0.1:${MANTLE_WEB_PORT:-3000}:3000" in compose
    assert "docker.sock" not in compose
    assert "privileged: true" not in compose
    assert "no-new-privileges:true" in compose
    assert "ALL" in compose and "cap_drop" in compose
    assert "../config:/app/config:ro" in compose
    assert "MANTLE_SESSION_SECRET:?MANTLE_SESSION_SECRET must be set" in compose
    assert "mcp==2.3.0" in reqs


def test_login_rate_limiter_preserves_ip_limits_across_user_reset() -> None:
    from apps.api.auth.rate_limit import LoginRateLimiter

    limiter = LoginRateLimiter()
    # Read-only check must not allocate empty buckets for arbitrary usernames/IPs.
    assert not limiter.is_limited(
        client_ip="10.0.0.5", username="unknown-user", max_attempts=3, window_seconds=60
    )
    assert "10.0.0.5" not in limiter._ip_attempts
    assert "unknown-user" not in limiter._user_attempts

    for _ in range(3):
        limiter.record_failure(client_ip="10.0.0.5", username="owner")

    assert limiter.is_limited(
        client_ip="10.0.0.5", username="owner", max_attempts=3, window_seconds=60
    )
    # Logging in successfully as another account from the same IP clears ONLY that user's bucket,
    # never wiping IP-level brute-force protection.
    limiter.reset_for_user(client_ip="10.0.0.5", username="analyst")
    assert limiter.is_limited(
        client_ip="10.0.0.5", username="other-user", max_attempts=3, window_seconds=60
    )

