from __future__ import annotations

import concurrent.futures
import io
import json
from contextlib import ExitStack
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from apps.api.auth import bootstrap_admin
from apps.api.auth.rate_limit import LOGIN_RATE_LIMITER
from apps.api.main import app
from apps.api.version import (
    FILESYSTEM_MCP_VERSION,
    MCP_SDK_VERSION,
    OLLAMA_MODEL_ID,
    RELEASE_STAGE,
    RELEASE_VERSION,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _set_prod_env(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> None:
    monkeypatch.setenv("MANTLE_ENV", "production")
    monkeypatch.setenv("MANTLE_AUTH_REQUIRED", "true")
    monkeypatch.setenv("MANTLE_ALLOW_DEV_SELF_APPROVAL", "false")
    monkeypatch.setenv("MANTLE_DEPLOYMENT_HTTPS", "false")
    monkeypatch.setenv("MANTLE_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("MANTLE_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("DB_PATH", str(db_path))
    monkeypatch.setenv("MANTLE_SESSION_SECRET", "s" * 64)
    monkeypatch.setenv("MANTLE_CSRF_SECRET", "c" * 64)


def test_release_manifest_and_version_alignment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_path = _REPO_ROOT / "release" / "RELEASE_MANIFEST.json"
    assert manifest_path.exists()
    raw = manifest_path.read_text(encoding="utf-8")
    assert "C:\\" not in raw and "/Users/" not in raw
    manifest = json.loads(raw)

    web_pkg = json.loads((_REPO_ROOT / "apps" / "web" / "package.json").read_text(encoding="utf-8"))
    assert manifest["version"] == RELEASE_VERSION
    assert manifest["backend_version"] == RELEASE_VERSION
    assert manifest["frontend_version"] == web_pkg["version"] == RELEASE_VERSION
    assert manifest["python_mcp_sdk_version"] == MCP_SDK_VERSION == "2.3.0"
    assert manifest["filesystem_mcp_server_version"] == FILESYSTEM_MCP_VERSION == "2.4.1"
    assert manifest["ollama_model_identifier"] == OLLAMA_MODEL_ID == "qwen2.5:3b"
    assert manifest["schema_migration_version"] == 4

    db_file = tmp_path / "rc_ver.db"
    _set_prod_env(monkeypatch, db_file)
    pw = "ReleaseCheckPass!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert bootstrap_admin.main(["--username", "rc_owner", "--display-name", "RC Owner", "--password-stdin"]) == 0

    LOGIN_RATE_LIMITER.clear_all()
    with TestClient(app) as client:
        r_login = client.post("/api/auth/login", json={"username": "rc_owner", "password": pw})
        assert r_login.status_code == 200
        ops = client.get("/api/health/operations").json()
        assert ops["product_version"] == RELEASE_VERSION
        assert ops["release_stage"] == RELEASE_STAGE
        assert ops["mcp_sdk_version"] == MCP_SDK_VERSION
        assert ops["filesystem_mcp_version"] == FILESYSTEM_MCP_VERSION


def test_concurrent_approval_and_execution_single_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rc_conc.db"
    _set_prod_env(monkeypatch, db_file)
    pw = "ConcurrentPass!2026"
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{pw}\n"))
    assert bootstrap_admin.main(["--username", "conc_owner", "--display-name", "Owner", "--password-stdin"]) == 0

    with ExitStack() as stack:
        def login(u: str):
            LOGIN_RATE_LIMITER.clear_all()
            c = stack.enter_context(TestClient(app))
            res = c.post("/api/auth/login", json={"username": u, "password": pw})
            assert res.status_code == 200
            return c, {"X-MANTLE-CSRF": c.cookies.get("mantle_csrf") or ""}

        owner_c, owner_h = login("conc_owner")
        for u, r in [("conc_analyst", "SECURITY_ANALYST"), ("conc_approver", "APPROVER")]:
            assert owner_c.post("/api/admin/users", headers=owner_h, json={"username": u, "display_name": u, "role": r, "password": pw}).status_code == 201

        analyst_c, analyst_h = login("conc_analyst")
        approver_c, approver_h = login("conc_approver")

        disc = analyst_c.post("/api/mcp/connections/test", headers=analyst_h, json={"server_id": "local-vendor-insecure", "include_ai_advisory": False}).json()
        run = analyst_c.post("/api/research/runs", headers=analyst_h, json={"mcp_connection_id": disc["connection_id"], "allow_deterministic_fallback": True}).json()
        plan = analyst_c.post(f"/api/research/runs/{run['run_id']}/hypotheses/{run['hypotheses'][0]['hypothesis_id']}/plans", headers=analyst_h, json={}).json()

        def approve_call():
            return approver_c.post(
                f"/api/research/plans/{plan['plan_id']}/approve",
                headers=approver_h,
                json={
                    "expected_plan_digest": plan["plan_digest"],
                    "expected_connection_id": plan["connection_id"],
                    "expected_attack_template_id": plan["attack_template_id"],
                },
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1, f2 = pool.submit(approve_call), pool.submit(approve_call)
            a1, a2 = f1.result(), f2.result()
        assert sorted([a1.status_code, a2.status_code]) == [200, 409]
        grant = a1.json() if a1.status_code == 200 else a2.json()

        def exec_call():
            return analyst_c.post(
                f"/api/research/plans/{plan['plan_id']}/execute",
                headers=analyst_h,
                json={
                    "approval_id": grant["approval_id"],
                    "approval_nonce": grant["approval_nonce"],
                    "expected_plan_digest": plan["plan_digest"],
                },
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            e1, e2 = pool.submit(exec_call), pool.submit(exec_call)
            r1, r2 = e1.result(), e2.result()
        assert sorted([r1.status_code, r2.status_code]) == [200, 409]
