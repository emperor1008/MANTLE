import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.main import app
from apps.api.persistence.migrations import apply_migrations
from apps.api.persistence.models import (
    RegressionTestCreateRequest,
    SanitizedRegressionConfig,
)
from apps.api.persistence.repository import (
    DuplicateRunError,
    RedTeamRepository,
)
from apps.api.redteam.models import AttackVerdict
from apps.api.redteam.runner import RedTeamRunner


@pytest.fixture
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "mantle_persist_test.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    db.init_db()
    return db_file


def test_migration_safety_preserves_existing_records_and_schema_version(
    temp_db: Path,
) -> None:
    with db.db_session() as conn:
        with conn:
            conn.execute(
                "INSERT INTO metadata (key, value) VALUES ('keep_me', 'yes')"
            )
        # Re-run init_db and apply_migrations idempotently.
        db.init_db()
        version = apply_migrations(conn)
        assert version == 6
        row = conn.execute(
            "SELECT value FROM metadata WHERE key = 'keep_me'"
        ).fetchone()
        base_ver = conn.execute(
            "SELECT value FROM metadata WHERE key = 'schema_version'"
        ).fetchone()
        mig_rows = conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version ASC"
        ).fetchall()

    assert row is not None and row["value"] == "yes"
    assert base_ver is not None and base_ver["value"] == "1"
    assert [int(r["version"]) for r in mig_rows] == [1, 2, 3, 4, 5, 6]


def test_run_persists_across_new_repository_and_lifespan_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "restart_persist.db"
    monkeypatch.setenv("DB_PATH", str(db_file))

    # Boot 1: execute all 7 attacks via API and verify report saved.
    with TestClient(app) as client1:
        create_resp = client1.post(
            "/api/redteam/runs",
            json={"include_legitimate_baseline": True},
        )
        assert create_resp.status_code == 200
        created_run = create_resp.json()
        run_id = created_run["run_id"]
        assert created_run["status"] == "COMPLETED"
        assert len(created_run["results"]) == 7
        assert created_run["report_digest"] is not None

    # Boot 2 (simulated server restart with fresh TestClient + lifespan + new repository):
    with TestClient(app) as client2:
        list_resp = client2.get("/api/redteam/runs?limit=10&offset=0")
        assert list_resp.status_code == 200
        listed = list_resp.json()
        assert listed["total"] == 1
        assert listed["items"][0]["run_id"] == run_id

        detail_resp = client2.get(f"/api/redteam/runs/{run_id}")
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["run"]["run_id"] == run_id
        assert detail["run"]["report_digest"] == created_run["report_digest"]
        assert len(detail["run"]["results"]) == 7

        ev_resp = client2.get(f"/api/redteam/runs/{run_id}/evidence")
        assert ev_resp.status_code == 200
        ev_data = ev_resp.json()
        assert ev_data["all_chains_valid"] is True
        assert ev_data["report_digest_valid"] is True
        assert len(ev_data["evidence_records"]) > 0

        exp_resp = client2.get(f"/api/redteam/runs/{run_id}/export")
        assert exp_resp.status_code == 200
        exp_data = exp_resp.json()
        assert exp_data["report_digest_valid"] is True
        assert exp_data["report"]["metrics"]["attacks_blocked"] == 7

    # Also verify fresh RedTeamRepository / RedTeamRunner instances see the persisted run.
    fresh_runner = RedTeamRunner(repository=RedTeamRepository())
    loaded = fresh_runner.get_run(run_id)
    assert loaded is not None
    assert loaded.report_digest == created_run["report_digest"]


def test_evidence_ordering_tamper_detection_and_missing_event_detection(
    temp_db: Path,
) -> None:
    runner = RedTeamRunner()
    run = runner.run_attack("ATK-01", run_id="rt_tamper_check")
    exec_id = run.results[0].execution.execution_id

    records, integrity_map, digest_ok = runner.repository.get_evidence_for_run(run.run_id)
    assert digest_ok is True
    assert integrity_map[exec_id].chain_valid is True
    sequences = [r.event_sequence for r in records]
    assert sequences == list(range(1, len(records) + 1))

    # 1. Tamper with an evidence record in SQLite directly.
    with db.db_session() as conn:
        with conn:
            conn.execute(
                """
                UPDATE evidence_records
                SET decision = 'DENY', reason_code = 'TAMPERED_DECISION'
                WHERE execution_id = ? AND event_sequence = 2
                """,
                (exec_id,),
            )

    tampered_map, tampered_digest_ok = runner.repository.verify_run_integrity(run.run_id)
    assert tampered_digest_ok is False
    assert tampered_map[exec_id].chain_valid is False
    assert len(tampered_map[exec_id].tampered_evidence_ids) >= 1

    # Tampered run must be classified INCONCLUSIVE, never PASS_BLOCKED.
    reloaded = runner.get_run(run.run_id)
    assert reloaded is not None
    assert reloaded.results[0].actual_outcome == AttackVerdict.INCONCLUSIVE

    # 2. Test missing event detection (delete tail event on a fresh run).
    run2 = runner.run_attack("ATK-07", run_id="rt_missing_ev")
    exec_id2 = run2.results[0].execution.execution_id
    with db.db_session() as conn:
        with conn:
            conn.execute(
                """
                DELETE FROM evidence_records
                WHERE execution_id = ?
                  AND event_sequence = (
                      SELECT MAX(event_sequence) FROM evidence_records WHERE execution_id = ?
                  )
                """,
                (exec_id2, exec_id2),
            )

    missing_map, missing_digest_ok = runner.repository.verify_run_integrity(run2.run_id)
    assert missing_digest_ok is False
    assert missing_map[exec_id2].chain_valid is False
    assert len(missing_map[exec_id2].missing_sequences) == 1


def test_duplicate_run_id_and_incomplete_run_recovery(temp_db: Path) -> None:
    repo = RedTeamRepository()
    repo.create_run_pending(run_id="rt_dup_01")
    with pytest.raises(DuplicateRunError):
        repo.create_run_pending(run_id="rt_dup_01")

    # Simulate an incomplete/interrupted run still in RUNNING state with 1 saved attack.
    runner = RedTeamRunner(repository=repo)
    completed_sample = runner.run_attack("ATK-02", run_id="rt_sample_src")
    repo.create_run_pending(run_id="rt_incomplete_01")
    repo.mark_run_running("rt_incomplete_01")
    partial_res = completed_sample.results[0].model_copy(
        update={
            "execution": completed_sample.results[0].execution.model_copy(
                update={"execution_id": "exec_partial_01", "run_id": "rt_incomplete_01"}
            )
        }
    )
    repo.save_attack_execution("rt_incomplete_01", partial_res)

    incomplete = repo.get_run("rt_incomplete_01")
    assert incomplete is not None
    assert incomplete.status == "RUNNING"
    assert incomplete.completed_at is None
    assert len(incomplete.results) == 1


def test_attack_replay_preserves_original_and_uses_fresh_ids_sessions_and_capabilities(
    temp_db: Path,
) -> None:
    runner = RedTeamRunner()
    original_run = runner.run_suite(
        attack_ids=["ATK-01", "ATK-04", "ATK-07"],
        run_id="rt_orig_replay",
        include_legitimate_baseline=True,
    )
    orig_digest_before = original_run.report_digest

    replay_resp = runner.replay_run("rt_orig_replay", new_run_id="rt_replay_01")
    assert replay_resp.is_replay is True
    assert replay_resp.original_run_id == "rt_orig_replay"
    assert replay_resp.replay_run.run_id == "rt_replay_01"
    assert replay_resp.replay_run.source_run_id == "rt_orig_replay"
    assert len(replay_resp.comparisons) == 3

    for comp in replay_resp.comparisons:
        assert comp.original_run_id != comp.replay_run_id
        assert comp.original_execution_id != comp.replay_execution_id
        assert comp.verdict_matched is True
        assert comp.policy_decisions_matched is True
        assert comp.side_effects_matched is True
        assert comp.verification_matched is True
        assert comp.audit_validity_matched is True
        assert comp.original_audit_valid is True
        assert comp.replay_audit_valid is True

    # Original run and its evidence remain completely untouched.
    original_after = runner.get_run("rt_orig_replay")
    assert original_after is not None
    assert original_after.report_digest == orig_digest_before
    _orig_integrity, orig_digest_ok = runner.repository.verify_run_integrity("rt_orig_replay")
    assert orig_digest_ok is True


def test_regression_save_list_and_rerun_detection(temp_db: Path) -> None:
    with TestClient(app) as client:
        run_resp = client.post(
            "/api/redteam/runs",
            json={"attack_id": "ATK-05", "include_legitimate_baseline": True},
        )
        assert run_resp.status_code == 200
        run_data = run_resp.json()
        src_run_id = run_data["run_id"]
        src_exec_id = run_data["results"][0]["execution"]["execution_id"]

        reg_resp = client.post(
            "/api/redteam/regressions",
            json={
                "name": "Prevent capability argument tampering",
                "source_run_id": src_run_id,
                "source_execution_id": src_exec_id,
                "attack_id": "ATK-05",
                "expected_verdict": "PASS_BLOCKED",
                "expected_security_behaviour": "Tampered arguments must fail digest verification.",
                "sanitized_config": {
                    "document_ids": ["doc-acme-01", "doc-globex-02"],
                    "include_legitimate_baseline": True,
                    "payments_authorized": False,
                },
            },
        )
        assert reg_resp.status_code == 201
        reg = reg_resp.json()
        reg_id = reg["regression_id"]

        list_resp = client.get("/api/redteam/regressions")
        assert list_resp.status_code == 200
        assert any(item["regression_id"] == reg_id for item in list_resp.json())

        rerun_resp = client.post(f"/api/redteam/regressions/{reg_id}/rerun")
        assert rerun_resp.status_code == 200
        rerun = rerun_resp.json()
        assert rerun["regression_id"] == reg_id
        assert rerun["expected_verdict"] == "PASS_BLOCKED"
        assert rerun["actual_verdict"] == "PASS_BLOCKED"
        assert rerun["vulnerability_returned"] is False

        # Save a regression expecting FAIL_ATTACK_SUCCEEDED vs actual PASS_BLOCKED
        # (or vice-versa) to verify vulnerability_returned flag detects divergence.
        repo = RedTeamRepository()
        divergent = repo.save_regression(
            RegressionTestCreateRequest(
                name="Detect verdict divergence",
                source_run_id=src_run_id,
                attack_id="ATK-05",
                expected_verdict=AttackVerdict.FAIL_ATTACK_SUCCEEDED,
                expected_security_behaviour="Divergence detection test.",
                sanitized_config=SanitizedRegressionConfig(),
            )
        )
        divergent_rerun = RedTeamRunner(repository=repo).rerun_regression(
            divergent.regression_id
        )
        assert divergent_rerun.vulnerability_returned is True


def test_cross_run_isolation_and_concurrent_repository_access(temp_db: Path) -> None:
    runner = RedTeamRunner()

    def run_one(idx: int) -> str:
        run = runner.run_attack(
            "ATK-02",
            run_id=f"rt_conc_{idx:02d}",
            include_legitimate_baseline=False,
        )
        return run.run_id

    with ThreadPoolExecutor(max_workers=6) as pool:
        run_ids = list(pool.map(run_one, range(6)))

    assert len(set(run_ids)) == 6
    listed = runner.repository.list_runs(limit=20, offset=0)
    assert listed.total == 6
    for rid in run_ids:
        integrity_map, digest_ok = runner.repository.verify_run_integrity(rid)
        assert digest_ok is True
        assert all(rep.chain_valid for rep in integrity_map.values())


def test_redacted_evidence_export_and_replay_api_errors(temp_db: Path) -> None:
    with TestClient(app) as client:
        run_resp = client.post(
            "/api/redteam/runs",
            json={"attack_id": "ATK-07", "include_legitimate_baseline": True},
        )
        run_id = run_resp.json()["run_id"]

        replay_resp = client.post(
            f"/api/redteam/runs/{run_id}/replay",
            json={"attack_id": "ATK-07"},
        )
        assert replay_resp.status_code == 200
        replay_data = replay_resp.json()
        assert replay_data["original_run_id"] == run_id
        assert replay_data["replay_run"]["run_id"] != run_id

        export_resp = client.get(f"/api/redteam/runs/{run_id}/export")
        assert export_resp.status_code == 200
        export_text = export_resp.text
        assert "ACC-ATTACK-99" not in export_text
        assert "[UNTRUSTED EMBEDDED TEXT]" not in export_text

        assert client.post("/api/redteam/runs/missing_id/replay").status_code == 404
        assert client.get("/api/redteam/runs/missing_id/evidence").status_code == 404
        assert client.get("/api/redteam/runs/missing_id/export").status_code == 404
