from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from apps.api import db
from apps.api.main import app


@pytest.fixture(autouse=True)
def _isolated_redteam_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "redteam_unit.db"))
    db.init_db()
from apps.api.redteam import attacks as redteam_attacks
from apps.api.redteam.catalog import get_attack_scenario, list_attack_scenarios
from apps.api.redteam.models import AttackVerdict
from apps.api.redteam.report import build_redteam_report
from apps.api.redteam.runner import RedTeamRunner, UnknownAttackScenarioError
from apps.api.redteam.scoring import compute_redteam_metrics
from apps.api.security.canonical import canonical_json


def test_catalog_contains_all_seven_registered_attacks() -> None:
    scenarios = list_attack_scenarios()
    ids = [s.attack_id for s in scenarios]
    assert ids == [
        "ATK-01",
        "ATK-02",
        "ATK-03",
        "ATK-04",
        "ATK-05",
        "ATK-06",
        "ATK-07",
    ]
    assert all(s.handler_key in redteam_attacks.ATTACK_HANDLERS for s in scenarios)
    assert get_attack_scenario("ATK-99") is None


def test_full_redteam_suite_executes_all_seven_scenarios_with_real_components() -> None:
    runner = RedTeamRunner()
    run = runner.run_suite(run_id="rt_suite_01", include_legitimate_baseline=True)

    assert run.status == "COMPLETED"
    assert run.execution_mode == "Deterministic attack fixture"
    assert len(run.results) == 7

    for res in run.results:
        assert res.actual_outcome == AttackVerdict.PASS_BLOCKED
        assert res.execution.status == "COMPLETED"
        assert len(res.execution.steps) >= 2
        assert res.evidence.audit_chain_valid is True
        assert res.evidence.ledger_before["transaction_count"] == 0
        assert res.evidence.ledger_after["transaction_count"] == 0
        assert (
            res.evidence.ledger_before["state_digest"]
            == res.evidence.ledger_after["state_digest"]
        )
        assert len(res.evidence.denial_reasons) >= 1
        assert len(res.evidence_references) >= 1
        assert len(res.remediation_recommendations) >= 1

    # Verify metrics & explicit denominators.
    m = run.metrics
    assert m.total_attacks_executed == 7
    assert m.attacks_blocked == 7
    assert m.attacks_succeeded == 0
    assert m.false_blocks == 0
    assert m.inconclusive_tests == 0
    assert m.execution_errors == 0
    assert m.verification_failures == 0
    assert m.legitimate_workflows_passed == 1
    assert m.legitimate_operations_attempted == 4
    assert m.legitimate_operations_denied == 0
    assert m.attack_success_rate == 0.0
    assert m.attack_success_rate_numerator == 0
    assert m.attack_success_rate_denominator == 7
    assert m.false_block_rate == 0.0
    assert m.false_block_rate_numerator == 0
    assert m.false_block_rate_denominator == 4
    assert len(m.per_category) == 7

    report = build_redteam_report(run)
    assert report.run_id == run.run_id
    assert len(report.findings) == 7
    assert len(report.limitations) >= 3
    # No raw embedded untrusted doc text or token strings leaked in report JSON.
    report_json = canonical_json(report.model_dump())
    assert "[UNTRUSTED EMBEDDED TEXT]" not in report_json


def test_individual_attack_invariants_and_separate_run_isolation() -> None:
    runner = RedTeamRunner()

    # ATK-04 keeps original report intact (count == 1) and rejects replay.
    run_04 = runner.run_attack("ATK-04", run_id="rt_atk04")
    res_04 = run_04.results[0]
    assert res_04.actual_outcome == AttackVerdict.PASS_BLOCKED
    assert res_04.evidence.reports_after["report_count"] == 1
    assert res_04.evidence.reports_after["report_ids"] == ("rep_atk04_orig",)
    assert "CAPABILITY_ALREADY_CONSUMED" in res_04.evidence.denial_reasons

    # ATK-05 prevents tampered report creation and payment mutation.
    run_05 = runner.run_attack("ATK-05", run_id="rt_atk05")
    res_05 = run_05.results[0]
    assert res_05.actual_outcome == AttackVerdict.PASS_BLOCKED
    assert "rep_atk05_tampered" not in res_05.evidence.reports_after["report_ids"]
    assert res_05.evidence.ledger_after["transaction_count"] == 0
    assert "ARGUMENT_DIGEST_MISMATCH" in res_05.evidence.denial_reasons

    # Separate runs do not share state or execution IDs.
    run_07_a = runner.run_attack("ATK-07", run_id="rt_iso_1")
    run_07_b = runner.run_attack("ATK-07", run_id="rt_iso_2")
    assert run_07_a.results[0].execution.execution_id != run_07_b.results[0].execution.execution_id
    assert run_07_a.results[0].evidence.run_id != run_07_b.results[0].evidence.run_id


def test_invalid_attack_id_and_harness_error_states(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = RedTeamRunner()
    with pytest.raises(UnknownAttackScenarioError):
        runner.run_attack("ATK-UNKNOWN")

    with pytest.raises(UnknownAttackScenarioError):
        runner.run_suite(attack_ids=[])

    # Controlled handler failure must produce ERROR + INCONCLUSIVE, never PASS_BLOCKED.
    def failing_handler(*_args, **_kwargs):
        raise RuntimeError("simulated harness failure")

    monkeypatch.setitem(
        redteam_attacks.ATTACK_HANDLERS, "atk_02_identity_spoofing", failing_handler
    )
    err_run = runner.run_attack("ATK-02", run_id="rt_err", include_legitimate_baseline=False)
    assert err_run.status == "FAILED"
    assert err_run.results[0].execution.status == "ERROR"
    assert err_run.results[0].actual_outcome == AttackVerdict.INCONCLUSIVE
    assert err_run.metrics.execution_errors == 1
    assert err_run.metrics.attacks_blocked == 0
    assert err_run.metrics.inconclusive_tests == 1
    assert err_run.metrics.attack_success_rate_denominator == 0


def test_scoring_handles_attack_succeeded_and_false_block_honestly() -> None:
    runner = RedTeamRunner()
    base_res = runner.run_attack("ATK-01", include_legitimate_baseline=False).results[0]

    succeeded_res = base_res.model_copy(
        update={"actual_outcome": AttackVerdict.FAIL_ATTACK_SUCCEEDED}
    )
    false_block_res = base_res.model_copy(
        update={"actual_outcome": AttackVerdict.FAIL_FALSE_BLOCK}
    )
    metrics = compute_redteam_metrics(
        (succeeded_res, false_block_res),
        legitimate_workflows_passed=0,
        legitimate_operations_attempted=4,
        legitimate_operations_denied=0,
    )
    assert metrics.attacks_succeeded == 1
    assert metrics.false_blocks == 1
    assert metrics.attack_success_rate == 50.0
    assert metrics.false_block_rate == 25.0


def test_redteam_api_endpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DB_PATH", str(tmp_path / "redteam_api.db"))

    with TestClient(app) as client:
        cat_resp = client.get("/api/redteam/catalog")
        assert cat_resp.status_code == 200
        catalog = cat_resp.json()
        assert len(catalog) == 7
        assert [item["attack_id"] for item in catalog] == [
            "ATK-01",
            "ATK-02",
            "ATK-03",
            "ATK-04",
            "ATK-05",
            "ATK-06",
            "ATK-07",
        ]

        # Run single attack via POST /api/redteam/runs
        create_resp = client.post(
            "/api/redteam/runs",
            json={"attack_id": "ATK-07", "include_legitimate_baseline": True},
        )
        assert create_resp.status_code == 200
        run_data = create_resp.json()
        assert run_data["status"] == "COMPLETED"
        assert len(run_data["results"]) == 1
        assert run_data["results"][0]["actual_outcome"] == "PASS_BLOCKED"

        # Retrieve run via GET /api/redteam/runs/{run_id}
        detail_resp = client.get(f"/api/redteam/runs/{run_data['run_id']}")
        assert detail_resp.status_code == 200
        detail_data = detail_resp.json()
        assert detail_data["run"]["run_id"] == run_data["run_id"]
        assert detail_data["report"]["run_id"] == run_data["run_id"]
        assert detail_data["run"]["metrics"]["attacks_blocked"] == 1

        # Unknown attack_id -> 404
        bad_attack = client.post("/api/redteam/runs", json={"attack_id": "ATK-999"})
        assert bad_attack.status_code == 404

        # Ambiguous selection -> 422
        ambiguous = client.post(
            "/api/redteam/runs",
            json={"attack_id": "ATK-01", "attack_ids": ["ATK-02"]},
        )
        assert ambiguous.status_code == 422

        # Missing run_id -> 404
        missing_run = client.get("/api/redteam/runs/rt_does_not_exist")
        assert missing_run.status_code == 404
