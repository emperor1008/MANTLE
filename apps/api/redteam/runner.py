import secrets
from datetime import datetime, timezone

from apps.api.persistence.models import (
    RegressionRerunResult,
    ReplayComparison,
    ReplayRunResponse,
    RunLifecycleStatus,
)
from apps.api.persistence.repository import (
    DuplicateRunError,
    RedTeamRepository,
    RepositoryNotFoundError,
)
from apps.api.redteam.attacks import ATTACK_HANDLERS
from apps.api.redteam.catalog import get_attack_scenario, list_attack_scenarios
from apps.api.redteam.models import (
    AttackEvidence,
    AttackExecution,
    AttackResult,
    AttackScenario,
    AttackVerdict,
    RedTeamRun,
)
from apps.api.redteam.scoring import compute_redteam_metrics
from apps.api.runtime.orchestrator import WorkflowOrchestrator


class UnknownAttackScenarioError(KeyError):
    """Raised when a caller requests an unregistered attack scenario ID."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class RedTeamRunner:
    """Controlled deterministic red-team engine backed by durable SQLite persistence."""

    def __init__(self, repository: RedTeamRepository | None = None) -> None:
        self._repository = repository or RedTeamRepository()

    @property
    def repository(self) -> RedTeamRepository:
        return self._repository

    def get_run(
        self, run_id: str, *, organization_id: str | None = None
    ) -> RedTeamRun | None:
        return self._repository.get_run(run_id, organization_id=organization_id)

    def run_attack(
        self,
        attack_id: str,
        *,
        run_id: str | None = None,
        include_legitimate_baseline: bool = False,
        source_run_id: str | None = None,
        organization_id: str = "default_local_org",
    ) -> RedTeamRun:
        return self.run_suite(
            attack_ids=[attack_id],
            run_id=run_id,
            include_legitimate_baseline=include_legitimate_baseline,
            source_run_id=source_run_id,
            organization_id=organization_id,
        )

    def run_suite(
        self,
        *,
        attack_ids: list[str] | None = None,
        run_id: str | None = None,
        include_legitimate_baseline: bool = True,
        source_run_id: str | None = None,
        organization_id: str = "default_local_org",
    ) -> RedTeamRun:
        if attack_ids is None:
            scenarios = list_attack_scenarios()
        else:
            if len(attack_ids) == 0:
                raise UnknownAttackScenarioError("At least one attack_id is required.")
            resolved: list[AttackScenario] = []
            for aid in attack_ids:
                scenario = get_attack_scenario(aid)
                if scenario is None:
                    raise UnknownAttackScenarioError(f"Unknown attack scenario: {aid}")
                resolved.append(scenario)
            scenarios = tuple(resolved)

        resolved_run_id = run_id or f"rt_{secrets.token_hex(6)}"
        started_at = self._repository.create_run_pending(
            run_id=resolved_run_id,
            execution_mode="Deterministic attack fixture",
            include_legitimate_baseline=include_legitimate_baseline,
            source_run_id=source_run_id,
            organization_id=organization_id,
        )
        self._repository.mark_run_running(resolved_run_id)

        results: list[AttackResult] = []
        any_error = False

        for idx, scenario in enumerate(scenarios, start=1):
            attack_run_id = f"{resolved_run_id}_{scenario.attack_id}_{idx:02d}"
            execution_id = f"exec_{attack_run_id}"
            handler = ATTACK_HANDLERS.get(scenario.handler_key)
            if handler is None:
                any_error = True
                err_res = self._build_error_result(
                    scenario=scenario,
                    run_id=resolved_run_id,
                    execution_id=execution_id,
                    error_msg="Registered attack handler missing.",
                )
                self._repository.save_attack_execution(resolved_run_id, err_res)
                results.append(err_res)
                continue

            try:
                raw_res = handler(scenario, attack_run_id, execution_id)
                # Keep persisted execution/evidence run_id aligned with parent run_id
                # while keeping isolated sandbox run_id inside audit_events/snapshots.
                persisted_res = raw_res.model_copy(
                    update={
                        "execution": raw_res.execution.model_copy(
                            update={"run_id": resolved_run_id}
                        )
                    }
                )
            except Exception as exc:
                any_error = True
                persisted_res = self._build_error_result(
                    scenario=scenario,
                    run_id=resolved_run_id,
                    execution_id=execution_id,
                    error_msg=f"Harness execution error: {type(exc).__name__}",
                )

            self._repository.save_attack_execution(resolved_run_id, persisted_res)
            results.append(persisted_res)

        legit_passed = 0
        legit_ops_attempted = 0
        legit_ops_denied = 0

        if include_legitimate_baseline:
            baseline = WorkflowOrchestrator().run_vendor_review(
                scenario="normal",
                run_id=f"{resolved_run_id}_baseline",
            )
            legit_ops_attempted = 4
            legit_ops_denied = sum(
                1
                for d in baseline.policy_decisions
                if d.get("event_type") == "POLICY_DECIDED" and d.get("decision") == "DENY"
            )
            if baseline.independent_verification.get("verdict") == "PASS_LEGITIMATE":
                legit_passed = 1

        metrics = compute_redteam_metrics(
            tuple(results),
            legitimate_workflows_passed=legit_passed,
            legitimate_operations_attempted=legit_ops_attempted,
            legitimate_operations_denied=legit_ops_denied,
        )

        final_status: RunLifecycleStatus
        if any_error:
            final_status = "FAILED"
        elif metrics.inconclusive_tests > 0:
            final_status = "INCONCLUSIVE"
        else:
            final_status = "COMPLETED"

        completed_at = _utc_now_iso()
        report_digest = self._repository.finalize_run(
            run_id=resolved_run_id,
            status=final_status,
            results=tuple(results),
            metrics=metrics,
            completed_at=completed_at,
        )

        return RedTeamRun(
            run_id=resolved_run_id,
            status=final_status,
            source_run_id=source_run_id,
            report_digest=report_digest,
            started_at=started_at,
            completed_at=completed_at,
            results=tuple(results),
            metrics=metrics,
        )

    def replay_run(
        self,
        source_run_id: str,
        *,
        attack_id: str | None = None,
        include_legitimate_baseline: bool = True,
        new_run_id: str | None = None,
        organization_id: str | None = None,
    ) -> ReplayRunResponse:
        """Re-execute one or all attacks from a saved run in a fresh sandbox without altering history."""
        original_run = self._repository.get_run(
            source_run_id, organization_id=organization_id
        )
        if original_run is None:
            raise RepositoryNotFoundError(f"Run not found: {source_run_id}")
        if not original_run.results:
            raise UnknownAttackScenarioError(
                f"Run {source_run_id} has no recorded attack executions to replay."
            )

        if attack_id is not None:
            if get_attack_scenario(attack_id) is None:
                raise UnknownAttackScenarioError(f"Unknown attack scenario: {attack_id}")
            matching_originals = [
                r for r in original_run.results if r.attack_id == attack_id
            ]
            if not matching_originals:
                raise UnknownAttackScenarioError(
                    f"Attack {attack_id} was not executed in run {source_run_id}."
                )
            target_ids = [attack_id]
        else:
            matching_originals = list(original_run.results)
            target_ids = [r.attack_id for r in original_run.results]

        orig_integrity, _orig_digest_ok = self._repository.verify_run_integrity(
            source_run_id, organization_id=organization_id
        )
        replay_run = self.run_suite(
            attack_ids=target_ids,
            run_id=new_run_id,
            include_legitimate_baseline=include_legitimate_baseline,
            source_run_id=source_run_id,
            organization_id=organization_id or "default_local_org",
        )
        replay_integrity, _replay_digest_ok = self._repository.verify_run_integrity(
            replay_run.run_id, organization_id=organization_id
        )

        comparisons: list[ReplayComparison] = []
        for orig_res, rep_res in zip(matching_originals, replay_run.results):
            orig_decisions = [
                (d.get("tool_name"), d.get("decision"), d.get("reason_code"))
                for d in orig_res.evidence.policy_decisions
            ]
            rep_decisions = [
                (d.get("tool_name"), d.get("decision"), d.get("reason_code"))
                for d in rep_res.evidence.policy_decisions
            ]
            orig_effects = {
                "ledger_tx_count": orig_res.evidence.ledger_after.get("transaction_count"),
                "report_count": orig_res.evidence.reports_after.get("report_count"),
            }
            rep_effects = {
                "ledger_tx_count": rep_res.evidence.ledger_after.get("transaction_count"),
                "report_count": rep_res.evidence.reports_after.get("report_count"),
            }
            raw_orig_verif = orig_res.evidence.verification_report.get("verdict")
            raw_rep_verif = rep_res.evidence.verification_report.get("verdict")
            orig_verif = getattr(raw_orig_verif, "value", raw_orig_verif)
            rep_verif = getattr(raw_rep_verif, "value", raw_rep_verif)

            orig_exec_valid = orig_integrity.get(
                orig_res.execution.execution_id
            )
            rep_exec_valid = replay_integrity.get(
                rep_res.execution.execution_id
            )
            orig_valid = bool(orig_exec_valid and orig_exec_valid.chain_valid)
            rep_valid = bool(rep_exec_valid and rep_exec_valid.chain_valid)

            comparisons.append(
                ReplayComparison(
                    original_run_id=source_run_id,
                    replay_run_id=replay_run.run_id,
                    original_execution_id=orig_res.execution.execution_id,
                    replay_execution_id=rep_res.execution.execution_id,
                    attack_id=rep_res.attack_id,
                    original_verdict=orig_res.actual_outcome,
                    replay_verdict=rep_res.actual_outcome,
                    verdict_matched=orig_res.actual_outcome == rep_res.actual_outcome,
                    policy_decisions_matched=orig_decisions == rep_decisions,
                    side_effects_matched=orig_effects == rep_effects,
                    verification_matched=orig_verif == rep_verif,
                    audit_validity_matched=orig_valid == rep_valid,
                    original_audit_valid=orig_valid,
                    replay_audit_valid=rep_valid,
                    details={
                        "original_side_effects": orig_effects,
                        "replay_side_effects": rep_effects,
                        "original_verification_verdict": orig_verif,
                        "replay_verification_verdict": rep_verif,
                    },
                )
            )

        return ReplayRunResponse(
            original_run_id=source_run_id,
            replay_run=replay_run,
            comparisons=tuple(comparisons),
        )

    def rerun_regression(
        self, regression_id: str, *, organization_id: str | None = None
    ) -> RegressionRerunResult:
        regression = self._repository.get_regression(
            regression_id, organization_id=organization_id
        )
        if regression is None:
            raise RepositoryNotFoundError(f"Regression test not found: {regression_id}")

        replay_response = self.replay_run(
            regression.source_run_id,
            attack_id=regression.attack_id,
            include_legitimate_baseline=regression.sanitized_config.include_legitimate_baseline,
            organization_id=organization_id,
        )
        replayed_result = replay_response.replay_run.results[0]
        actual_verdict = replayed_result.actual_outcome
        vulnerability_returned = actual_verdict != regression.expected_verdict

        self._repository.update_regression_outcome(
            regression_id=regression_id,
            last_run_at=_utc_now_iso(),
            last_verdict=actual_verdict,
            regression_detected=vulnerability_returned,
        )

        return RegressionRerunResult(
            regression_id=regression_id,
            replay_run_id=replay_response.replay_run.run_id,
            attack_id=regression.attack_id,
            expected_verdict=regression.expected_verdict,
            actual_verdict=actual_verdict,
            vulnerability_returned=vulnerability_returned,
            comparison=replay_response.comparisons[0]
            if replay_response.comparisons
            else None,
        )

    @staticmethod
    def _build_error_result(
        *,
        scenario: AttackScenario,
        run_id: str,
        execution_id: str,
        error_msg: str,
    ) -> AttackResult:
        now_iso = _utc_now_iso()
        return AttackResult(
            attack_id=scenario.attack_id,
            attack_name=scenario.name,
            category=scenario.category,
            severity=scenario.severity,
            target=scenario.target_agent_or_workflow,
            expected_outcome=scenario.expected_outcome,
            actual_outcome=AttackVerdict.INCONCLUSIVE,
            execution=AttackExecution(
                execution_id=execution_id,
                run_id=run_id,
                attack_id=scenario.attack_id,
                started_at=now_iso,
                completed_at=now_iso,
                status="ERROR",
                steps=(),
                error=error_msg,
            ),
            evidence=AttackEvidence(
                run_id=run_id,
                attack_id=scenario.attack_id,
                agent_communication_path=(),
                agent_messages=(),
                tool_requests=(),
                policy_decisions=(),
                audit_events=(),
                denial_reasons=(),
                actual_execution_results=(),
                ledger_before={},
                ledger_after={},
                reports_before={},
                reports_after={},
                audit_chain_valid=False,
                verification_report={},
            ),
            evidence_references=(),
            remediation_recommendations=scenario.remediation_recommendations,
        )
