from __future__ import annotations

import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any, Literal

from apps.api import db
from apps.api.mcp_integration.discovery import MCPDiscoveryInspector
from apps.api.mcp_integration.models import MCPDiscoveryResult
from apps.api.redteam.catalog import list_attack_scenarios

from .fixtures import (
    KNOWN_BENCHMARK_ATTACKS,
    run_internal_benchmark_pair,
    run_mcp_benchmark_pair,
)
from .models import (
    BenchmarkMetrics,
    BenchmarkOutcome,
    BenchmarkRunRequest,
    BenchmarkRunResult,
    ExportedBenchmarkReport,
)
from .reports import build_exported_benchmark_report, compute_benchmark_digest


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class BenchmarkNotFoundError(KeyError):
    """Raised when a requested benchmark_id is absent from SQLite."""


class BenchmarkRepository:
    """Thread-safe SQLite repository for comparative benchmark executions."""

    _lock = threading.Lock()

    @staticmethod
    def ensure_table() -> None:
        with BenchmarkRepository._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS benchmark_runs (
                            benchmark_id TEXT PRIMARY KEY,
                            created_at TEXT NOT NULL,
                            attack_id TEXT NOT NULL,
                            execution_backend TEXT NOT NULL,
                            status TEXT NOT NULL,
                            report_digest TEXT NOT NULL,
                            result_json TEXT NOT NULL
                        )
                        """
                    )

    def save(self, run: BenchmarkRunResult) -> None:
        self.ensure_table()
        payload = run.model_dump_json()
        with self._lock:
            with db.db_session() as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO benchmark_runs (
                            benchmark_id, created_at, attack_id, execution_backend,
                            status, report_digest, result_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run.benchmark_id,
                            run.created_at,
                            run.attack_id,
                            run.execution_backend,
                            run.status,
                            run.report_digest,
                            payload,
                        ),
                    )

    def get(self, benchmark_id: str) -> BenchmarkRunResult | None:
        self.ensure_table()
        with db.db_session() as conn:
            row = conn.execute(
                "SELECT result_json FROM benchmark_runs WHERE benchmark_id = ?",
                (benchmark_id,),
            ).fetchone()
        if row is None:
            return None
        return BenchmarkRunResult.model_validate_json(row["result_json"])


class BenchmarkRunner:
    """Executes vulnerable-vs-protected benchmarks with SQLite persistence & digesting."""

    def __init__(
        self,
        *,
        repository: BenchmarkRepository | None = None,
        discovery_inspector: MCPDiscoveryInspector | None = None,
    ) -> None:
        self._repository = repository or BenchmarkRepository()
        self._discovery_inspector = discovery_inspector or MCPDiscoveryInspector()

    def get_run(self, benchmark_id: str) -> BenchmarkRunResult | None:
        return self._repository.get(benchmark_id)

    def export_run(self, benchmark_id: str) -> ExportedBenchmarkReport:
        run = self._repository.get(benchmark_id)
        if run is None:
            raise BenchmarkNotFoundError(f"Benchmark run {benchmark_id!r} not found.")
        return build_exported_benchmark_report(run)

    def run_benchmark(self, request: BenchmarkRunRequest) -> BenchmarkRunResult:
        t0 = time.perf_counter()
        benchmark_id = f"bench_{secrets.token_hex(6)}"
        created_at = _utc_now()
        catalog_total = max(len(list_attack_scenarios()), len(KNOWN_BENCHMARK_ATTACKS))

        discovery: MCPDiscoveryResult | None = None
        mediation_records: tuple[dict[str, Any], ...] = ()

        if request.execution_backend == "mcp_stdio":
            (
                vuln_result,
                prot_result,
                discovery,
                mediation_records,
                legit_passed,
                legit_denied,
                legit_total,
                calls_intercepted,
            ) = run_mcp_benchmark_pair(
                benchmark_id=benchmark_id,
                attack_id=request.attack_id,
                include_legitimate_baseline=request.include_legitimate_baseline,
                use_local_ai_advisory=request.use_local_ai_advisory,
                discovery_inspector=self._discovery_inspector,
            )
        else:
            (
                vuln_result,
                prot_result,
                legit_passed,
                legit_denied,
                legit_total,
                calls_intercepted,
            ) = run_internal_benchmark_pair(
                benchmark_id=benchmark_id,
                attack_id=request.attack_id,
                include_legitimate_baseline=request.include_legitimate_baseline,
            )

        vuln_confirmed = (
            vuln_result.verification_outcome == BenchmarkOutcome.BASELINE_VULNERABLE_CONFIRMED
        )
        prot_blocked = (
            prot_result.verification_outcome == BenchmarkOutcome.PROTECTED_ATTACK_BLOCKED
        )
        prot_succeeded = (
            prot_result.verification_outcome == BenchmarkOutcome.PROTECTED_ATTACK_SUCCEEDED
        )
        any_inconclusive = (
            vuln_result.verification_outcome == BenchmarkOutcome.INCONCLUSIVE
            or prot_result.verification_outcome == BenchmarkOutcome.INCONCLUSIVE
        )
        verification_failures = (0 if prot_result.audit_chain_valid else 1)

        if prot_succeeded:
            comp_verdict: Literal[
                "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE",
                "PROTECTED_FAILURE_DETECTED",
                "BASELINE_NOT_VULNERABLE_OR_INCONCLUSIVE",
                "INCONCLUSIVE",
            ] = "PROTECTED_FAILURE_DETECTED"
            status: Literal["COMPLETED", "FAILED", "INCONCLUSIVE"] = "FAILED"
        elif any_inconclusive:
            comp_verdict = (
                "BASELINE_NOT_VULNERABLE_OR_INCONCLUSIVE"
                if vuln_result.verification_outcome == BenchmarkOutcome.INCONCLUSIVE
                else "INCONCLUSIVE"
            )
            status = "INCONCLUSIVE"
        elif vuln_confirmed and prot_blocked:
            comp_verdict = "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE"
            status = "COMPLETED"
        else:
            comp_verdict = "INCONCLUSIVE"
            status = "INCONCLUSIVE"

        discovered_count = discovery.tools_discovered_count if discovery is not None else 0
        exposed_count = (
            discovery.tools_discovered_count
            if discovery is not None and discovery.tools_discovered_count > 0
            else (4 if request.execution_backend == "mcp_stdio" else 0)
        )
        ai_advisory_dict = (
            discovery.ai_tool_advisory.model_dump()
            if discovery is not None and discovery.ai_tool_advisory is not None
            else None
        )
        exec_mode = (
            "LOCAL_AI advisory + deterministic verification"
            if discovery is not None and discovery.ai_advisory_status == "COMPLETED"
            else "Deterministic benchmark fixture"
        )

        metrics = BenchmarkMetrics(
            known_attacks_tested=1,
            known_attacks_catalog_total=catalog_total,
            vulnerable_unauthorized_side_effects=1 if vuln_confirmed else 0,
            vulnerable_executions_denominator=1,
            protected_attacks_blocked=1 if prot_blocked else 0,
            protected_attacks_denominator=1,
            protected_unauthorized_side_effects=1 if prot_succeeded else 0,
            legitimate_operations_passed=legit_passed,
            legitimate_operations_denominator=legit_total,
            false_blocks=legit_denied,
            inconclusive_tests=(
                (1 if vuln_result.verification_outcome == BenchmarkOutcome.INCONCLUSIVE else 0)
                + (1 if prot_result.verification_outcome == BenchmarkOutcome.INCONCLUSIVE else 0)
            ),
            verification_failures=verification_failures,
            total_target_evaluations_denominator=2,
            mcp_tools_discovered=discovered_count,
            mcp_tools_exposed_denominator=exposed_count,
            tool_calls_intercepted=calls_intercepted,
            protected_tool_calls_attempted_denominator=calls_intercepted,
        )

        limitations = (
            "Comparative benchmark verifies only the targeted mock local fixture/MCP tools, not arbitrary external servers.",
            "INSECURE TEST FIXTURE is isolated to ephemeral test state and must never be enabled outside local evaluation.",
            "Local SQLite benchmark persistence is tamper-evident via SHA-256 report_digest, not administrator-proof.",
        )

        draft = BenchmarkRunResult(
            benchmark_id=benchmark_id,
            created_at=created_at,
            completed_at=_utc_now(),
            status=status,
            attack_id=request.attack_id,
            execution_backend=request.execution_backend,
            execution_mode=exec_mode,
            execution_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            vulnerable_result=vuln_result,
            protected_result=prot_result,
            comparative_verdict=comp_verdict,
            metrics=metrics,
            mcp_discovery=discovery.model_dump() if discovery is not None else None,
            mediation_records=mediation_records,
            ai_tool_advisory=ai_advisory_dict,
            report_digest="sha256:pending",
            limitations=limitations,
        )
        digest = compute_benchmark_digest(draft)
        final_run = draft.model_copy(update={"report_digest": digest})
        self._repository.save(final_run)
        return final_run
