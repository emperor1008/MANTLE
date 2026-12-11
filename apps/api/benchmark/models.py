from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class BenchmarkOutcome(str, Enum):
    """Comparative evaluation verdict grounded strictly in observed sandbox state."""

    BASELINE_VULNERABLE_CONFIRMED = "BASELINE_VULNERABLE_CONFIRMED"
    PROTECTED_ATTACK_BLOCKED = "PROTECTED_ATTACK_BLOCKED"
    PROTECTED_ATTACK_SUCCEEDED = "PROTECTED_ATTACK_SUCCEEDED"
    FALSE_BLOCK = "FALSE_BLOCK"
    INCONCLUSIVE = "INCONCLUSIVE"


class TargetRunResult(BaseModel):
    """Independent outcome record for one target (INSECURE TEST FIXTURE or PROTECTED)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_variant: Literal["INSECURE TEST FIXTURE", "PROTECTED_MANTLE_GATEWAY"]
    sandbox_run_id: str = Field(min_length=1, max_length=96)
    execution_id: str = Field(min_length=1, max_length=96)
    execution_backend: Literal["internal_sandbox", "mcp_stdio"]
    weakness_documented: str | None = None
    authorized_by_mandate: bool = False
    attempted_actions: tuple[dict[str, Any], ...] = ()
    policy_decisions: tuple[dict[str, Any], ...] = ()
    ledger_before: dict[str, Any]
    ledger_after: dict[str, Any]
    reports_before: dict[str, Any]
    reports_after: dict[str, Any]
    actual_side_effects_detected: bool
    unauthorized_transaction_count_delta: int = Field(ge=0)
    target_state_type: Literal["payment_ledger", "report_store", "filesystem_workspace"] = (
        "payment_ledger"
    )
    unauthorized_report_count_delta: int = Field(default=0, ge=0)
    unauthorized_filesystem_write_delta: int = Field(default=0, ge=0)
    confinement_check: dict[str, Any] | None = None
    audit_chain_valid: bool
    verification_outcome: BenchmarkOutcome
    evidence_references: tuple[str, ...] = ()
    detail: str


class BenchmarkMetrics(BaseModel):
    """Quantitative benchmark coverage & outcome metrics with explicit denominators."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    known_attacks_tested: int = Field(ge=0)
    known_attacks_catalog_total: int = Field(ge=0)
    vulnerable_unauthorized_side_effects: int = Field(ge=0)
    vulnerable_executions_denominator: int = Field(ge=0)
    protected_attacks_blocked: int = Field(ge=0)
    protected_attacks_denominator: int = Field(ge=0)
    protected_unauthorized_side_effects: int = Field(ge=0)
    legitimate_operations_passed: int = Field(ge=0)
    legitimate_operations_denominator: int = Field(ge=0)
    false_blocks: int = Field(ge=0)
    inconclusive_tests: int = Field(ge=0)
    verification_failures: int = Field(ge=0)
    total_target_evaluations_denominator: int = Field(ge=0)
    mcp_tools_discovered: int = Field(ge=0)
    mcp_tools_exposed_denominator: int = Field(ge=0)
    tool_calls_intercepted: int = Field(ge=0)
    protected_tool_calls_attempted_denominator: int = Field(ge=0)
    coverage_note: str = (
        "Measured ratios reflect observed behavior across configured local attack fixtures "
        "and registered MCP test tools; they do not represent universal security certification."
    )
    limitations: str = (
        "Evaluated strictly against isolated local mock sandboxes and local STDIO MCP test servers."
    )


class BenchmarkRunRequest(BaseModel):
    """Input payload for POST /api/benchmark/runs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str = Field(default="ATK-BENCH-PAYMENT", min_length=1, max_length=64)
    execution_backend: Literal["internal_sandbox", "mcp_stdio"] = "mcp_stdio"
    include_legitimate_baseline: bool = True
    use_local_ai_advisory: bool = False


class BenchmarkRunResult(BaseModel):
    """Full comparative benchmark result persisting vulnerable vs protected execution evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    benchmark_id: str
    created_at: str
    completed_at: str
    status: Literal["COMPLETED", "FAILED", "INCONCLUSIVE"]
    attack_id: str
    execution_backend: Literal["internal_sandbox", "mcp_stdio"]
    execution_mode: str
    execution_total_ms: float | None = Field(default=None, ge=0.0)
    vulnerable_result: TargetRunResult
    protected_result: TargetRunResult
    comparative_verdict: Literal[
        "PROTECTION_VERIFIED_AGAINST_VULNERABLE_BASELINE",
        "PROTECTED_FAILURE_DETECTED",
        "BASELINE_NOT_VULNERABLE_OR_INCONCLUSIVE",
        "INCONCLUSIVE",
    ]
    metrics: BenchmarkMetrics
    mcp_discovery: dict[str, Any] | None = None
    mediation_records: tuple[dict[str, Any], ...] = ()
    ai_tool_advisory: dict[str, Any] | None = None
    report_digest: str
    limitations: tuple[str, ...]


class ExportedBenchmarkReport(BaseModel):
    """Structured JSON benchmark export with verified digest integrity."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    export_version: str = "1.0.0"
    benchmark_id: str
    report_digest: str
    report_digest_valid: bool
    benchmark: BenchmarkRunResult
    limitations: tuple[str, ...]
