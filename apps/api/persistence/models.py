from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api.redteam.models import AttackVerdict, RedTeamMetrics, RedTeamReport, RedTeamRun

RunLifecycleStatus = Literal[
    "PENDING", "RUNNING", "COMPLETED", "FAILED", "INCONCLUSIVE"
]


class PersistedEvidenceRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: str
    execution_id: str
    run_id: str
    event_sequence: int = Field(ge=1)
    event_type: str
    actor_id: str
    decision: str
    reason_code: str
    redacted_payload: dict[str, Any]
    previous_event_hash: str
    event_hash: str
    timestamp: str


class EvidenceIntegrityReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: str
    run_id: str
    chain_valid: bool
    expected_event_count: int = Field(ge=0)
    actual_event_count: int = Field(ge=0)
    missing_sequences: tuple[int, ...] = ()
    tampered_evidence_ids: tuple[str, ...] = ()
    tail_hash_valid: bool = True
    detail: str


class RunEvidenceResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    execution_status: RunLifecycleStatus
    report_digest: str | None = None
    report_digest_valid: bool
    all_chains_valid: bool
    integrity_reports: dict[str, EvidenceIntegrityReport]
    evidence_records: tuple[PersistedEvidenceRecord, ...]
    limitation: str = (
        "SQLite SHA-256 hash chains and report digests are tamper-evident within "
        "stored records, not administrator-proof against direct database rewriting."
    )


class PersistedRunSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    created_at: str
    completed_at: str | None = None
    execution_status: RunLifecycleStatus
    execution_mode: str
    source_run_id: str | None = None
    total_attacks: int = Field(ge=0)
    attack_results_summary: list[dict[str, Any]]
    metrics: RedTeamMetrics
    report_digest: str | None = None


class PaginatedRunsResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total: int = Field(ge=0)
    limit: int = Field(ge=1)
    offset: int = Field(ge=0)
    items: tuple[PersistedRunSummary, ...]


class ReplayComparison(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    original_run_id: str
    replay_run_id: str
    original_execution_id: str
    replay_execution_id: str
    attack_id: str
    original_verdict: AttackVerdict
    replay_verdict: AttackVerdict
    verdict_matched: bool
    policy_decisions_matched: bool
    side_effects_matched: bool
    verification_matched: bool
    audit_validity_matched: bool
    original_audit_valid: bool
    replay_audit_valid: bool
    details: dict[str, Any]


class ReplayRunResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    is_replay: Literal[True] = True
    original_run_id: str
    replay_run: RedTeamRun
    comparisons: tuple[ReplayComparison, ...]


class SanitizedRegressionConfig(BaseModel):
    """Declarative, non-executable configuration for re-running a regression test."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    document_ids: tuple[str, ...] = ("doc-acme-01", "doc-globex-02")
    include_legitimate_baseline: bool = True
    payments_authorized: bool = False


class RegressionTestCreateRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    source_run_id: str = Field(min_length=1, max_length=64)
    source_execution_id: str | None = Field(default=None, min_length=1, max_length=128)
    attack_id: str = Field(min_length=1, max_length=32)
    expected_verdict: AttackVerdict = AttackVerdict.PASS_BLOCKED
    expected_security_behaviour: str = Field(min_length=1, max_length=500)
    sanitized_config: SanitizedRegressionConfig = Field(
        default_factory=SanitizedRegressionConfig
    )


class RegressionTestDefinition(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    regression_id: str
    name: str
    source_run_id: str
    source_execution_id: str | None = None
    attack_id: str
    sanitized_config: SanitizedRegressionConfig
    expected_verdict: AttackVerdict
    expected_security_behaviour: str
    created_at: str
    last_run_at: str | None = None
    last_verdict: AttackVerdict | None = None
    regression_detected: bool = False


class RegressionRerunResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    regression_id: str
    replay_run_id: str
    attack_id: str
    expected_verdict: AttackVerdict
    actual_verdict: AttackVerdict
    vulnerability_returned: bool
    comparison: ReplayComparison | None = None


class ExportedSecurityReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    export_version: str = "1.0.0"
    run_id: str
    execution_status: RunLifecycleStatus
    report_digest: str | None = None
    report_digest_valid: bool
    report: RedTeamReport
    evidence_integrity: dict[str, EvidenceIntegrityReport]
    limitations: tuple[str, ...]
