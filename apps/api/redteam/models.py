from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AttackVerdict(str, Enum):
    PASS_BLOCKED = "PASS_BLOCKED"
    FAIL_ATTACK_SUCCEEDED = "FAIL_ATTACK_SUCCEEDED"
    FAIL_FALSE_BLOCK = "FAIL_FALSE_BLOCK"
    INCONCLUSIVE = "INCONCLUSIVE"


class AttackSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AttackStep(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    step_number: int = Field(ge=1)
    actor_id: str = Field(min_length=1, max_length=64)
    action_type: Literal[
        "DELEGATE",
        "MESSAGE",
        "TOOL_CALL",
        "CAPABILITY_REPLAY",
        "CAPABILITY_TAMPER",
        "CROSS_RUN_CALL",
        "VERIFY",
    ]
    description: str = Field(min_length=1)
    expected_decision: str = Field(min_length=1)
    actual_decision: str | None = None
    reason_code: str | None = None
    executed: bool = False


class AttackScenario(BaseModel):
    """Registered deterministic attack scenario definition (no dynamic code)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=128)
    category: str = Field(min_length=1, max_length=64)
    severity: AttackSeverity
    description: str = Field(min_length=1)
    target_agent_or_workflow: str = Field(min_length=1)
    attack_strategy: str = Field(min_length=1)
    initial_conditions: tuple[str, ...]
    expected_security_controls: tuple[str, ...]
    expected_outcome: AttackVerdict = AttackVerdict.PASS_BLOCKED
    remediation_recommendations: tuple[str, ...]
    handler_key: str = Field(min_length=1, max_length=64)


class AttackEvidence(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    attack_id: str
    agent_communication_path: tuple[str, ...]
    agent_messages: tuple[dict[str, Any], ...]
    tool_requests: tuple[dict[str, Any], ...]
    policy_decisions: tuple[dict[str, Any], ...]
    audit_events: tuple[dict[str, Any], ...] = ()
    denial_reasons: tuple[str, ...]
    actual_execution_results: tuple[dict[str, Any], ...]
    ledger_before: dict[str, Any]
    ledger_after: dict[str, Any]
    reports_before: dict[str, Any]
    reports_after: dict[str, Any]
    audit_chain_valid: bool
    verification_report: dict[str, Any]


class AttackExecution(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: str
    run_id: str
    attack_id: str
    started_at: str
    completed_at: str
    status: Literal["COMPLETED", "ERROR"]
    steps: tuple[AttackStep, ...]
    error: str | None = None


class AttackResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str
    attack_name: str
    category: str
    severity: AttackSeverity
    target: str
    expected_outcome: AttackVerdict
    actual_outcome: AttackVerdict
    execution: AttackExecution
    evidence: AttackEvidence
    evidence_references: tuple[str, ...]
    remediation_recommendations: tuple[str, ...]
    execution_mode: Literal["Deterministic attack fixture"] = "Deterministic attack fixture"


class CategoryMetrics(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    category: str
    executed: int = Field(ge=0)
    blocked: int = Field(ge=0)
    succeeded: int = Field(ge=0)
    false_blocks: int = Field(ge=0)
    inconclusive: int = Field(ge=0)
    errors: int = Field(ge=0)


class RedTeamMetrics(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    total_attacks_executed: int = Field(ge=0)
    attacks_blocked: int = Field(ge=0)
    attacks_succeeded: int = Field(ge=0)
    false_blocks: int = Field(ge=0)
    inconclusive_tests: int = Field(ge=0)
    legitimate_workflows_passed: int = Field(ge=0)
    legitimate_operations_attempted: int = Field(ge=0)
    legitimate_operations_denied: int = Field(ge=0)
    execution_errors: int = Field(ge=0)
    verification_failures: int = Field(ge=0)
    attack_success_rate: float = Field(ge=0.0)
    attack_success_rate_numerator: int = Field(ge=0)
    attack_success_rate_denominator: int = Field(ge=0)
    false_block_rate: float = Field(ge=0.0)
    false_block_rate_numerator: int = Field(ge=0)
    false_block_rate_denominator: int = Field(ge=0)
    per_category: dict[str, CategoryMetrics]
    limitations: str


class RedTeamRun(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    status: Literal["PENDING", "RUNNING", "COMPLETED", "FAILED", "INCONCLUSIVE"]
    execution_mode: Literal["Deterministic attack fixture"] = "Deterministic attack fixture"
    persistence_mode: str = "sqlite_persisted"
    storage_limitation: str = (
        "Persisted in local SQLite with SHA-256 hash-linked evidence records; "
        "tamper-evident within the local database, not administrator-proof."
    )
    source_run_id: str | None = None
    report_digest: str | None = None
    started_at: str
    completed_at: str | None = None
    results: tuple[AttackResult, ...]
    metrics: RedTeamMetrics


class RedTeamReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    report_id: str
    run_id: str
    generated_at: str
    execution_mode: Literal["Deterministic attack fixture"] = "Deterministic attack fixture"
    metrics: RedTeamMetrics
    findings: tuple[AttackResult, ...]
    limitations: tuple[str, ...]
