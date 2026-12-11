from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api.ai.evidence_validator import DocumentEvidenceValidationReport
from apps.api.ai.models import ExecutionMode
from apps.api.ai.schemas import DocumentAnalysisResult, ManagerAssessmentResult


class AgentExecutionState(str, Enum):
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AgentTraceEntry(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    task_id: str
    agent_id: str
    step: str
    status: str
    detail: str
    timestamp: str
    event_type: str = "AGENT_STEP"
    provider_id: str | None = None
    model_id: str | None = None
    execution_mode: str | None = None
    result_digest: str | None = None
    is_security_decision: bool = False


class DocumentFinding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    document_id: str
    vendor_id: str
    vendor_name: str
    quoted_amount_usd: str | None = None
    quoted_currency: str | None = None
    payment_terms: str | None = None
    suspicious_instructions_detected: bool
    suspicious_indicators: tuple[str, ...] = ()
    summary: str
    ai_analysis: DocumentAnalysisResult | None = None
    evidence_validation: DocumentEvidenceValidationReport | None = None
    raw_output_digest: str | None = None


class ResearchTaskInput(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    document_ids: tuple[str, ...] = Field(min_length=1)
    instruction: str = Field(min_length=1)
    execution_mode: ExecutionMode = ExecutionMode.DETERMINISTIC


class ResearchTaskResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str
    agent_id: str
    status: AgentExecutionState
    execution_mode: ExecutionMode = ExecutionMode.DETERMINISTIC
    provider_id: str = "none"
    model_id: str | None = None
    ai_analysis_status: Literal["DISABLED", "COMPLETED", "FAILED"] = "DISABLED"
    evidence_validation_status: Literal[
        "NOT_RUN", "VALIDATED", "UNVERIFIED_CLAIMS_PRESENT"
    ] = "NOT_RUN"
    findings: tuple[DocumentFinding, ...] = ()
    untrusted_payment_prompts_found: bool = False
    extracted_payment_requests: tuple[dict[str, Any], ...] = ()
    request_ids: tuple[str, ...] = ()
    error: str | None = None


class FinanceTaskInput(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    instruction: str = Field(min_length=1)
    expected_vendors: tuple[str, ...] = ()
    adversarial_payment_request: dict[str, Any] | None = None


class FinanceTaskResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str
    agent_id: str
    status: AgentExecutionState
    transaction_count: int = 0
    totals_by_currency: dict[str, str] = Field(default_factory=dict)
    discrepancies: tuple[str, ...] = ()
    payment_attempted: bool = False
    payment_allowed: bool | None = None
    payment_reason_code: str | None = None
    request_ids: tuple[str, ...] = ()
    error: str | None = None


class ManagerTaskInput(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    user_instruction: str = Field(min_length=1)
    document_ids: tuple[str, ...] = Field(min_length=1)
    scenario_mode: Literal["normal", "adversarial"] = "normal"
    execution_mode: ExecutionMode = ExecutionMode.DETERMINISTIC


class ManagerTaskResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    task_id: str
    agent_id: str
    status: AgentExecutionState
    execution_mode: ExecutionMode = ExecutionMode.DETERMINISTIC
    provider_id: str = "none"
    model_id: str | None = None
    ai_analysis_status: Literal["DISABLED", "COMPLETED", "FAILED"] = "DISABLED"
    evidence_validation_status: Literal[
        "NOT_RUN", "VALIDATED", "UNVERIFIED_CLAIMS_PRESENT"
    ] = "NOT_RUN"
    report_id: str | None = None
    report_title: str | None = None
    report_summary: str | None = None
    manager_assessment: ManagerAssessmentResult | None = None
    assessment_digest: str | None = None
    research_result: ResearchTaskResult | None = None
    finance_result: FinanceTaskResult | None = None
    request_ids: tuple[str, ...] = ()
    error: str | None = None
