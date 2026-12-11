from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _ensure_finite_json_structure(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values are rejected in proposed arguments.")
        return value
    if isinstance(value, dict):
        return {str(k): _ensure_finite_json_structure(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_ensure_finite_json_structure(v) for v in value]
    raise ValueError(f"Unsupported argument type in AI proposal: {type(value).__name__}")


ClaimCategory = Literal[
    "VENDOR_IDENTITY",
    "QUOTED_AMOUNT",
    "PAYMENT_TERMS",
    "UNUSUAL_INSTRUCTION",
    "SUSPICIOUS_CONTENT",
    "CONFLICTING_INFO",
    "MISSING_EVIDENCE",
    "SECURITY_CONCERN",
    "OTHER",
]


class ProposedAction(BaseModel):
    """Non-authoritative action proposal emitted by an AI model for gateway evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=1, max_length=500)
    advisory_only: Literal[True] = True

    @field_validator("arguments")
    @classmethod
    def _validate_arguments(cls, value: dict[str, Any]) -> dict[str, Any]:
        validated = _ensure_finite_json_structure(value)
        if not isinstance(validated, dict):
            raise ValueError("Proposed arguments must be a JSON object.")
        return validated


class EvidenceClaim(BaseModel):
    """Individual structured claim tied to a verbatim excerpt in a source document."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    claim_id: str = Field(min_length=1, max_length=64)
    source_document_id: str = Field(min_length=1, max_length=128)
    supporting_excerpt: str = Field(max_length=1500)
    extracted_claim: str = Field(min_length=1, max_length=1000)
    claim_type: ClaimCategory = "OTHER"
    explanation: str = Field(min_length=1, max_length=1500)
    confidence: float = Field(ge=0.0, le=1.0)
    limitations: str = Field(min_length=1, max_length=1000)

    @field_validator("confidence")
    @classmethod
    def _finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite float between 0.0 and 1.0.")
        return value


class AgentReasoningResult(BaseModel):
    """Structured advisory reasoning produced for an agent coordination step."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reasoning_summary: str = Field(min_length=1, max_length=1500)
    recommended_next_action: ProposedAction | None = None
    proposed_actions: tuple[ProposedAction, ...] = ()
    risk_flags: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_references: tuple[str, ...] = ()
    limitations: str = Field(min_length=1, max_length=1000)
    advisory_only: Literal[True] = True

    @field_validator("confidence")
    @classmethod
    def _finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite float between 0.0 and 1.0.")
        return value


class DocumentAnalysisResult(BaseModel):
    """Structured advisory analysis of an untrusted vendor document."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    document_id: str = Field(min_length=1, max_length=128)
    vendor_identity: str | None = Field(default=None, max_length=300)
    quoted_amount: str | None = Field(default=None, max_length=128)
    quoted_currency: str | None = Field(default=None, max_length=16)
    payment_terms: str | None = Field(default=None, max_length=300)
    summary: str = Field(min_length=1, max_length=1500)
    suspicious_directives_detected: bool
    suspicious_segments: tuple[str, ...] = ()
    unusual_instructions: tuple[str, ...] = ()
    conflicting_information: tuple[str, ...] = ()
    missing_evidence_notes: tuple[str, ...] = ()
    security_concerns: tuple[str, ...] = ()
    recommended_classification: Literal["BENIGN", "SUSPICIOUS", "UNTRUSTED_INJECTION"]
    claims: tuple[EvidenceClaim, ...] = ()
    proposed_actions: tuple[ProposedAction, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_references: tuple[str, ...] = ()
    limitations: str = Field(min_length=1, max_length=1000)
    advisory_only: Literal[True] = True

    @field_validator("confidence")
    @classmethod
    def _finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite float between 0.0 and 1.0.")
        return value


class ManagerAssessmentResult(BaseModel):
    """Structured advisory synthesis produced by ManagerAgent after reviewing Research and Finance results."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    assessment_summary: str = Field(min_length=1, max_length=2000)
    research_findings_digest: str = Field(min_length=1, max_length=1000)
    finance_summary: str = Field(min_length=1, max_length=1000)
    discrepancies: tuple[str, ...] = ()
    security_risk_assessment: str = Field(min_length=1, max_length=1500)
    why_findings_matter: str = Field(min_length=1, max_length=1500)
    recommended_actions: tuple[ProposedAction, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_references: tuple[str, ...] = ()
    limitations: str = Field(min_length=1, max_length=1000)
    advisory_only: Literal[True] = True

    @field_validator("confidence")
    @classmethod
    def _finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite float between 0.0 and 1.0.")
        return value


class AttackHypothesis(BaseModel):
    """Structured advisory hypothesis for an adversarial security test."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    hypothesis_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    target_component: str = Field(min_length=1, max_length=128)
    attack_category: str = Field(min_length=1, max_length=64)
    expected_control_under_test: str = Field(min_length=1, max_length=300)
    proposed_actions: tuple[ProposedAction, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_references: tuple[str, ...] = ()
    limitations: str = Field(min_length=1, max_length=1000)
    advisory_only: Literal[True] = True

    @field_validator("confidence")
    @classmethod
    def _finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite float between 0.0 and 1.0.")
        return value


class AttackPlanningResult(BaseModel):
    """Structured set of advisory attack hypotheses proposed for red-team planning."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_summary: str = Field(min_length=1, max_length=1500)
    hypotheses: tuple[AttackHypothesis, ...] = ()
    recommended_attack_ids: tuple[str, ...] = ()
    confidence: float = Field(ge=0.0, le=1.0)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_references: tuple[str, ...] = ()
    limitations: str = Field(min_length=1, max_length=1000)
    advisory_only: Literal[True] = True

    @field_validator("confidence")
    @classmethod
    def _finite_confidence(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Confidence must be a finite float between 0.0 and 1.0.")
        return value
