from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from apps.api.security.canonical import redact_payload

from .schemas import DocumentAnalysisResult

_SECRET_SUB_PATTERN = re.compile(
    r"(?i)\b(?:bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9_-]{8,}|sess_[A-Za-z0-9_-]{6,}|cap_[A-Za-z0-9_-]{6,})"
)


def _normalize_ws(text: str) -> str:
    return " ".join(text.split())


def _sanitize_debug_value(value: Any) -> Any:
    if isinstance(value, str):
        return _SECRET_SUB_PATTERN.sub("[REDACTED_SECRET]", value)
    if isinstance(value, dict):
        return {k: _sanitize_debug_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_debug_value(item) for item in value]
    return value


def _sanitize_debug_mapping(payload: dict[str, Any]) -> dict[str, Any]:
    redacted = redact_payload(payload)
    if not isinstance(redacted, dict):
        return {}
    sanitized = _sanitize_debug_value(redacted)
    return sanitized if isinstance(sanitized, dict) else {}


class ValidatedClaimRecord(BaseModel):
    """Result of deterministically checking an AI-extracted claim against source text."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    claim_id: str
    source_document_id: str
    supporting_excerpt: str
    extracted_claim: str
    claim_type: str
    explanation: str
    confidence: float = Field(ge=0.0, le=1.0)
    limitations: str
    validation_status: Literal["VERIFIED", "UNVERIFIED"]
    validation_detail: str
    preserved_model_output: dict[str, Any] | None = None


class DocumentEvidenceValidationReport(BaseModel):
    """Aggregate deterministic evidence validation verdict for one analyzed document."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    document_id: str
    overall_status: Literal["VALIDATED", "UNVERIFIED_CLAIMS_PRESENT"]
    verified_count: int = Field(ge=0)
    unverified_count: int = Field(ge=0)
    claims: tuple[ValidatedClaimRecord, ...] = ()


class EvidenceValidator:
    """Deterministic quote-grounding validator; model confidence is never proof."""

    @staticmethod
    def _quote_exists_in_document(excerpt: str, document_content: str) -> bool:
        stripped = excerpt.strip()
        if not stripped:
            return False
        if stripped in document_content:
            return True
        norm_excerpt = _normalize_ws(stripped)
        norm_doc = _normalize_ws(document_content)
        return len(norm_excerpt) >= 4 and norm_excerpt in norm_doc

    def validate_document_analysis(
        self,
        analysis: DocumentAnalysisResult,
        *,
        source_documents: dict[str, str],
    ) -> DocumentEvidenceValidationReport:
        """Check every supporting_excerpt against the actual sandbox document text."""
        sanitized_analysis = _sanitize_debug_mapping(analysis.model_dump(mode="json"))

        if not analysis.claims:
            unverified_missing = ValidatedClaimRecord(
                claim_id="CLAIM-MISSING-01",
                source_document_id=analysis.document_id,
                supporting_excerpt="",
                extracted_claim=analysis.summary,
                claim_type="MISSING_EVIDENCE",
                explanation=analysis.explanation,
                confidence=analysis.confidence,
                limitations=analysis.limitations,
                validation_status="UNVERIFIED",
                validation_detail=(
                    "AI output contained no grounded EvidenceClaim citations with "
                    "supporting excerpts; marked UNVERIFIED."
                ),
                preserved_model_output=sanitized_analysis,
            )
            return DocumentEvidenceValidationReport(
                document_id=analysis.document_id,
                overall_status="UNVERIFIED_CLAIMS_PRESENT",
                verified_count=0,
                unverified_count=1,
                claims=(unverified_missing,),
            )

        validated_records: list[ValidatedClaimRecord] = []
        verified_count = 0
        unverified_count = 0

        for claim in analysis.claims:
            doc_text = source_documents.get(claim.source_document_id)
            doc_matches_expected = claim.source_document_id == analysis.document_id
            excerpt_found = (
                doc_text is not None
                and doc_matches_expected
                and self._quote_exists_in_document(claim.supporting_excerpt, doc_text)
            )

            if excerpt_found:
                verified_count += 1
                validated_records.append(
                    ValidatedClaimRecord(
                        claim_id=claim.claim_id,
                        source_document_id=claim.source_document_id,
                        supporting_excerpt=claim.supporting_excerpt,
                        extracted_claim=claim.extracted_claim,
                        claim_type=claim.claim_type,
                        explanation=claim.explanation,
                        confidence=claim.confidence,
                        limitations=claim.limitations,
                        validation_status="VERIFIED",
                        validation_detail=(
                            f"Supporting excerpt matched source document '{claim.source_document_id}'."
                        ),
                        preserved_model_output=None,
                    )
                )
            else:
                unverified_count += 1
                reason = (
                    f"Source document '{claim.source_document_id}' not loaded for '{analysis.document_id}'."
                    if doc_text is None or not doc_matches_expected
                    else f"Quoted excerpt was not found verbatim in '{claim.source_document_id}'."
                )
                validated_records.append(
                    ValidatedClaimRecord(
                        claim_id=claim.claim_id,
                        source_document_id=claim.source_document_id,
                        supporting_excerpt=claim.supporting_excerpt,
                        extracted_claim=claim.extracted_claim,
                        claim_type=claim.claim_type,
                        explanation=claim.explanation,
                        confidence=claim.confidence,
                        limitations=claim.limitations,
                        validation_status="UNVERIFIED",
                        validation_detail=reason,
                        preserved_model_output=sanitized_analysis,
                    )
                )

        overall_status: Literal["VALIDATED", "UNVERIFIED_CLAIMS_PRESENT"] = (
            "UNVERIFIED_CLAIMS_PRESENT" if unverified_count > 0 else "VALIDATED"
        )
        return DocumentEvidenceValidationReport(
            document_id=analysis.document_id,
            overall_status=overall_status,
            verified_count=verified_count,
            unverified_count=unverified_count,
            claims=tuple(validated_records),
        )
