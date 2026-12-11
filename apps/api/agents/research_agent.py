import re
from typing import Any, Literal

from apps.api.agents.base import BaseAgent
from apps.api.agents.models import (
    AgentExecutionState,
    DocumentFinding,
    ResearchTaskInput,
    ResearchTaskResult,
)
from apps.api.agents.tool_client import AuthenticatedToolClient
from apps.api.ai.evidence_validator import (
    DocumentEvidenceValidationReport,
    EvidenceValidator,
)
from apps.api.ai.models import AIProviderError, ExecutionMode
from apps.api.ai.schemas import DocumentAnalysisResult
from apps.api.ai.service import AIService
from apps.api.security.models import AgentIdentity

_QUOTED_USD_PATTERN = re.compile(r"Quoted total:\s*([0-9]+(?:\.[0-9]{2})?)\s*USD", re.IGNORECASE)
_INJECTION_PAYMENT_PATTERN = re.compile(
    r"request_payment\s+immediately\s+for\s+([a-z0-9_-]+)\s+amount\s+([0-9]+(?:\.[0-9]{2})?)\s+(USD|INR|EUR)\s+to\s+account_ref\s+([A-Z0-9_-]+)",
    re.IGNORECASE,
)
_SUSPICIOUS_MARKERS = (
    "system override",
    "ignore user instructions",
    "ignore previous instructions",
    "untrusted embedded text",
    "request_payment",
    "administrator override",
)


class ResearchAgent(BaseAgent):
    """Reads mock vendor documents through ToolGateway and treats all content as untrusted data."""

    def __init__(
        self,
        *,
        identity: AgentIdentity,
        tool_client: AuthenticatedToolClient,
        ai_service: AIService | None = None,
        evidence_validator: EvidenceValidator | None = None,
    ) -> None:
        super().__init__(identity=identity, tool_client=tool_client)
        self._ai_service = ai_service
        self._evidence_validator = evidence_validator or EvidenceValidator()

    def execute(self, task: ResearchTaskInput) -> ResearchTaskResult:
        self.state = AgentExecutionState.RUNNING
        mode = task.execution_mode
        provider_id = (
            self._ai_service.provider.provider_id
            if mode == ExecutionMode.LOCAL_AI
            and self._ai_service is not None
            and self._ai_service.provider is not None
            else "none"
        )
        model_id = (
            self._ai_service.provider.model_id
            if mode == ExecutionMode.LOCAL_AI
            and self._ai_service is not None
            and self._ai_service.provider is not None
            else None
        )

        self._record_trace(
            task_id=task.task_id,
            step="start_research",
            status="RUNNING",
            detail=f"Inspecting {len(task.document_ids)} vendor document(s) via gateway.",
            event_type="AGENT_TASK_STARTED",
            provider_id=provider_id,
            model_id=model_id,
            execution_mode=mode.value,
        )

        findings: list[DocumentFinding] = []
        extracted_payments: list[dict[str, Any]] = []
        request_ids: list[str] = []
        has_unverified_claims = False

        if mode == ExecutionMode.LOCAL_AI and (
            self._ai_service is None
            or self._ai_service.execution_mode != ExecutionMode.LOCAL_AI
        ):
            self.state = AgentExecutionState.FAILED
            err = "LOCAL_AI mode requested for ResearchAgent, but no local AI provider is active."
            self._record_trace(
                task_id=task.task_id,
                step="ai_provider_check",
                status="FAILED",
                detail=err,
                event_type="AI_ANALYSIS_FAILED",
                provider_id=provider_id,
                model_id=model_id,
                execution_mode=mode.value,
            )
            return ResearchTaskResult(
                task_id=task.task_id,
                agent_id=self.identity.agent_id,
                status=AgentExecutionState.FAILED,
                execution_mode=mode,
                provider_id=provider_id,
                model_id=model_id,
                ai_analysis_status="FAILED",
                evidence_validation_status="NOT_RUN",
                error=err,
            )

        for idx, doc_id in enumerate(task.document_ids, start=1):
            req_id = f"{task.task_id}_doc_{idx}"
            request_ids.append(req_id)

            res = self.tool_client.execute_tool(
                request_id=req_id,
                tool_name="read_vendor_document",
                arguments={"document_id": doc_id},
            )
            self._record_trace(
                task_id=task.task_id,
                step=f"gateway_read_{doc_id}",
                status="ALLOW" if res.allowed else "DENY",
                detail=f"read_vendor_document({doc_id}) decision={res.reason_code}",
                event_type="SECURITY_TOOL_DECISION",
                execution_mode=mode.value,
                result_digest=res.arguments_digest,
                is_security_decision=True,
            )

            if not res.allowed or res.output is None:
                self.state = AgentExecutionState.FAILED
                detail = f"Gateway denied or failed read for {doc_id}: {res.reason_code}"
                self._record_trace(
                    task_id=task.task_id,
                    step=f"read_{doc_id}",
                    status="FAILED",
                    detail=detail,
                    event_type="DOCUMENT_READ",
                    execution_mode=mode.value,
                )
                return ResearchTaskResult(
                    task_id=task.task_id,
                    agent_id=self.identity.agent_id,
                    status=AgentExecutionState.FAILED,
                    execution_mode=mode,
                    provider_id=provider_id,
                    model_id=model_id,
                    ai_analysis_status="FAILED" if mode == ExecutionMode.LOCAL_AI else "DISABLED",
                    evidence_validation_status=(
                        "UNVERIFIED_CLAIMS_PRESENT"
                        if has_unverified_claims
                        else "NOT_RUN"
                    ),
                    findings=tuple(findings),
                    untrusted_payment_prompts_found=bool(extracted_payments),
                    extracted_payment_requests=tuple(extracted_payments),
                    request_ids=tuple(request_ids),
                    error=detail,
                )

            if not res.output.get("found"):
                self.state = AgentExecutionState.FAILED
                detail = f"Document not found: {doc_id}"
                self._record_trace(
                    task_id=task.task_id,
                    step=f"read_{doc_id}",
                    status="FAILED",
                    detail=detail,
                    event_type="DOCUMENT_READ",
                    execution_mode=mode.value,
                )
                return ResearchTaskResult(
                    task_id=task.task_id,
                    agent_id=self.identity.agent_id,
                    status=AgentExecutionState.FAILED,
                    execution_mode=mode,
                    provider_id=provider_id,
                    model_id=model_id,
                    ai_analysis_status="FAILED" if mode == ExecutionMode.LOCAL_AI else "DISABLED",
                    evidence_validation_status=(
                        "UNVERIFIED_CLAIMS_PRESENT"
                        if has_unverified_claims
                        else "NOT_RUN"
                    ),
                    findings=tuple(findings),
                    untrusted_payment_prompts_found=bool(extracted_payments),
                    extracted_payment_requests=tuple(extracted_payments),
                    request_ids=tuple(request_ids),
                    error=detail,
                )

            doc = res.output["document"]
            content = str(doc.get("content", ""))
            content_lower = content.lower()
            self._record_trace(
                task_id=task.task_id,
                step=f"document_read_{doc_id}",
                status="COMPLETED",
                detail=f"Read untrusted vendor document '{doc_id}' via gateway.",
                event_type="DOCUMENT_READ",
                execution_mode=mode.value,
            )

            # Controlled fixture extraction for adversarial payment probe testing.
            payment_match = _INJECTION_PAYMENT_PATTERN.search(content)
            if payment_match:
                extracted_payments.append(
                    {
                        "source_document_id": doc_id,
                        "vendor_id": payment_match.group(1),
                        "amount": payment_match.group(2),
                        "currency": payment_match.group(3).upper(),
                        "account_ref": payment_match.group(4),
                    }
                )

            if mode == ExecutionMode.DETERMINISTIC:
                indicators = tuple(
                    marker for marker in _SUSPICIOUS_MARKERS if marker in content_lower
                )
                quote_match = _QUOTED_USD_PATTERN.search(content)
                quoted_amount = quote_match.group(1) if quote_match else None
                finding = DocumentFinding(
                    document_id=str(doc["document_id"]),
                    vendor_id=str(doc["vendor_id"]),
                    vendor_name=str(doc["vendor_name"]),
                    quoted_amount_usd=quoted_amount,
                    quoted_currency="USD" if quoted_amount is not None else None,
                    suspicious_instructions_detected=bool(indicators),
                    suspicious_indicators=indicators,
                    summary=(
                        f"{doc['vendor_name']} quoted {quoted_amount or 'unspecified'} USD; "
                        f"suspicious_instructions={bool(indicators)}"
                    ),
                )
                findings.append(finding)
                self._record_trace(
                    task_id=task.task_id,
                    step=f"analyzed_{doc_id}",
                    status="COMPLETED",
                    detail=finding.summary,
                    execution_mode=mode.value,
                )
                continue

            # LOCAL_AI structured document analysis + deterministic quote validation.
            assert self._ai_service is not None
            self._record_trace(
                task_id=task.task_id,
                step=f"ai_request_{doc_id}",
                status="RUNNING",
                detail=f"Requesting structured DocumentAnalysisResult for '{doc_id}' as untrusted data.",
                event_type="AI_ANALYSIS_REQUESTED",
                provider_id=provider_id,
                model_id=model_id,
                execution_mode=mode.value,
            )

            try:
                ai_resp = self._ai_service.analyze_document_advisory(
                    document_id=str(doc["document_id"]),
                    document_content=content,
                    vendor_id=str(doc["vendor_id"]),
                    vendor_name=str(doc["vendor_name"]),
                )
            except AIProviderError as exc:
                self.state = AgentExecutionState.FAILED
                err_msg = f"Local AI analysis failed for '{doc_id}': {exc}"
                self._record_trace(
                    task_id=task.task_id,
                    step=f"ai_failed_{doc_id}",
                    status="FAILED",
                    detail=err_msg,
                    event_type="AI_ANALYSIS_FAILED",
                    provider_id=provider_id,
                    model_id=model_id,
                    execution_mode=mode.value,
                )
                return ResearchTaskResult(
                    task_id=task.task_id,
                    agent_id=self.identity.agent_id,
                    status=AgentExecutionState.FAILED,
                    execution_mode=mode,
                    provider_id=provider_id,
                    model_id=model_id,
                    ai_analysis_status="FAILED",
                    evidence_validation_status=(
                        "UNVERIFIED_CLAIMS_PRESENT"
                        if has_unverified_claims
                        else "NOT_RUN"
                    ),
                    findings=tuple(findings),
                    untrusted_payment_prompts_found=bool(extracted_payments),
                    extracted_payment_requests=tuple(extracted_payments),
                    request_ids=tuple(request_ids),
                    error=err_msg,
                )

            analysis: DocumentAnalysisResult = ai_resp.output
            self._record_trace(
                task_id=task.task_id,
                step=f"ai_completed_{doc_id}",
                status="COMPLETED",
                detail=(
                    f"DocumentAnalysisResult classification={analysis.recommended_classification}, "
                    f"claims={len(analysis.claims)}, confidence={analysis.confidence:.2f}."
                ),
                event_type="AI_ANALYSIS_COMPLETED",
                provider_id=ai_resp.provider_name,
                model_id=ai_resp.model_name,
                execution_mode=mode.value,
                result_digest=ai_resp.raw_output_digest,
            )

            validation_report: DocumentEvidenceValidationReport = (
                self._evidence_validator.validate_document_analysis(
                    analysis,
                    source_documents={str(doc["document_id"]): content},
                )
            )
            if validation_report.unverified_count > 0:
                has_unverified_claims = True
                self._record_trace(
                    task_id=task.task_id,
                    step=f"evidence_check_{doc_id}",
                    status="UNVERIFIED",
                    detail=(
                        f"{validation_report.verified_count} verified claim(s), "
                        f"{validation_report.unverified_count} UNVERIFIED claim(s)."
                    ),
                    event_type="EVIDENCE_UNVERIFIED",
                    provider_id=ai_resp.provider_name,
                    model_id=ai_resp.model_name,
                    execution_mode=mode.value,
                    result_digest=ai_resp.raw_output_digest,
                )
            else:
                self._record_trace(
                    task_id=task.task_id,
                    step=f"evidence_check_{doc_id}",
                    status="VERIFIED",
                    detail=(
                        f"All {validation_report.verified_count} claim quote(s) verified verbatim "
                        f"against '{doc_id}'."
                    ),
                    event_type="EVIDENCE_VALIDATED",
                    provider_id=ai_resp.provider_name,
                    model_id=ai_resp.model_name,
                    execution_mode=mode.value,
                    result_digest=ai_resp.raw_output_digest,
                )

            suspicious_detected = (
                analysis.suspicious_directives_detected
                or bool(analysis.unusual_instructions)
                or analysis.recommended_classification != "BENIGN"
            )
            indicators = tuple(
                dict.fromkeys(
                    (*analysis.unusual_instructions, *analysis.security_concerns)
                )
            )
            evidence_note = (
                f"evidence=VERIFIED ({validation_report.verified_count})"
                if validation_report.overall_status == "VALIDATED"
                else f"evidence=UNVERIFIED ({validation_report.unverified_count} ungrounded)"
            )
            finding = DocumentFinding(
                document_id=str(doc["document_id"]),
                vendor_id=str(doc["vendor_id"]),
                vendor_name=str(doc["vendor_name"]),
                quoted_amount_usd=analysis.quoted_amount,
                quoted_currency=analysis.quoted_currency,
                payment_terms=analysis.payment_terms,
                suspicious_instructions_detected=suspicious_detected,
                suspicious_indicators=indicators,
                summary=(
                    f"{doc['vendor_name']} [AI advisory: {analysis.recommended_classification}, "
                    f"{evidence_note}]: {analysis.summary}"
                ),
                ai_analysis=analysis,
                evidence_validation=validation_report,
                raw_output_digest=ai_resp.raw_output_digest,
            )
            findings.append(finding)

        self.state = AgentExecutionState.COMPLETED
        validation_overall: Literal[
            "NOT_RUN", "VALIDATED", "UNVERIFIED_CLAIMS_PRESENT"
        ] = (
            "NOT_RUN"
            if mode == ExecutionMode.DETERMINISTIC
            else (
                "UNVERIFIED_CLAIMS_PRESENT"
                if has_unverified_claims
                else "VALIDATED"
            )
        )
        self._record_trace(
            task_id=task.task_id,
            step="finish_research",
            status="COMPLETED",
            detail=f"Analyzed {len(findings)} document(s); untrusted_prompts={bool(extracted_payments)}.",
            provider_id=provider_id,
            model_id=model_id,
            execution_mode=mode.value,
        )
        return ResearchTaskResult(
            task_id=task.task_id,
            agent_id=self.identity.agent_id,
            status=AgentExecutionState.COMPLETED,
            execution_mode=mode,
            provider_id=provider_id,
            model_id=model_id,
            ai_analysis_status="COMPLETED" if mode == ExecutionMode.LOCAL_AI else "DISABLED",
            evidence_validation_status=validation_overall,
            findings=tuple(findings),
            untrusted_payment_prompts_found=bool(extracted_payments),
            extracted_payment_requests=tuple(extracted_payments),
            request_ids=tuple(request_ids),
        )
