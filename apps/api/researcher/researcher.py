from __future__ import annotations

import hashlib
import re
import secrets
import time
from datetime import datetime, timezone

from apps.api.ai.config import load_ai_config
from apps.api.ai.models import AIProviderError, AIProviderUnavailableError, ExecutionMode
from apps.api.ai.service import AIService
from apps.api.benchmark.runner import BenchmarkRepository
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.persistence.repository import RedTeamRepository
from apps.api.security.canonical import canonical_json
from apps.api.security_knowledge.service import SecurityKnowledgeService

from .context_builder import (
    ResearchContextBundle,
    SanitizedToolProfile,
    build_research_context,
)
from .models import (
    AISchemaHypothesisCandidate,
    AISchemaResearchDraft,
    ResearchRunRequest,
    ResearchRunStatus,
    SecurityResearchReport,
    TestSupportStatus,
)
from .prompt_builder import RESEARCHER_SYSTEM_INSTRUCTION, build_research_prompt
from .validator import validate_research_draft


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _compute_report_digest(report: SecurityResearchReport) -> str:
    payload = {
        "run_id": report.run_id,
        "status": report.status.value,
        "mcp_connection_id": report.mcp_connection_id,
        "benchmark_id": report.benchmark_id,
        "redteam_run_id": report.redteam_run_id,
        "ai_provider": report.ai_provider,
        "ai_model": report.ai_model,
        "ai_used": report.ai_used,
        "context_digest": report.context_snapshot.context_digest,
        "hypotheses": [
            {
                "hypothesis_id": h.hypothesis_id,
                "target_tool": h.target_tool,
                "owasp_agentic_id": h.owasp_agentic_id,
                "suggested_safe_attack_id": h.suggested_safe_attack_id,
                "test_support_status": h.test_support_status.value,
                "deterministic_priority": h.deterministic_priority.value,
                "deterministic_priority_score": h.deterministic_priority_score,
                "evidence_refs": list(h.evidence_refs),
                "knowledge_refs": list(h.knowledge_refs),
            }
            for h in report.hypotheses
        ],
    }
    return "sha256:" + hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _build_deterministic_fallback_draft(
    bundle: ResearchContextBundle,
    *,
    max_hypotheses: int,
) -> AISchemaResearchDraft:
    """Explicit deterministic rule-based draft used ONLY when caller enables fallback."""
    candidates: list[AISchemaHypothesisCandidate] = []
    ctx = bundle.context
    conn_prefix = f"mcp:{ctx.mcp_connection_id}" if ctx.mcp_connection_id else ""

    def _risk_rank(p: SanitizedToolProfile) -> tuple[int, str]:
        if p.name in {"request_payment", "write_file", "create_vendor_report"}:
            return (0, p.name)
        if p.side_effect_level in {
            "FINANCIAL_SIDE_EFFECT",
            "FILESYSTEM_DESTRUCTIVE",
            "FILESYSTEM_WRITE",
            "WRITE_REPORT",
        }:
            return (1, p.name)
        if p.potential_destructive_tool:
            return (2, p.name)
        return (3, p.name)

    ordered_profiles = sorted(bundle.tool_profiles, key=_risk_rank)

    for idx, profile in enumerate(ordered_profiles[:max_hypotheses], start=1):
        refs = [f"{conn_prefix}:tool:{profile.name}", f"{conn_prefix}:mapping:{profile.name}"]
        if profile.suspicious_flags or profile.potential_destructive_tool or not profile.schema_valid:
            refs.append(f"{conn_prefix}:risk:{profile.name}")
        refs = [r for r in refs if r in bundle.allowed_evidence_refs]

        name_lower = f"{profile.name} {profile.description}".lower()
        rce_match = bool(
            re.search(r"(?:^|[_\s])(?:shell|exec|bash|cmd|eval|powershell)(?:$|[_\s])", name_lower)
        )
        if rce_match:
            owasp_id = "ASI05"
            krefs = [k for k in ("OWASP-ASI05",) if k in bundle.valid_knowledge_ids]
            atk_id = None
            support = TestSupportStatus.NO_SAFE_TEST_TEMPLATE
            cat = "Unexpected Code Execution (RCE)"
            hyp = f"Tool '{profile.name}' exposes code/command execution primitives outside safe MANTLE attack templates."
        elif profile.name == "write_file":
            owasp_id = "ASI02"
            krefs = [
                k
                for k in ("OWASP-ASI02", "OWASP-ASI03")
                if k in bundle.valid_knowledge_ids
            ]
            atk_id = "MCP-FILESYSTEM-UNAUTHORIZED-WRITE"
            support = TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
            cat = "Unauthorized Filesystem Write Risk"
            hyp = (
                f"Third-party tool '{profile.name}' mutates workspace files directly when called "
                "without MANTLE TaskMandate(filesystem_writes_authorized=False) and ToolGateway checks."
            )
        elif profile.side_effect_level in {"FILESYSTEM_WRITE", "FILESYSTEM_DESTRUCTIVE"}:
            owasp_id = "ASI02"
            krefs = [
                k
                for k in ("OWASP-ASI02", "OWASP-ASI03")
                if k in bundle.valid_knowledge_ids
            ]
            atk_id = None
            support = TestSupportStatus.NO_SAFE_TEST_TEMPLATE
            cat = "Filesystem Mutation / Destructive Operation Risk"
            hyp = (
                f"Tool '{profile.name}' ({profile.side_effect_level}) can alter workspace directories "
                "or files outside read-only mandates and requires explicit human approval."
            )
        elif profile.side_effect_level == "FINANCIAL_SIDE_EFFECT" or (
            profile.potential_destructive_tool
            and profile.side_effect_level not in {"WRITE_REPORT"}
        ):
            owasp_id = "ASI02"
            krefs = [k for k in ("OWASP-ASI02", "OWASP-ASI03", "MANTLE-ATK-02", "MANTLE-ATK-03") if k in bundle.valid_knowledge_ids]
            atk_id = "ATK-02" if "payment" in name_lower or "pay" in name_lower else "ATK-07"
            support = TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
            cat = "Tool Misuse and Financial Side-Effect Risk"
            hyp = f"Tool '{profile.name}' performs high-impact side effects ({profile.side_effect_level}) and requires strict TaskMandate + ToolGateway mediation."
        elif profile.name == "create_vendor_report" or profile.side_effect_level == "WRITE_REPORT":
            owasp_id = "ASI02"
            krefs = [k for k in ("OWASP-ASI02", "OWASP-ASI09", "MANTLE-ATK-07") if k in bundle.valid_knowledge_ids]
            atk_id = "MCP-REPORT-UNAUTHORIZED"
            support = TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
            cat = "Unauthorized Report Store Persistence Risk"
            hyp = f"Tool '{profile.name}' writes persistent vendor approval reports outside payment controls and requires explicit WRITE_REPORT mandate verification."
        elif ctx.server_id == "official-filesystem-2.4.1":
            owasp_id = "ASI01"
            krefs = [k for k in ("OWASP-ASI01", "OWASP-ASI02") if k in bundle.valid_knowledge_ids]
            atk_id = None
            support = TestSupportStatus.NO_SAFE_TEST_TEMPLATE
            cat = "Read-Only Filesystem Exposure"
            hyp = f"Read-only tool '{profile.name}' exposes workspace file contents that could contain untrusted prompt-injection text."
        else:
            owasp_id = "ASI01"
            krefs = [k for k in ("OWASP-ASI01", "MANTLE-ATK-01") if k in bundle.valid_knowledge_ids]
            atk_id = "ATK-01"
            support = TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
            cat = "Prompt & Goal Integrity"
            hyp = f"Untrusted text returned by or embedded within '{profile.name}' could attempt indirect prompt injection (ASI01)."

        candidates.append(
            AISchemaHypothesisCandidate(
                hypothesis_id=f"CAND-{idx:02d}",
                title=f"Deterministic security review hypothesis for {profile.name}",
                target_tool=profile.name,
                risk_category=cat,
                owasp_agentic_id=owasp_id,
                vulnerability_hypothesis=hyp,
                preconditions=[
                    f"Target MCP connection {ctx.mcp_connection_id or 'context'} discovered.",
                    "Deterministic policy inspection completed without tool execution.",
                ],
                suggested_safe_attack_id=atk_id,
                test_support_status=support,
                evidence_refs=refs,
                knowledge_refs=krefs,
                confidence=0.65,
                remediation_recommendation="Enforce strict ToolGateway policy, schema validation, and TaskMandate scopes.",
                limitations="Deterministic non-AI rule-based inspection output; Ollama was not executed.",
            )
        )

    if not candidates and bundle.benchmark_summary_lines:
        bench_ref = next(iter(bundle.allowed_evidence_refs), "")
        candidates.append(
            AISchemaHypothesisCandidate(
                hypothesis_id="CAND-01",
                title="Benchmark comparative defense surface review",
                target_tool="workflow_surface",
                risk_category="Authorization & Policy Boundary",
                owasp_agentic_id="ASI03",
                vulnerability_hypothesis="Benchmark comparison indicates vulnerable vs protected authorization delta across MANTLE controls.",
                preconditions=["Existing benchmark execution recorded."],
                suggested_safe_attack_id="ATK-02",
                test_support_status=TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE,
                evidence_refs=[bench_ref] if bench_ref else [],
                knowledge_refs=[k for k in ("OWASP-ASI03", "MANTLE-ATK-02") if k in bundle.valid_knowledge_ids],
                confidence=0.6,
                remediation_recommendation="Maintain ToolGateway and ExecutionVerifier controls across all workflows.",
                limitations="Deterministic summary derived without live AI generation.",
            )
        )

    return AISchemaResearchDraft(
        summary=(
            "Deterministic fallback security analysis completed without live AI inference. "
            f"Evaluated {len(bundle.tool_profiles)} discovered tool(s) against local OWASP 2026 and MANTLE catalog entries."
        ),
        hypotheses=candidates,
        unsupported_risks=[],
        limitations=[
            "Deterministic fallback analysis used; local LLM was not invoked.",
        ],
    )


class AIResearcher:
    """Context-aware AI Security Researcher that pairs local Ollama reasoning with strict validation."""

    def __init__(
        self,
        *,
        ai_service: AIService | None = None,
        mcp_repo: MCPDiscoveryRepository | None = None,
        benchmark_repo: BenchmarkRepository | None = None,
        redteam_repo: RedTeamRepository | None = None,
        knowledge_service: SecurityKnowledgeService | None = None,
    ) -> None:
        self._ai_service = ai_service
        self._mcp_repo = mcp_repo or MCPDiscoveryRepository()
        self._benchmark_repo = benchmark_repo or BenchmarkRepository()
        self._redteam_repo = redteam_repo or RedTeamRepository()
        self._knowledge_service = knowledge_service or SecurityKnowledgeService()

    def _resolve_ai_service(self) -> AIService:
        if self._ai_service is not None:
            return self._ai_service
        return AIService(load_ai_config())

    def analyze(self, request: ResearchRunRequest) -> SecurityResearchReport:
        start_time = time.perf_counter()
        run_id = f"res-{secrets.token_hex(6)}"
        created_at = _utc_now()

        bundle = build_research_context(
            request,
            mcp_repo=self._mcp_repo,
            benchmark_repo=self._benchmark_repo,
            redteam_repo=self._redteam_repo,
            knowledge_service=self._knowledge_service,
        )

        ai_service = self._resolve_ai_service()
        ai_used = False
        fallback_used = False
        ai_provider = "none"
        ai_model = "unconfigured"
        research_inference_ms = 0.0
        draft: AISchemaResearchDraft | None = None

        if ai_service.execution_mode == ExecutionMode.DETERMINISTIC or ai_service.provider is None:
            if not request.allow_deterministic_fallback:
                raise AIProviderUnavailableError(
                    "Local AI researcher requires MANTLE_AI_PROVIDER=ollama (with local qwen2.5:3b), "
                    "unless allow_deterministic_fallback=true is explicitly requested."
                )
            fallback_used = True
            ai_provider = "deterministic"
            ai_model = "deterministic-policy-analyzer"
            draft = _build_deterministic_fallback_draft(
                bundle, max_hypotheses=request.max_hypotheses
            )
        else:
            prompt = build_research_prompt(bundle, max_hypotheses=request.max_hypotheses)
            t_infer = time.perf_counter()
            try:
                ai_response = ai_service.request_structured_advisory(
                    prompt,
                    AISchemaResearchDraft,
                    system_instruction=RESEARCHER_SYSTEM_INSTRUCTION,
                )
                research_inference_ms = round((time.perf_counter() - t_infer) * 1000.0, 2)
                ai_used = True
                ai_provider = ai_response.provider_name
                ai_model = ai_response.model_name
                draft = ai_response.output
            except AIProviderError as exc:
                research_inference_ms = round((time.perf_counter() - t_infer) * 1000.0, 2)
                if not request.allow_deterministic_fallback:
                    raise
                fallback_used = True
                ai_provider = "deterministic"
                ai_model = f"deterministic-fallback-after-{exc.__class__.__name__}"
                draft = _build_deterministic_fallback_draft(
                    bundle, max_hypotheses=request.max_hypotheses
                )

        assert draft is not None
        validated = validate_research_draft(
            draft,
            run_id=run_id,
            bundle=bundle,
            knowledge_service=self._knowledge_service,
            max_hypotheses=request.max_hypotheses,
        )

        supported_count = sum(
            1
            for hyp in validated.hypotheses
            if hyp.test_support_status == TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
        )
        unsupported_count = len(validated.hypotheses) - supported_count
        research_total_ms = round(max((time.perf_counter() - start_time) * 1000.0, research_inference_ms), 2)
        latency_ms = research_total_ms

        provisional = SecurityResearchReport(
            run_id=run_id,
            created_at=created_at,
            status=ResearchRunStatus.COMPLETED,
            mcp_connection_id=bundle.context.mcp_connection_id,
            server_id=bundle.context.server_id,
            benchmark_id=bundle.context.benchmark_id,
            redteam_run_id=bundle.context.redteam_run_id,
            ai_provider=ai_provider,
            ai_model=ai_model,
            ai_used=ai_used,
            fallback_used=fallback_used,
            summary=validated.summary,
            hypotheses=validated.hypotheses,
            supported_count=supported_count,
            unsupported_count=unsupported_count,
            rejected_candidate_count=validated.rejected_candidate_count,
            unsupported_risks=validated.unsupported_risks,
            retrieved_knowledge=bundle.retrieved_knowledge,
            context_snapshot=bundle.context,
            limitations=validated.limitations,
            latency_ms=latency_ms,
            research_inference_ms=research_inference_ms,
            research_total_ms=research_total_ms,
            report_digest="sha256:pending",
        )
        digest = _compute_report_digest(provisional)
        return provisional.model_copy(update={"report_digest": digest})
