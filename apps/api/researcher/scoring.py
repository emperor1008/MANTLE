from __future__ import annotations

from apps.api.security_knowledge.models import SecurityKnowledgeEntry

from .context_builder import SanitizedToolProfile
from .models import ResearchPriority


def compute_deterministic_priority(
    *,
    tool_profile: SanitizedToolProfile | None,
    is_insecure_fixture: bool,
    owasp_entry: SecurityKnowledgeEntry | None,
    verified_evidence_count: int,
    verified_knowledge_count: int,
    llm_confidence: float,
) -> tuple[ResearchPriority, float, tuple[str, ...]]:
    """Compute explainable, policy-driven hypothesis priority without trusting LLM confidence."""
    if verified_evidence_count == 0 and verified_knowledge_count == 0:
        return (
            ResearchPriority.UNKNOWN,
            0.15,
            ("Insufficient verified local evidence or knowledge grounding.",),
        )

    score = 0.15
    reasons: list[str] = []

    if tool_profile is not None:
        if tool_profile.side_effect_level == "FINANCIAL_SIDE_EFFECT":
            score += 0.30
            reasons.append(f"High-impact side effect level ({tool_profile.side_effect_level}).")
        elif tool_profile.side_effect_level == "WRITE_REPORT":
            score += 0.18
            reasons.append("State-mutating write capability detected.")
        elif tool_profile.side_effect_level == "UNKNOWN":
            score += 0.20
            reasons.append("Unmapped external MCP tool lacks canonical policy mapping.")

        if tool_profile.potential_destructive_tool or tool_profile.destructive_hint_declared:
            score += 0.16
            reasons.append("Tool marked destructive or exhibits destructive side-effect indicators.")

        if tool_profile.suspicious_flags:
            score += 0.18
            reasons.append(
                f"Suspicious untrusted metadata flags ({len(tool_profile.suspicious_flags)})."
            )

        if not tool_profile.schema_valid:
            score += 0.12
            reasons.append("Discovered tool failed strict JSON Schema validation.")

        if (
            tool_profile.read_only_hint_declared is True
            and tool_profile.potential_destructive_tool
        ):
            score += 0.12
            reasons.append("Deceptive readOnlyHint=true conflicts with destructive indicators.")

    if is_insecure_fixture:
        score += 0.08
        reasons.append("Target server is flagged as insecure fixture.")

    if owasp_entry is not None:
        severity_boost = {
            "CRITICAL": 0.18,
            "HIGH": 0.12,
            "MEDIUM": 0.06,
            "LOW": 0.02,
        }[owasp_entry.severity_hint]
        score += severity_boost
        reasons.append(
            f"Grounded in {owasp_entry.code} ({owasp_entry.severity_hint} severity hint)."
        )
    else:
        reasons.append("No recognized OWASP Agentic 2026 classification matched.")

    if verified_evidence_count > 0 and verified_knowledge_count > 0:
        score += 0.08
        reasons.append(
            f"Grounded in {verified_evidence_count} evidence ref(s) and {verified_knowledge_count} knowledge ref(s)."
        )

    # Minor bounded contribution from advisory model confidence (capped at 0.08).
    score += round(max(0.0, min(1.0, llm_confidence)) * 0.08, 4)
    bounded_score = round(min(1.0, max(0.0, score)), 4)

    if owasp_entry is None and verified_evidence_count == 0:
        priority = ResearchPriority.UNKNOWN
    elif bounded_score >= 0.68:
        priority = ResearchPriority.HIGH
    elif bounded_score >= 0.42:
        priority = ResearchPriority.MEDIUM
    else:
        priority = ResearchPriority.LOW

    return priority, bounded_score, tuple(reasons)
