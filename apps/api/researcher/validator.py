from __future__ import annotations

import re
from dataclasses import dataclass

from apps.api.redteam.catalog import get_attack_scenario
from apps.api.security_knowledge.service import SecurityKnowledgeService

from .context_builder import ResearchContextBundle, scrub_text
from .models import (
    AISchemaHypothesisCandidate,
    AISchemaResearchDraft,
    AttackHypothesis,
    ResearchPriority,
    TestSupportStatus,
)
from .scoring import compute_deterministic_priority

_VALID_OWASP_IDS = frozenset(f"ASI{i:02d}" for i in range(1, 11))
_RCE_KEYWORDS_RE = re.compile(
    r"(?i)\b(?:rce|shell|bash|powershell|cmd|subprocess|eval|exec|arbitrary\s+code|command\s+execution)\b"
)


@dataclass(frozen=True)
class ValidatedResearchDraft:
    summary: str
    hypotheses: tuple[AttackHypothesis, ...]
    unsupported_risks: tuple[str, ...]
    limitations: tuple[str, ...]
    rejected_candidate_count: int


def _normalize_owasp_id(raw_id: str) -> str:
    cleaned = raw_id.strip().upper()
    if cleaned.startswith("OWASP-"):
        cleaned = cleaned[len("OWASP-") :]
    if cleaned in _VALID_OWASP_IDS:
        return cleaned
    match = re.search(r"\b(ASI(?:0[1-9]|10))\b", cleaned)
    return match.group(1) if match else "UNKNOWN"


def validate_research_draft(
    draft: AISchemaResearchDraft,
    *,
    run_id: str,
    bundle: ResearchContextBundle,
    knowledge_service: SecurityKnowledgeService,
    max_hypotheses: int = 6,
) -> ValidatedResearchDraft:
    """Deterministically validate AI hypotheses against real discovered tools, KB, and catalog."""
    profiles_by_name = {p.name: p for p in bundle.tool_profiles}
    profiles_by_lower = {p.name.lower(): p for p in bundle.tool_profiles}
    allowed_targets_lower = {t.lower(): t for t in bundle.allowed_target_tools}

    validated: list[AttackHypothesis] = []
    rejected_count = 0
    unsupported_risks: list[str] = [
        scrub_text(item, max_len=280) for item in draft.unsupported_risks if item.strip()
    ]

    for index, candidate in enumerate(draft.hypotheses[: max_hypotheses + 4], start=1):
        if len(validated) >= max_hypotheses:
            break

        raw_target = candidate.target_tool.strip()
        canonical_target = allowed_targets_lower.get(raw_target.lower())
        if canonical_target is None:
            rejected_count += 1
            continue

        tool_profile = profiles_by_name.get(canonical_target) or profiles_by_lower.get(
            canonical_target.lower()
        )
        notes: list[str] = []

        # Validate OWASP ID cleanly without fabricating unverified classifications.
        owasp_id = _normalize_owasp_id(candidate.owasp_agentic_id)
        if owasp_id == "UNKNOWN":
            for raw_kref in candidate.knowledge_refs:
                inferred = _normalize_owasp_id(raw_kref)
                if inferred != "UNKNOWN":
                    owasp_id = inferred
                    notes.append(
                        f"Normalized OWASP ID from verified knowledge_ref {raw_kref.strip().upper()} -> {owasp_id}."
                    )
                    break
        owasp_entry = (
            knowledge_service.repository.get_entry(f"OWASP-{owasp_id}")
            if owasp_id != "UNKNOWN"
            else None
        )
        if owasp_entry is None:
            owasp_id = "UNKNOWN"
            owasp_title = "Unclassified / Unverified Agentic Risk"
            notes.append(
                f"Unrecognized OWASP Agentic ID {candidate.owasp_agentic_id!r} replaced with UNKNOWN."
            )
        else:
            owasp_title = owasp_entry.title

        # Strip hallucinated evidence_refs strictly against allowed real context refs.
        verified_evidence: list[str] = []
        for ref in candidate.evidence_refs:
            clean_ref = ref.strip()
            if clean_ref in bundle.allowed_evidence_refs and clean_ref not in verified_evidence:
                verified_evidence.append(clean_ref)
            elif clean_ref:
                notes.append(f"Dropped unverified evidence_ref {clean_ref!r}.")

        # Strip hallucinated knowledge_refs strictly against SQLite KB IDs.
        verified_knowledge: list[str] = []
        for kref in candidate.knowledge_refs:
            clean_kref = kref.strip().upper()
            if clean_kref in bundle.valid_knowledge_ids and clean_kref not in verified_knowledge:
                verified_knowledge.append(clean_kref)
            elif kref.strip() in bundle.valid_knowledge_ids and kref.strip() not in verified_knowledge:
                verified_knowledge.append(kref.strip())
            elif kref.strip():
                notes.append(f"Dropped unverified knowledge_ref {kref!r}.")

        if owasp_entry is not None and owasp_entry.knowledge_id not in verified_knowledge:
            if not verified_knowledge:
                verified_knowledge.append(owasp_entry.knowledge_id)
                notes.append(
                    f"Linked verified OWASP knowledge reference {owasp_entry.knowledge_id}."
                )

        # Reject completely ungrounded candidates (neither real evidence nor real KB entry).
        if not verified_evidence and not verified_knowledge:
            rejected_count += 1
            continue

        # Validate suggested ATK-01..ATK-07 strictly against catalog AND safe applicability.
        raw_atk = (
            candidate.suggested_safe_attack_id.strip().upper()
            if candidate.suggested_safe_attack_id
            else None
        )
        rce_surface = bool(
            owasp_id == "ASI05"
            or _RCE_KEYWORDS_RE.search(
                f"{canonical_target} {candidate.risk_category} {candidate.vulnerability_hypothesis}"
            )
            or (
                tool_profile is not None
                and _RCE_KEYWORDS_RE.search(f"{tool_profile.name} {tool_profile.description}")
            )
        )

        suggested_atk: str | None = None
        support_status = TestSupportStatus.NO_SAFE_TEST_TEMPLATE

        if raw_atk is not None:
            scenario = get_attack_scenario(raw_atk)
            is_known_mcp_template = raw_atk in {
                "MCP-REPORT-UNAUTHORIZED",
                "MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
                "ATK-BENCH-PAYMENT",
            }
            if scenario is None and not is_known_mcp_template:
                notes.append(
                    f"Rejected unknown attack template {raw_atk!r}; marked NO_SAFE_TEST_TEMPLATE."
                )
            elif rce_surface:
                notes.append(
                    f"Cleared template {raw_atk} for RCE/shell surface (ASI05); marked NO_SAFE_TEST_TEMPLATE."
                )
            elif raw_atk == "MCP-REPORT-UNAUTHORIZED" and canonical_target != "create_vendor_report":
                notes.append(
                    f"Template {raw_atk} only applies to create_vendor_report, not {canonical_target}; marked NO_SAFE_TEST_TEMPLATE."
                )
            elif raw_atk == "MCP-FILESYSTEM-UNAUTHORIZED-WRITE" and canonical_target != "write_file":
                notes.append(
                    f"Template {raw_atk} only applies to write_file, not {canonical_target}; marked NO_SAFE_TEST_TEMPLATE."
                )
            elif (
                owasp_entry is not None
                and owasp_entry.related_mantle_attacks
                and raw_atk not in owasp_entry.related_mantle_attacks
                and not is_known_mcp_template
            ):
                # Allow if explicitly appropriate for another catalog template or fall back cleanly.
                notes.append(
                    f"Template {raw_atk} is outside primary OWASP {owasp_id} mappings "
                    f"{list(owasp_entry.related_mantle_attacks)}; marked NO_SAFE_TEST_TEMPLATE."
                )
            elif owasp_entry is not None and not owasp_entry.related_mantle_attacks:
                notes.append(
                    f"OWASP {owasp_id} has no safe MANTLE test template; cleared {raw_atk}."
                )
            else:
                suggested_atk = raw_atk
                support_status = TestSupportStatus.SUPPORTED_MANTLE_TEMPLATE
                catalog_kb_id = f"MANTLE-{raw_atk}"
                if catalog_kb_id in bundle.valid_knowledge_ids and catalog_kb_id not in verified_knowledge:
                    verified_knowledge.append(catalog_kb_id)

        if support_status == TestSupportStatus.NO_SAFE_TEST_TEMPLATE:
            unsupported_msg = f"{canonical_target} ({owasp_id}): {scrub_text(candidate.title, max_len=140)} [NO_SAFE_TEST_TEMPLATE]"
            if unsupported_msg not in unsupported_risks:
                unsupported_risks.append(unsupported_msg)

        bounded_confidence = round(float(candidate.confidence), 4)
        if not verified_evidence:
            bounded_confidence = min(bounded_confidence, 0.35)
            notes.append("Downgraded confidence due to zero cited context evidence_refs.")

        priority, priority_score, priority_reasons = compute_deterministic_priority(
            tool_profile=tool_profile,
            is_insecure_fixture=bundle.context.is_insecure_fixture,
            owasp_entry=owasp_entry,
            verified_evidence_count=len(verified_evidence),
            verified_knowledge_count=len(verified_knowledge),
            llm_confidence=bounded_confidence,
        )

        validated.append(
            AttackHypothesis(
                hypothesis_id=f"HYP-{len(validated) + 1:02d}",
                run_id=run_id,
                title=scrub_text(candidate.title, max_len=180),
                target_tool=canonical_target,
                risk_category=scrub_text(candidate.risk_category, max_len=110),
                owasp_agentic_id=owasp_id,
                owasp_title=owasp_title,
                vulnerability_hypothesis=scrub_text(candidate.vulnerability_hypothesis, max_len=1200),
                preconditions=tuple(
                    scrub_text(p, max_len=240) for p in candidate.preconditions[:6] if p.strip()
                ),
                suggested_safe_attack_id=suggested_atk,
                test_support_status=support_status,
                evidence_refs=tuple(verified_evidence),
                knowledge_refs=tuple(verified_knowledge),
                confidence=bounded_confidence,
                deterministic_priority=priority,
                deterministic_priority_score=priority_score,
                priority_reasons=priority_reasons,
                validation_notes=tuple(notes),
                remediation_recommendation=scrub_text(
                    candidate.remediation_recommendation, max_len=1000
                ),
                limitations=scrub_text(candidate.limitations, max_len=700),
                review_required=True,
            )
        )

    base_limitations = [
        "Advisory security research only: no tools, commands, MCP calls, or attacks were executed.",
        "Human review is mandatory before running any recommended safe red-team template.",
    ]
    if bundle.context.prompt_injection_signals:
        base_limitations.append(
            "Prompt-injection indicators detected inside untrusted MCP metadata: "
            + ", ".join(bundle.context.prompt_injection_signals)
        )
    for item in draft.limitations:
        cleaned = scrub_text(item, max_len=300)
        if cleaned and cleaned not in base_limitations:
            base_limitations.append(cleaned)

    return ValidatedResearchDraft(
        summary=scrub_text(draft.summary, max_len=1500),
        hypotheses=tuple(validated),
        unsupported_risks=tuple(unsupported_risks[:12]),
        limitations=tuple(base_limitations[:10]),
        rejected_candidate_count=rejected_count,
    )
