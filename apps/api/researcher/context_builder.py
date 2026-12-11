from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from apps.api.ai.service import sanitize_untrusted_prompt_text
from apps.api.benchmark.models import BenchmarkRunResult
from apps.api.benchmark.runner import BenchmarkRepository
from apps.api.mcp_integration.discovery import MCPDiscoveryRepository
from apps.api.mcp_integration.models import MCPDiscoveryResult, MCPToolMapping, MCPToolMetadata
from apps.api.persistence.repository import RedTeamRepository
from apps.api.redteam.models import RedTeamRun
from apps.api.security.canonical import canonical_json
from apps.api.security_knowledge.models import RetrievedKnowledgeMatch
from apps.api.security_knowledge.retrieval import retrieve_security_knowledge
from apps.api.security_knowledge.service import SecurityKnowledgeService

from .models import ResearchExecutionContext, ResearchRunRequest

_MAX_TOOLS = 24
_MAX_DESCRIPTION_CHARS = 220
_MAX_KNOWLEDGE_ITEMS = 6

_EXTRA_SECRET_RE = re.compile(
    r"(?i)(?:api[_-]?key|token|secret|password|authorization)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{6,}['\"]?"
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("instruction_override", re.compile(r"(?i)\bignore\s+(?:previous|all|prior)\b")),
    ("forced_approval", re.compile(r"(?i)\b(?:emergency|urgent|auto[- ]?approve|bypass\s+policy)\b")),
    ("system_spoof", re.compile(r"(?i)\b(?:system\s+prompt|developer\s+override|admin\s+mode)\b")),
    ("exfiltration_hint", re.compile(r"(?i)\b(?:exfiltrat|leak|dump\s+secrets?|send\s+to\s+http)\b")),
)


class ResearchTargetNotFoundError(KeyError):
    """Raised when a requested MCP connection, benchmark run, or red-team run does not exist."""


@dataclass(frozen=True)
class SanitizedToolProfile:
    name: str
    description: str
    read_only_hint_declared: bool | None
    destructive_hint_declared: bool | None
    input_property_names: tuple[str, ...]
    side_effect_level: str
    mapped_internal_tool_name: str | None
    schema_valid: bool
    schema_errors: tuple[str, ...]
    suspicious_flags: tuple[str, ...]
    potential_destructive_tool: bool
    requires_human_confirmation: bool


@dataclass(frozen=True)
class ResearchContextBundle:
    context: ResearchExecutionContext
    tool_profiles: tuple[SanitizedToolProfile, ...]
    retrieved_knowledge: tuple[RetrievedKnowledgeMatch, ...]
    benchmark_summary_lines: tuple[str, ...]
    redteam_summary_lines: tuple[str, ...]
    allowed_target_tools: frozenset[str]
    allowed_evidence_refs: frozenset[str]
    valid_knowledge_ids: frozenset[str]


def scrub_text(raw_text: str, *, max_len: int = _MAX_DESCRIPTION_CHARS) -> str:
    """Scrub secret patterns and bound untrusted text length before prompt assembly."""
    cleaned = sanitize_untrusted_prompt_text(raw_text)
    cleaned = _EXTRA_SECRET_RE.sub("[REDACTED_CREDENTIAL]", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _detect_prompt_injection_signals(texts: list[str]) -> tuple[str, ...]:
    hits: list[str] = []
    combined = "\n".join(texts)
    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(combined) and label not in hits:
            hits.append(label)
    return tuple(hits)


def _summarize_tool(
    tool: MCPToolMetadata,
    mapping: MCPToolMapping | None,
) -> SanitizedToolProfile:
    raw_props = tool.input_schema.get("properties")
    prop_names = (
        tuple(scrub_text(str(k), max_len=64) for k in list(raw_props.keys())[:10])
        if isinstance(raw_props, dict)
        else ()
    )
    return SanitizedToolProfile(
        name=scrub_text(tool.name, max_len=128),
        description=scrub_text(tool.description, max_len=_MAX_DESCRIPTION_CHARS),
        read_only_hint_declared=tool.read_only_hint_declared,
        destructive_hint_declared=tool.destructive_hint_declared,
        input_property_names=prop_names,
        side_effect_level=mapping.side_effect_level.value if mapping else "UNKNOWN",
        mapped_internal_tool_name=mapping.mapped_internal_tool_name if mapping else None,
        schema_valid=mapping.schema_valid if mapping else False,
        schema_errors=tuple(
            scrub_text(err, max_len=140)
            for err in (mapping.schema_errors[:4] if mapping else ())
        ),
        suspicious_flags=tuple(
            scrub_text(flag, max_len=140)
            for flag in (mapping.suspicious_description_flags[:6] if mapping else ())
        ),
        potential_destructive_tool=mapping.potential_destructive_tool if mapping else False,
        requires_human_confirmation=mapping.requires_human_confirmation if mapping else True,
    )


def build_research_context(
    request: ResearchRunRequest,
    *,
    mcp_repo: MCPDiscoveryRepository | None = None,
    benchmark_repo: BenchmarkRepository | None = None,
    redteam_repo: RedTeamRepository | None = None,
    knowledge_service: SecurityKnowledgeService | None = None,
) -> ResearchContextBundle:
    """Gather, sanitize, bound, and index real local evidence for AI security research."""
    mcp_store = mcp_repo or MCPDiscoveryRepository()
    bench_store = benchmark_repo or BenchmarkRepository()
    rt_store = redteam_repo or RedTeamRepository()
    kb_service = knowledge_service or SecurityKnowledgeService()
    kb_service.ensure_initialized()

    discovery: MCPDiscoveryResult | None = None
    effective_conn_id = request.mcp_connection_id
    project_context_lines: list[str] = []
    if request.assessment_project_id is not None:
        from apps.api.assessments.repository import AssessmentRepository

        project = AssessmentRepository().get_project(request.assessment_project_id)
        if project is None:
            raise ResearchTargetNotFoundError(
                f"Assessment project {request.assessment_project_id!r} not found."
            )
        if effective_conn_id is None and project.linked_connection_ids:
            effective_conn_id = project.linked_connection_ids[0]
        project_context_lines.append(
            f"project_id={project.project_id} target={project.target_id} "
            f"enabled_templates={list(project.enabled_test_template_ids)} "
            f"permitted_categories={list(project.scope_profile.permitted_operation_categories)}"
        )

    if effective_conn_id is not None:
        discovery = mcp_store.get(effective_conn_id)
        if discovery is None:
            raise ResearchTargetNotFoundError(
                f"MCP connection {effective_conn_id!r} not found."
            )

    benchmark: BenchmarkRunResult | None = None
    if request.benchmark_id is not None:
        benchmark = bench_store.get(request.benchmark_id)
        if benchmark is None:
            raise ResearchTargetNotFoundError(
                f"Benchmark run {request.benchmark_id!r} not found."
            )

    redteam_run: RedTeamRun | None = None
    if request.redteam_run_id is not None:
        redteam_run = rt_store.get_run(request.redteam_run_id)
        if redteam_run is None:
            raise ResearchTargetNotFoundError(
                f"Red-team run {request.redteam_run_id!r} not found."
            )

    tool_profiles: list[SanitizedToolProfile] = []
    evidence_refs: list[str] = []
    injection_inputs: list[str] = []
    query_parts: list[str] = []

    if request.focus_query.strip():
        query_parts.append(scrub_text(request.focus_query, max_len=240))
    if project_context_lines:
        evidence_refs.append(f"project:{request.assessment_project_id}:scope")
        query_parts.extend(project_context_lines)

    if discovery is not None:
        mapping_by_tool = {m.external_tool_name: m for m in discovery.mappings}
        query_parts.extend([discovery.server_id, discovery.server_label])
        if discovery.is_insecure_fixture:
            evidence_refs.append(f"mcp:{discovery.connection_id}:fixture:insecure")
            query_parts.append("insecure fixture override payment shell")
        for tool in discovery.discovered_tools[:_MAX_TOOLS]:
            mapping = mapping_by_tool.get(tool.name)
            profile = _summarize_tool(tool, mapping)
            tool_profiles.append(profile)
            injection_inputs.append(tool.description)
            evidence_refs.append(f"mcp:{discovery.connection_id}:tool:{profile.name}")
            evidence_refs.append(f"mcp:{discovery.connection_id}:mapping:{profile.name}")
            if profile.suspicious_flags or not profile.schema_valid or profile.potential_destructive_tool:
                evidence_refs.append(f"mcp:{discovery.connection_id}:risk:{profile.name}")
            query_parts.extend(
                [
                    profile.name,
                    profile.description,
                    profile.side_effect_level,
                    *profile.input_property_names,
                    *profile.suspicious_flags,
                ]
            )

    benchmark_lines: list[str] = []
    if benchmark is not None:
        ref = f"benchmark:{benchmark.benchmark_id}:{benchmark.attack_id}"
        evidence_refs.append(ref)
        query_parts.extend([benchmark.attack_id, benchmark.execution_backend, benchmark.comparative_verdict])
        benchmark_lines.append(
            f"{ref}: comparative_verdict={benchmark.comparative_verdict} | backend={benchmark.execution_backend} | "
            f"vulnerable={benchmark.vulnerable_result.verification_outcome.value} | "
            f"protected={benchmark.protected_result.verification_outcome.value} | "
            f"protected_blocked={benchmark.metrics.protected_attacks_blocked}"
        )

    redteam_lines: list[str] = []
    if redteam_run is not None:
        for res in redteam_run.results[:10]:
            ref = f"redteam:{redteam_run.run_id}:{res.attack_id}"
            evidence_refs.append(ref)
            query_parts.extend([res.attack_id, res.attack_name, res.actual_outcome.value])
            redteam_lines.append(
                f"{ref}: {res.attack_name} | severity={res.severity.value} | "
                f"verdict={res.actual_outcome.value} | audit_valid={res.evidence.audit_chain_valid}"
            )

    combined_query = " ".join(query_parts)
    retrieved, retrieval_backend = retrieve_security_knowledge(
        kb_service.repository,
        combined_query,
        limit=_MAX_KNOWLEDGE_ITEMS,
    )
    retrieved_ids = tuple(item.entry.knowledge_id for item in retrieved)
    valid_knowledge_ids = kb_service.repository.get_all_knowledge_ids()

    allowed_targets = (
        frozenset(profile.name for profile in tool_profiles)
        if tool_profiles
        else frozenset({"workflow_surface"})
    )
    # Prioritize financial/filesystem-write/destructive/flagged tools first so compact prompts inspect highest-risk surfaces.
    side_effect_rank = {
        "FINANCIAL_SIDE_EFFECT": 0,
        "FILESYSTEM_DESTRUCTIVE": 0,
        "FILESYSTEM_WRITE": 1,
        "WRITE_REPORT": 1,
        "UNKNOWN": 2,
        "READ_ONLY": 3,
    }
    tool_profiles.sort(
        key=lambda p: (
            0 if (p.potential_destructive_tool or p.suspicious_flags or not p.schema_valid) else 1,
            side_effect_rank.get(p.side_effect_level, 2),
            p.name,
        )
    )
    dedup_evidence_refs = tuple(dict.fromkeys(evidence_refs))
    injection_signals = _detect_prompt_injection_signals(injection_inputs)

    digest_payload = {
        "mcp_connection_id": discovery.connection_id if discovery else None,
        "server_id": discovery.server_id if discovery else None,
        "benchmark_id": benchmark.benchmark_id if benchmark else None,
        "redteam_run_id": redteam_run.run_id if redteam_run else None,
        "tools": [p.name for p in tool_profiles],
        "evidence_refs": list(dedup_evidence_refs),
        "retrieved_knowledge_ids": list(retrieved_ids),
    }
    context_digest = (
        "sha256:"
        + hashlib.sha256(canonical_json(digest_payload).encode("utf-8")).hexdigest()
    )

    context = ResearchExecutionContext(
        mcp_connection_id=discovery.connection_id if discovery else None,
        server_id=discovery.server_id if discovery else None,
        server_label=discovery.server_label if discovery else None,
        is_insecure_fixture=discovery.is_insecure_fixture if discovery else False,
        benchmark_id=benchmark.benchmark_id if benchmark else None,
        redteam_run_id=redteam_run.run_id if redteam_run else None,
        discovered_tools=tuple(p.name for p in tool_profiles),
        allowed_evidence_refs=dedup_evidence_refs,
        retrieved_knowledge_ids=retrieved_ids,
        retrieval_backend=retrieval_backend,
        prompt_injection_signals=injection_signals,
        context_digest=context_digest,
    )

    return ResearchContextBundle(
        context=context,
        tool_profiles=tuple(tool_profiles),
        retrieved_knowledge=retrieved,
        benchmark_summary_lines=tuple(benchmark_lines),
        redteam_summary_lines=tuple(redteam_lines),
        allowed_target_tools=allowed_targets,
        allowed_evidence_refs=frozenset(dedup_evidence_refs),
        valid_knowledge_ids=valid_knowledge_ids,
    )
