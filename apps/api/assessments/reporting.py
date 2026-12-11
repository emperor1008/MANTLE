from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from apps.api.mcp_integration.target_registry import RegisteredMCPTargetSummary
from apps.api.researcher.execution_models import (
    SecurityFindingClassification,
    SecurityFindingRecord,
)
from apps.api.researcher.models import AttackHypothesis, SecurityResearchReport
from apps.api.security.canonical import canonical_json

from .models import AssessmentProjectRecord, ConsolidatedAssessmentReport


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_consolidated_assessment_report(
    *,
    project: AssessmentProjectRecord,
    target: RegisteredMCPTargetSummary | None,
    research_reports: tuple[SecurityResearchReport, ...],
    findings: tuple[SecurityFindingRecord, ...],
) -> ConsolidatedAssessmentReport:
    """Assemble an honest, non-fictional report strictly grounded in stored discoveries and findings."""
    confirmed_vuln: list[SecurityFindingRecord] = []
    verified_prot: list[SecurityFindingRecord] = []
    inconclusive_or_failed: list[SecurityFindingRecord] = []

    for finding in findings:
        if finding.classification == SecurityFindingClassification.BASELINE_VULNERABILITY_CONFIRMED:
            confirmed_vuln.append(finding)
        elif finding.classification == SecurityFindingClassification.PROTECTION_VERIFIED_FOR_TEST:
            verified_prot.append(finding)
        else:
            inconclusive_or_failed.append(finding)

    compat_rows = target.compatibility_items if target is not None else ()
    supported_rows = tuple(r for r in compat_rows if r.status == "SUPPORTED_FOR_TESTING")
    unsupported_rows = tuple(r for r in compat_rows if r.status != "SUPPORTED_FOR_TESTING")

    executed_templates = {f.attack_template_id for f in findings}
    untested_supported = tuple(
        tpl for tpl in project.enabled_test_template_ids if tpl not in executed_templates
    )

    hypotheses: list[AttackHypothesis] = []
    seen_hyp_keys: set[tuple[str, str]] = set()
    for rep in research_reports:
        for hyp in rep.hypotheses:
            key = (hyp.run_id, hyp.hypothesis_id)
            if key not in seen_hyp_keys:
                seen_hyp_keys.add(key)
                hypotheses.append(hyp)

    execution_refs = tuple(dict.fromkeys(f.execution_id for f in findings))
    evidence_bundle_refs = tuple(
        f"/api/research/executions/{f.execution_id}/export" for f in findings
    )
    research_refs = tuple(dict.fromkeys(r.run_id for r in research_reports))

    limitations = [
        "Tool discovery confirms MCP schema presence only and never implies tested security coverage.",
        f"Unsupported combinations count: {len(unsupported_rows)}; untested enabled templates count: {len(untested_supported)}.",
        "No fictional aggregate security percentage or certification grade is computed.",
    ]
    if target is not None and target.validation_errors:
        limitations.extend(target.validation_errors)

    generated_at = _utc_now()
    digest_material = {
        "project_id": project.project_id,
        "target_id": project.target_id,
        "target_package_version": project.target_package_version,
        "protocol_version": target.protocol_version if target else None,
        "discovered_tool_count": target.tool_count if target else 0,
        "confirmed_vuln_ids": [f.finding_id for f in confirmed_vuln],
        "verified_prot_ids": [f.finding_id for f in verified_prot],
        "inconclusive_ids": [f.finding_id for f in inconclusive_or_failed],
        "hypothesis_refs": [f"{h.run_id}:{h.hypothesis_id}" for h in hypotheses],
        "execution_refs": list(execution_refs),
        "generated_at": generated_at,
    }
    report_digest = "sha256:" + hashlib.sha256(
        canonical_json(digest_material).encode("utf-8")
    ).hexdigest()

    return ConsolidatedAssessmentReport(
        project_id=project.project_id,
        project_name=project.project_name,
        target_id=project.target_id,
        server_kind=project.server_kind,
        target_package_version=(
            target.package_version if target else project.target_package_version
        ),
        protocol_version=target.protocol_version if target else None,
        discovery_timestamp=target.last_discovery_time if target else None,
        discovered_tool_count=target.tool_count if target else 0,
        project_status=project.project_status,
        supported_test_combinations=supported_rows,
        unsupported_combinations=unsupported_rows,
        confirmed_vulnerabilities=tuple(confirmed_vuln),
        verified_protections_for_tests=tuple(verified_prot),
        inconclusive_or_failed_tests=tuple(inconclusive_or_failed),
        inferred_risk_hypotheses=tuple(hypotheses),
        untested_supported_templates=untested_supported,
        research_run_refs=research_refs,
        execution_refs=execution_refs,
        evidence_bundle_refs=evidence_bundle_refs,
        limitations=tuple(limitations),
        generated_at=generated_at,
        report_digest=report_digest,
    )
