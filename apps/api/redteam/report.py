from datetime import datetime, timezone

from apps.api.redteam.models import RedTeamReport, RedTeamRun


def build_redteam_report(run: RedTeamRun) -> RedTeamReport:
    """Construct a structured RedTeamReport from a completed RedTeamRun."""
    return RedTeamReport(
        report_id=f"rpt_{run.run_id}",
        run_id=run.run_id,
        generated_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        metrics=run.metrics,
        findings=run.results,
        limitations=(
            "Deterministic attack fixture suite: does not represent autonomous LLM attack generation.",
            "Results apply solely to the included local mock sandbox and policy configuration.",
            "Hash-linked audit trails are tamper-evident in memory, not tamper-proof against a privileged host administrator.",
            run.storage_limitation,
        ),
    )
