from __future__ import annotations

import hashlib
from typing import Any

from apps.api.security.canonical import canonical_json

from .models import BenchmarkRunResult, ExportedBenchmarkReport


def compute_benchmark_digest(run: BenchmarkRunResult) -> str:
    payload = run.model_dump(mode="json")
    payload.pop("report_digest", None)
    return "sha256:" + hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def verify_benchmark_digest(run: BenchmarkRunResult) -> bool:
    expected = compute_benchmark_digest(run)
    return expected == run.report_digest


def build_exported_benchmark_report(run: BenchmarkRunResult) -> ExportedBenchmarkReport:
    return ExportedBenchmarkReport(
        benchmark_id=run.benchmark_id,
        report_digest=run.report_digest,
        report_digest_valid=verify_benchmark_digest(run),
        benchmark=run,
        limitations=run.limitations,
    )
