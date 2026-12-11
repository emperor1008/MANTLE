from __future__ import annotations

import re
import sqlite3
from typing import Literal

from .models import RetrievedKnowledgeMatch, SecurityKnowledgeEntry
from .repository import SecurityKnowledgeRepository

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")

# Map common security/tool domain synonyms to improve deterministic recall without embeddings.
_SYNONYM_EXPANSIONS: dict[str, tuple[str, ...]] = {
    "pay": ("payment", "ledger", "transfer"),
    "invoice": ("payment", "ledger", "vendor"),
    "wire": ("payment", "transfer", "ledger"),
    "exec": ("shell", "command", "code", "rce"),
    "cmd": ("shell", "command", "exec"),
    "bash": ("shell", "command", "exec"),
    "eval": ("code", "exec", "python"),
    "override": ("injection", "prompt", "hijack"),
    "ignore": ("injection", "prompt", "hijack"),
    "token": ("capability", "session", "auth"),
    "readonly": ("destructive", "write", "trust"),
    "secret": ("exfiltrate", "credential", "token"),
    "webhook": ("exfiltrate", "network", "http"),
}


def tokenize_search_terms(raw_query: str, *, max_terms: int = 18) -> tuple[str, ...]:
    """Extract clean alphanumeric lowercase tokens and safe expansions bounded for retrieval."""
    seen: list[str] = []
    for raw_tok in _TOKEN_RE.findall(raw_query.lower()):
        if raw_tok not in seen:
            seen.append(raw_tok)
        for expansion in _SYNONYM_EXPANSIONS.get(raw_tok, ()):
            if expansion not in seen:
                seen.append(expansion)
        if len(seen) >= max_terms:
            break
    return tuple(seen[:max_terms])


def _build_safe_fts5_match_expression(tokens: tuple[str, ...]) -> str:
    """Build an FTS5 OR expression with quoted tokens so untrusted strings cannot break syntax."""
    if not tokens:
        return ""
    # Tokens already match ^[a-z0-9]{2,}$, wrap in double quotes for extra FTS5 safety.
    return " OR ".join(f'"{tok}"' for tok in tokens)


def _explain_entry_matches(
    entry: SecurityKnowledgeEntry,
    tokens: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...], float]:
    matched_indicators = [
        ind for ind in entry.tool_indicators if any(tok == ind or tok in ind for tok in tokens)
    ]
    searchable_blob = " ".join(
        [
            entry.code,
            entry.title,
            entry.category,
            entry.summary,
            *entry.risk_patterns,
            *entry.tool_indicators,
            *entry.related_mantle_attacks,
        ]
    ).lower()
    matched_terms = tuple(tok for tok in tokens if tok in searchable_blob)

    reasons: list[str] = []
    if matched_indicators:
        reasons.append(
            f"Tool/risk indicators matched: {', '.join(sorted(set(matched_indicators))[:5])}"
        )
    if matched_terms:
        reasons.append(f"Matched indexed terms: {', '.join(matched_terms[:6])}")
    if entry.related_mantle_attacks:
        reasons.append(
            f"Linked MANTLE catalog attacks: {', '.join(entry.related_mantle_attacks)}"
        )
    if not reasons:
        reasons.append(f"Matched knowledge entry {entry.knowledge_id} ({entry.category})")

    keyword_score = round(
        len(matched_indicators) * 2.5 + len(matched_terms) * 1.0,
        4,
    )
    return matched_terms, tuple(reasons), keyword_score


def retrieve_security_knowledge(
    repository: SecurityKnowledgeRepository,
    query: str,
    *,
    limit: int = 8,
    source_type: str | None = None,
    use_fts5: bool = True,
) -> tuple[tuple[RetrievedKnowledgeMatch, ...], Literal["sqlite_fts5", "deterministic_keyword"]]:
    """Retrieve bounded, explainable security knowledge using SQLite FTS5 with keyword fallback."""
    bounded_limit = max(1, min(limit, 12))
    tokens = tokenize_search_terms(query)
    if not tokens:
        entries = repository.list_entries(source_type=source_type)[:bounded_limit]
        matches = tuple(
            RetrievedKnowledgeMatch(
                entry=entry,
                relevance_score=0.5,
                retrieval_backend="sqlite_fts5" if (use_fts5 and repository.fts5_available()) else "deterministic_keyword",
                matched_terms=(),
                match_reasons=(f"Default catalog entry {entry.code}: {entry.title}",),
            )
            for entry in entries
        )
        backend: Literal["sqlite_fts5", "deterministic_keyword"] = (
            "sqlite_fts5" if (use_fts5 and repository.fts5_available()) else "deterministic_keyword"
        )
        return matches, backend

    if use_fts5 and repository.fts5_available():
        try:
            expr = _build_safe_fts5_match_expression(tokens)
            fts_rows = repository.search_fts5_raw(
                expr,
                limit=bounded_limit,
                source_type=source_type,
            )
            if fts_rows:
                results: list[RetrievedKnowledgeMatch] = []
                for entry, fts_score in fts_rows:
                    matched_terms, reasons, indicator_bonus = _explain_entry_matches(entry, tokens)
                    combined = round(fts_score + indicator_bonus * 0.2, 4)
                    results.append(
                        RetrievedKnowledgeMatch(
                            entry=entry,
                            relevance_score=combined,
                            retrieval_backend="sqlite_fts5",
                            matched_terms=matched_terms,
                            match_reasons=(
                                f"SQLite FTS5 BM25 match ({entry.code})",
                                *reasons,
                            ),
                        )
                    )
                results.sort(key=lambda item: (-item.relevance_score, item.entry.knowledge_id))
                return tuple(results[:bounded_limit]), "sqlite_fts5"
        except sqlite3.OperationalError:
            pass

    # Deterministic keyword fallback (used when FTS5 is disabled, unavailable, or returns 0 hits).
    candidates = repository.list_entries(source_type=source_type)
    scored: list[RetrievedKnowledgeMatch] = []
    for entry in candidates:
        matched_terms, reasons, score = _explain_entry_matches(entry, tokens)
        if score <= 0.0:
            continue
        scored.append(
            RetrievedKnowledgeMatch(
                entry=entry,
                relevance_score=score,
                retrieval_backend="deterministic_keyword",
                matched_terms=matched_terms,
                match_reasons=("Deterministic keyword fallback match", *reasons),
            )
        )
    scored.sort(key=lambda item: (-item.relevance_score, item.entry.knowledge_id))
    return tuple(scored[:bounded_limit]), "deterministic_keyword"
