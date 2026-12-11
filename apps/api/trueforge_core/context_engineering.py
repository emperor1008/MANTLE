from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .memory import IncidentMemoryService, scrub_secrets

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SKILLS_DIR = _REPO_ROOT / "skills" / "security"


def load_security_skill_bodies() -> list[tuple[str, str]]:
    """Load version-controlled security SKILL.md runbooks from skills/security/."""
    loaded: list[tuple[str, str]] = []
    if not _SKILLS_DIR.exists():
        return loaded
    for skill_file in sorted(_SKILLS_DIR.glob("*/SKILL.md")):
        skill_name = skill_file.parent.name
        body = skill_file.read_text(encoding="utf-8").strip()
        loaded.append((skill_name, body))
    return loaded


def truncate_large_tool_result(payload: Any, *, max_chars: int = 3500) -> str:
    """Serialize tool output deterministically and cap oversized payloads cleanly for model context."""
    raw = payload if isinstance(payload, str) else json.dumps(payload, sort_keys=True, ensure_ascii=True)
    cleaned = scrub_secrets(raw)
    if len(cleaned) <= max_chars:
        return cleaned
    omitted = len(cleaned) - max_chars
    return (
        f"{cleaned[:max_chars]}\n"
        f"[MANTLE_CONTEXT_TRUNCATED omitted_chars={omitted} original_chars={len(cleaned)}]"
    )


def build_focused_investigation_prompt(
    *,
    investigation_id: str,
    scenario_id: str,
    user_request: str,
    memory_service: IncidentMemoryService | None = None,
) -> str:
    """Assemble focused task context combining cross-session memory, SKILL.md procedures, and task bounds."""
    mem_svc = memory_service or IncidentMemoryService()
    memories = mem_svc.search_memory(query=f"{scenario_id} {user_request}", limit=4)
    skills = load_security_skill_bodies()

    sections: list[str] = [
        f"MANTLE INVESTIGATION ID: {investigation_id}",
        f"SCENARIO FIXTURE: {scenario_id}",
        f"USER TASK:\n{user_request.strip()}",
    ]

    if memories:
        mem_lines = [
            f"- [{m.category}] {m.title}: {m.content_redacted}"
            for m in memories
        ]
        sections.append("PERSISTENT INCIDENT MEMORY (cross-session context):\n" + "\n".join(mem_lines))

    if skills:
        skill_summaries = [
            f"### Skill: {name}\n{body}"
            for name, body in skills
        ]
        sections.append("APPLICABLE SECURITY PROCEDURES (SKILL.md):\n" + "\n\n".join(skill_summaries))

    return "\n\n".join(sections)
