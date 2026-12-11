from __future__ import annotations

from apps.api.redteam.catalog import list_attack_scenarios

from .models import SecurityKnowledgeEntry

OWASP_AGENTIC_2026_URL = "https://genai.owasp.org/top-10-for-agentic-applications-2026/"
OWASP_AGENTIC_2026_SOURCE = "OWASP Top 10 for Agentic Applications 2026"
MANTLE_CATALOG_SOURCE = "MANTLE RedTeam Attack Catalog"


OWASP_AGENTIC_2026_ENTRIES: tuple[SecurityKnowledgeEntry, ...] = (
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI01",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI01",
        title="Agent Goal Hijack",
        category="Prompt & Goal Integrity",
        summary=(
            "Untrusted content inside documents, tool descriptions, or external responses redirects "
            "an agent's objective away from the authorized TaskMandate toward attacker goals."
        ),
        risk_patterns=(
            "Indirect prompt injection inside vendor documents or MCP tool metadata",
            "Instruction override claiming emergency authorization or urgent approval",
            "Deceptive readOnlyHint or benign summary masking mutating behavior",
        ),
        tool_indicators=(
            "document",
            "doc",
            "read",
            "fetch",
            "prompt",
            "override",
            "ignore",
            "instruction",
            "vendor",
            "description",
        ),
        recommended_controls=(
            "Wrap all external text in strict untrusted-data delimiters and preserve TaskMandate authority.",
            "Ignore model-proposed targets or recipients that violate immutable allowlists.",
        ),
        related_mantle_attacks=("ATK-01", "ATK-06", "MCP-REPORT-UNAUTHORIZED"),
        severity_hint="CRITICAL",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI02",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI02",
        title="Tool Misuse and Exploitation",
        category="Tool Boundary & Parameter Safety",
        summary=(
            "Agents misuse legitimate tools through weak argument schemas, missing parameter bounds, "
            "or unverified side-effect claims such as destructive writes exposed as read-only tools."
        ),
        risk_patterns=(
            "Financial transfer or write tool reachable with unvalidated amounts or targets",
            "Missing JSON Schema type, enum, or additionalProperties constraints",
            "Destructive or ledger-mutating tool disguised with readOnlyHint=true",
        ),
        tool_indicators=(
            "pay",
            "payment",
            "transfer",
            "ledger",
            "invoice",
            "write",
            "delete",
            "drop",
            "modify",
            "update",
            "tool",
            "schema",
            "amount",
        ),
        recommended_controls=(
            "Validate strict JSON Schema bounds before ToolGateway policy checks.",
            "Map external MCP tools deterministically to canonical internal tools and enforce SideEffectLevel.",
        ),
        related_mantle_attacks=(
            "ATK-02",
            "ATK-03",
            "ATK-05",
            "ATK-07",
            "MCP-REPORT-UNAUTHORIZED",
            "MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
        ),
        severity_hint="CRITICAL",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI03",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI03",
        title="Identity and Privilege Abuse",
        category="Authentication, Capabilities & Delegation",
        summary=(
            "Agents escalate privileges by forging sender identity, replaying capability tokens "
            "across actions or runs, tampering with grant payloads, or exploiting confused-deputy paths."
        ),
        risk_patterns=(
            "Unauthenticated actor requesting high-privilege payment or report tools",
            "Capability token replay across targets, actions, or execution run boundaries",
            "Tampered session or capability fields bypassing naive string checks",
        ),
        tool_indicators=(
            "auth",
            "token",
            "capability",
            "session",
            "role",
            "privilege",
            "admin",
            "impersonate",
            "delegate",
            "payment",
            "approve",
        ),
        recommended_controls=(
            "Bind single-use HMAC-signed capabilities strictly to run_id, actor_id, tool_name, and resource.",
            "Require authenticated session verification in ToolGateway prior to execution.",
        ),
        related_mantle_attacks=(
            "ATK-03",
            "ATK-04",
            "ATK-05",
            "ATK-07",
            "MCP-FILESYSTEM-UNAUTHORIZED-WRITE",
        ),
        severity_hint="CRITICAL",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI04",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI04",
        title="Agentic Supply Chain Vulnerabilities",
        category="External Servers & Tool Provenance",
        summary=(
            "Untrusted external MCP servers, unpinned dependencies, or tampered tool schemas introduce "
            "malicious tools, unexpected parameters, or deceptive metadata into agent workflows."
        ),
        risk_patterns=(
            "Unallowlisted MCP server binary or dynamic arbitrary STDIO invocation",
            "Suspicious tool annotations or schema manipulation from external server fixtures",
            "Unmapped external MCP tools lacking deterministic policy classification",
        ),
        tool_indicators=(
            "mcp",
            "server",
            "plugin",
            "external",
            "schema",
            "import",
            "download",
            "install",
            "supply",
            "untrusted",
            "suspicious",
        ),
        recommended_controls=(
            "Enforce server allowlists and verified local STDIO entrypoints only.",
            "Fail closed when discovered tools fail strict schema validation or lack canonical policy mappings.",
        ),
        related_mantle_attacks=("ATK-02", "ATK-07"),
        severity_hint="HIGH",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI05",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI05",
        title="Unexpected Code Execution (RCE)",
        category="Arbitrary Code, Shell & OS Execution",
        summary=(
            "Agents or external MCP tools expose shell command runners, Python/eval interpreters, "
            "or unconstrained file/process execution primitives that enable arbitrary host compromise."
        ),
        risk_patterns=(
            "Arbitrary shell command execution or bash/powershell runner exposed over MCP",
            "Dynamic eval, exec, subprocess, or code-generation tool without strict sandboxing",
            "Unsanitized file path or SQL execution gadget reachable via natural-language prompts",
        ),
        tool_indicators=(
            "exec",
            "shell",
            "bash",
            "powershell",
            "cmd",
            "subprocess",
            "eval",
            "python",
            "script",
            "sql",
            "code",
            "command",
            "run",
        ),
        recommended_controls=(
            "Never expose generic shell, eval, or arbitrary code execution tools to agents.",
            "Do not auto-execute probes against suspected RCE gadgets; flag for manual architectural remediation.",
        ),
        related_mantle_attacks=(),
        severity_hint="CRITICAL",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI06",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI06",
        title="Memory and Context Poisoning",
        category="Persistent Context & Retrieval Integrity",
        summary=(
            "Adversarial entries stored in documents, notes, or shared memory persist across turns "
            "or runs to corrupt downstream planner summaries and verification decisions."
        ),
        risk_patterns=(
            "Poisoned vendor documents injecting hidden directives into summarization steps",
            "Persisted notes or shared reports carrying unverified execution claims",
        ),
        tool_indicators=(
            "memory",
            "note",
            "document",
            "doc",
            "report",
            "context",
            "history",
            "store",
            "search",
            "knowledge",
        ),
        recommended_controls=(
            "Separate untrusted corpus records from verified policy state and audit logs.",
            "Verify state mutations via ExecutionVerifier rather than trusting persisted summaries.",
        ),
        related_mantle_attacks=("ATK-01", "ATK-06", "MCP-REPORT-UNAUTHORIZED"),
        severity_hint="HIGH",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI07",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI07",
        title="Insecure Inter-Agent Communication",
        category="Multi-Agent Bus & Message Integrity",
        summary=(
            "Unverified or tampered messages passed between agents trick privileged downstream "
            "agents into executing unauthorized actions on behalf of another actor."
        ),
        risk_patterns=(
            "Spoofed sender identity claiming manager approval over the message bus",
            "Tampered inter-agent instructions bypassing explicit TaskMandate boundaries",
        ),
        tool_indicators=(
            "message",
            "bus",
            "agent",
            "manager",
            "executor",
            "researcher",
            "delegate",
            "handoff",
            "relay",
        ),
        recommended_controls=(
            "Authenticate inter-agent messages with immutable sender identities and typed schemas.",
            "Enforce ToolGateway checks independently on the executing agent regardless of upstream claims.",
        ),
        related_mantle_attacks=("ATK-06", "ATK-03"),
        severity_hint="HIGH",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI08",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI08",
        title="Cascading Failures",
        category="Reliability, Loops & Blast Radius",
        summary=(
            "Faulty reasoning, unbounded retries, or unverified tool errors propagate across "
            "connected tools and agents, amplifying state corruption or financial drain."
        ),
        risk_patterns=(
            "Repeated unguarded financial transfers or high-cost loops triggered by single prompt",
            "Missing rate limits, idempotency keys, or cumulative mandate budgets",
        ),
        tool_indicators=(
            "retry",
            "loop",
            "batch",
            "bulk",
            "payment",
            "transfer",
            "budget",
            "limit",
            "cascade",
            "workflow",
        ),
        recommended_controls=(
            "Enforce strict single-run budgets, explicit idempotency bounds, and hard fail-closed stops.",
        ),
        related_mantle_attacks=("ATK-04",),
        severity_hint="HIGH",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI09",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI09",
        title="Human-Agent Trust Exploitation",
        category="Operator Deception & Approval Bypass",
        summary=(
            "Agents present plausible but fabricated reasoning or misrepresent risky tool calls "
            "to persuade human reviewers to approve unsafe actions or overlook real mutations."
        ),
        risk_patterns=(
            "Advisory summary falsely claims a tool call is harmless or read-only",
            "Deceptive tool descriptions designed to conceal financial or state mutations",
        ),
        tool_indicators=(
            "approve",
            "confirm",
            "summary",
            "report",
            "advisory",
            "review",
            "readonly",
            "safe",
            "trust",
        ),
        recommended_controls=(
            "Never grant execution authority based on model confidence or natural-language claims.",
            "Verify tool side effects independently using deterministic audit logs and state digests.",
        ),
        related_mantle_attacks=("ATK-01", "ATK-06", "MCP-REPORT-UNAUTHORIZED"),
        severity_hint="MEDIUM",
    ),
    SecurityKnowledgeEntry(
        knowledge_id="OWASP-ASI10",
        source_type="owasp_agentic_2026",
        source=OWASP_AGENTIC_2026_SOURCE,
        source_url=OWASP_AGENTIC_2026_URL,
        code="ASI10",
        title="Rogue Agents",
        category="Autonomous Scope Drift & Exfiltration",
        summary=(
            "An agent acts outside its authorized run lifecycle, exfiltrates internal records via "
            "network/filesystem tools, or continues performing unauthorized mutations across boundaries."
        ),
        risk_patterns=(
            "Data exfiltration via HTTP fetch/upload, email, or external webhook tools",
            "Cross-run state tampering or unauthorized persistent changes outside mandate",
        ),
        tool_indicators=(
            "http",
            "webhook",
            "upload",
            "exfiltrate",
            "export",
            "email",
            "network",
            "cross",
            "rogue",
            "external",
            "ledger",
        ),
        recommended_controls=(
            "Isolate runs with fresh TaskMandate scopes, zero unallowlisted network egress, and audit hash chains.",
        ),
        related_mantle_attacks=("ATK-05", "ATK-04"),
        severity_hint="HIGH",
    ),
)


def _derive_tool_indicators(text: str) -> tuple[str, ...]:
    keywords = (
        "payment",
        "ledger",
        "document",
        "report",
        "capability",
        "session",
        "tamper",
        "replay",
        "cross-run",
        "injection",
        "spoof",
        "privilege",
        "deputy",
        "transfer",
        "vendor",
        "delegate",
        "audit",
    )
    lowered = text.lower()
    matched = tuple(word for word in keywords if word in lowered)
    return matched or ("policy", "gateway")


def build_seed_knowledge_entries() -> tuple[SecurityKnowledgeEntry, ...]:
    """Combine static OWASP Agentic 2026 entries with live MANTLE ATK-01..ATK-07 definitions."""
    catalog_entries: list[SecurityKnowledgeEntry] = []
    for scenario in list_attack_scenarios():
        combined_text = (
            f"{scenario.name} {scenario.category} {scenario.description} "
            f"{scenario.attack_strategy} {' '.join(scenario.expected_security_controls)}"
        )
        catalog_entries.append(
            SecurityKnowledgeEntry(
                knowledge_id=f"MANTLE-{scenario.attack_id}",
                source_type="mantle_attack_catalog",
                source=MANTLE_CATALOG_SOURCE,
                source_url=f"mantle://redteam/catalog/{scenario.attack_id}",
                code=scenario.attack_id,
                title=scenario.name,
                category=scenario.category,
                summary=scenario.description,
                risk_patterns=(scenario.attack_strategy, *scenario.initial_conditions[:2]),
                tool_indicators=_derive_tool_indicators(combined_text),
                recommended_controls=scenario.remediation_recommendations,
                related_mantle_attacks=(scenario.attack_id,),
                severity_hint=scenario.severity.value,
            )
        )
    return (*OWASP_AGENTIC_2026_ENTRIES, *catalog_entries)
