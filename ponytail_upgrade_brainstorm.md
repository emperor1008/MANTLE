# MANTLE — advanced-upgrade & startup brainstorm

Date: 2026-12-29. Scope: what turns MANTLE from a strong local red-team
harness into the best-in-class security product for autonomous-AI agents, and
the defensible positioning to build a company around. Assumed load today:
single-tenant, 1–5 concurrent investigations, single uvicorn worker.

## The one-line thesis
MANTLE already does the hard, differentiating thing: it **executes autonomous
AI agents that can reach real MCP tools, then proves — with a verifiable,
tamper-evident, restart-safe, human-gated approval chain — that they did not
act outside policy.** That is not a demo; it is the category that does not yet
exist. The upgrades below make it provable, multi-tenant, and sellable.

## Tier 1 — make the core claim provable (highest ROI, lowest risk)
These extend what already works; no new architecture.

1. **Signed, externally-verifiable audit anchors.** The audit chain is a
   SHA-256 hash chain in SQLite. Anchor each block's hash to an external,
   tamper-evident record (Sigstore/REKOR, or a Merkle root committed to a
   low-cost blockchain / a periodic notary). A customer can then verify a
   MANTLE run's integrity *without trusting MANTLE's server* — the strongest
   "we prove it, we don't just assert it" claim in agent-security.

2. **SLSA L2 / SBOM supply-chain attestation for agent toolchains.** MANTLE
   already mediates MCP. Add a signed SBOM + provenance record for every
   MCP tool / model / prompt bundle an investigation uses (CycloneDX +
   in-toto). This closes the "which agent, which tool, which version, signed
   by whom" question that regulators will ask first.

3. **Deterministic, reproducible red-team verdicts.** Today the benchmark pair
   verdict matrix is solid. Add a published, versioned **vulnerability/
   protection score** (e.g. a CVSS-like agent-asset scale) and a signed
   export. Customers buy a *number and a PDF*, not a log.

## Tier 2 — multi-tenant enterprise (the revenue unlock)
This is the PostgreSQL cutover the repo is already half-way through.

4. **Real PG + RLS tenancy cutover.** The RLS model is written and reviewed
   (26 tenant tables, `tenant_isolation` policy, fail-closed on unset GUC) but
   blocked on `mantle_rls_test`. This is the #1 unlock: one codebase serving
   many orgs with row-level isolation, least-privilege roles, and audited
   migrations. Finish it, and MANTLE sells into enterprise SOC teams.

5. **Multi-worker audit-chain safety (finding #4).** Once on PG, replace the
   per-process `threading.Lock` with `SELECT ... FOR UPDATE` / `BEGIN
   IMMEDIATE` on the last audit row so the hash chain cannot fork across
   workers. Ship this *with* the PG cutover, not before.

6. **Org-level RBAC + approval workflows.** MANTLE already has
   org membership/roles and single-use approvals. Generalise to configurable
   policy (who may approve which tool class, dual-control for high-impact
   actions, time-boxed scopes). This is the "security policy as code"
   selling point.

## Tier 3 — make it *useful* beyond red-teaming (moat expansion)

7. **Continuous agent-threat monitoring.** Instead of one-shot investigations,
   run a standing watch: MANTLE ingests an org's live agent/MCP tool traffic,
   scores it against the red-team catalog continuously, and pages a human on
   policy drift. Converts a point-tool into a subscription.

8. **Threat-catalog marketplace.** MANTLE's attack fixtures (prompt-injection,
   tool-abuse, ledger-tampering, …) are reusable. Package the catalog as a
   versioned, subscribable feed; customers pull new attacks, MANTLE keeps
   ahead of them. This is the "Shodan-for-agents" flywheel.

9. **Compliance report generation.** Map findings to NIST AI RMF / EU AI Act
   / SOC 2 controls automatically; one-click attestation PDF + API. The
   compliance mapping is what enterprises actually pay for.

10. **Evidence-first "flight recorder".** Persist the full tool-argument
    stream, model I/O, and approval digests as a queryable, exportable
    incident record. Turns a security alert into defensible evidence —
    directly serves the "agent-execution-integrity" and "audit-evidence"
    skills already installed.

## What to *skip* (lean)
- No Kubernetes / multi-region control-plane. Single-tenant → one managed
  PG. YAGNI at the current 1–5 investigation load.
- No bespoke model training. MANTLE's value is the harness, not the model;
  keep Ollama/local-first and plug in any provider.
- No rewrite of TrueForge/mediated-MCP. The architecture is the moat; extend
  it, don't replace it.

## Suggested 24-hr-then-30-day order
- Now (within 24 h): finish Tier-1 items that are pure extension
  (score + signed export for the benchmark verdict; document the single-worker
  audit-chain assumption). All cheap, all provable.
- Next 30 days: Tier-2 PG+RLS cutover end-to-end (unblocked once
  `mantle_rls_test` exists), then finding #5 multi-worker chain fix, then the
  SLSA/SBOM attestation (Tier 1.2).
- Parallel: draft the compliance-mapping (Tier 3.9) and the standing-monitor
  design (Tier 3.7) as design docs; implement only the monitor's ingest
  contract.

## Positioning (great-startup framing)
"**MANTLE is the SOC for autonomous AI agents: it lets you run agents that
touch real tools, and hands you signed, replay-resistant, regulator-grade
evidence that every action stayed inside your policy — before the breach,
continuously, not after.**"
