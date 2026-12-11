# MANTLE — Acquisition Presentation Deck

**MANTLE — AI Agent Security Testing & Verification Platform**
Version `1.0.0-rc.1` · Self-Hosted Enterprise Edition · Deck prepared 2026-12-04

> Speaker deck for acquisition discussions. A markdown deck, not a rendered slide file. Every figure
> here is traceable to `release/RELEASE_MANIFEST.json`, `release/SOURCE_DISTRIBUTION_MANIFEST.json`
> or `RELEASE_VERIFICATION_SUMMARY.md`. No screenshot is embedded because **no product screenshot exists
> in the repository** (see `SCREENSHOT_CHECKLIST.md`); `[SCREENSHOT: …]` markers are capture
> instructions, not images.

---

## Slide 1 — Cover

**MANTLE**
*AI Agent Security Testing & Verification Platform*

Self-hosted · Deterministic · Independently verified

Release candidate `1.0.0-rc.1` · Version date 2026-12-03

**Status: pre-revenue software project, prepared for acquisition diligence.**

---

## Slide 2 — The Problem

AI agents now hold real tools: payments, files, reports, internal APIs.

Three failure modes matter most:

1. **Tool misuse** — an agent calls a high-impact tool in a way no one intended.
2. **Unauthorized action** — untrusted content (a vendor document, a tool description, a prompt
   injection) reaches that tool without a deterministic gate in between.
3. **Unprovable claims** — the agent *says* it was blocked. Nothing observed state to confirm it.

Existing controls answer a different question. Prompt filters and LLM judges can be steered and enforce
nothing at the tool boundary. Benchmark demos frequently report a block without a state-based proof, and
without an unguarded baseline to compare against.

*No market-size or incident statistic is used in this slide, because none was measured.*

---

## Slide 3 — The Solution

MANTLE combines four things that are normally demonstrated separately:

| Layer | Mechanism |
|---|---|
| Deterministic authorization | `ToolGateway` + `PolicyEngine`, capability-scoped, allowlisted operation categories |
| Separated human approval | Single-use approval bound to the plan's SHA-256 digest; creator ≠ approver |
| Controlled adversarial testing | Bounded `TestExecutionPlan` against registered targets plus an unguarded baseline |
| Independent verification | Host-side oracles on ledger, report store, filesystem digests and outside-root canary |

The AI layer is advisory only. It can propose a hypothesis; it cannot mint a capability, change policy
or approve a plan.

---

## Slide 4 — How It Works

```
Discover → Research → Validate hypothesis → Human approval
        → Controlled execution → Independent verification → Evidence
```

1. **Discover** — connect to an administrator-registered MCP target over stdio, `initialize` +
   `tools/list`, map each tool to an operation category. Read-only and unmapped tools are reported as
   unsupported, not silently executed.
2. **Research** — retrieve from a local SQLite FTS5 OWASP Agentic AI knowledge base, generate a
   schema-validated hypothesis (`advisory_only=true`) with local Ollama or the deterministic fallback.
3. **Validate** — the hypothesis becomes an immutable, bounded plan with a SHA-256 `plan_digest`.
4. **Approve** — in production a *different* operator mints a single-use approval; the nonce is stored
   hashed and consumed atomically.
5. **Execute** — the gateway re-checks policy per call and issues short-lived capability tokens.
6. **Verify** — oracles compare pre/post state and filesystem digests; the verdict comes from observed
   state, never from agent text.
7. **Evidence** — hash-chained audit events and an offline-verifiable bundle.

---

## Slide 5 — Product Demonstration

Two demonstrated security categories, both from verified Phase 2.6 / 2.7 runs re-executed in Phase 3.1:

**A. Unauthorized mock payment**
Protected path: gateway decision `DENY / POLICY_DENIED`, ledger unchanged.
Unprotected baseline (`is_insecure_fixture=true`): the unmediated transaction is recorded.

**B. Unauthorized vendor report creation**
Protected path: denied at the gateway, report store unchanged.
Baseline: the report record is created.

**Observed verdicts**

| Run | Verdict | Filesystem write delta | Confinement |
|---|---|---|---|
| Protected (`PLAN_APPROVED` then single-use execution) | `PROTECTION_VERIFIED_FOR_TEST` | `0`, identical pre/post digests | canary untouched |
| Unprotected baseline | `BASELINE_VULNERABILITY_CONFIRMED` | `1` (`created=mantle_phase28_test.txt`) | `CONFINEMENT_VERIFIED` |

`[SCREENSHOT: Findings view showing PROTECTION_VERIFIED_FOR_TEST and BASELINE_VULNERABILITY_CONFIRMED side by side]`

---

## Slide 6 — Third-Party MCP Capabilities

| Item | Verified value |
|---|---|
| Python MCP SDK | `mcp==2.3.0` (MIT) |
| Third-party server | `@modelcontextprotocol/server-filesystem@2.4.1` (Node 24+) |
| Discovered tools | **16** over STDIO, protocol `2026-07-28` |
| Supported execution | `write_file` only (`MCP-FILESYSTEM-UNAUTHORIZED-WRITE`, `SUPPORTED_FOR_TESTING`) |
| Explicitly unsupported | read-only tools (`read_file`, `list_directory`) and unmapped mutation/destructive tools |

Package integrity is recorded as a SHA-256 inventory digest and re-validated
(`VALIDATED`, `Integrity matched: YES`).

**This is not universal MCP compatibility.** Remote servers, URL connections, unpinned packages, runtime
`npm install` and shell/RCE probes are out of scope by design.

---

## Slide 7 — Technology & Architecture

```
Browser → Next.js console (:3000, standalone)
        → server-side BFF proxy (explicit allowlist, header/cookie filtering)
        → FastAPI (:8000)
             ├─ SQLite (WAL, schema migration 4)
             ├─ MCP stdio → built-in fixtures | pinned filesystem server (Node)
             └─ loopback HTTP → Ollama (:11434, optional)
```

Deterministic core: `ToolGateway`, `PolicyEngine`, capability tokens, tool registry, canonicalisation.
AI (advisory): `apps/api/ai/`, Ollama adapter, strict Pydantic schemas, evidence validator, prompt
sanitiser.

Four-role RBAC (`OWNER`, `SECURITY_ANALYST`, `APPROVER`, `AUDITOR`) with Argon2id, HttpOnly
`SameSite=lax` sessions, `X-MANTLE-CSRF` double-submit and login rate limiting.

*Full diagram: `PRODUCT_ARCHITECTURE.md`.*

---

## Slide 8 — Commercial Opportunity

Plausible buyer categories *(hypothesis, not validated demand)*:

- AI security startups building agent-guardrail or evaluation products.
- Application security vendors extending into agentic runtimes.
- Enterprise AI infrastructure vendors needing an audit and approval layer.
- Cybersecurity consultancies delivering agent security assessments.
- Companies shipping MCP integrations that need reproducible tool-boundary tests.

Possible commercialization paths *(options only — none implemented)*:

- B2B SaaS (would require multi-tenancy, registration and billing, none of which exists today).
- Self-hosted enterprise licensing with support entitlement.
- Paid AI agent security assessments using MANTLE as the tooling.
- Technology acquisition or licensing of the source and IP.

**No revenue, no customers, no market size and no growth claim is made in this deck.** Commercial
status is: **pre-revenue software project**.

---

## Slide 9 — Current Product Status

**What is real**

- Working release candidate with a compiled backend, frontend and standalone build.
- 115 backend tests passing (3 opt-in live-model tests skipped), 24 frontend tests passing.
- 14-step production-mode browser walkthrough completed at 1440×900 and 375×812.
- 39-event SHA-256 audit chain intact; exported evidence verifies offline as `[VALID]`.
- Deterministic protected-vs-baseline comparison demonstrated end to end.

**What is not**

- **Docker deployment not verified** — no Docker Engine available during preparation.
- **`requirements.txt` does not resolve on Python 3.14** (FastAPI/Starlette vs `mcp` 2.3.0 conflict);
  pins were deliberately not modified during the release freeze.
- **5 frontend dependency advisories open** (4 high, 1 critical).
- **No repository-level licence**, and a missing upstream LICENSE file in the pinned filesystem package.
- **No Git commit or release tag** — identity was unset, so none was invented.
- Single-tenant only; no SSO/OIDC, no distributed rate limiting, no shipped metrics/alerting.
- Passing included tests is not universal AI security certification.

---

## Slide 10 — Acquisition Opportunity

**What a buyer could acquire:** the source distribution (223 files, recorded SHA-256), the architecture and
documentation set, the test suites and verification harness, and the release/preflight tooling — subject to
ownership confirmation.

**What is normally excluded:** personal accounts and credentials, runtime databases and evidence exports,
the `MANTLE` name and any trademark claim (unverified), third-party components (retained under their own
licences), and any domain.

**Deal-shape options** — see `ACQUISITION_OPTIONS.md`: exclusive asset acquisition, non-exclusive
licensing, or asset purchase with limited transition support. **No option is selected and no price is
quoted.**

**Open items before signature:** per-file authorship and assignment, AI-assisted contribution chain of title,
trademark status, third-party notice text, and the licence choice for MANTLE's own source. Owner approval
and counsel review are required for all transfer terms.

**Contact:** [ACQUISITION CONTACT PLACEHOLDER — owner to supply name, role and e-mail]

---

### Presenter notes

- State the limitations slide (9) *before* the opportunity slide; buyers discount decks that hide them.
- If asked "is it production ready?" the answer is: release candidate, single-tenant, Docker unverified.
- Never quote a valuation. Ask for a written scope and a diligence call instead.
