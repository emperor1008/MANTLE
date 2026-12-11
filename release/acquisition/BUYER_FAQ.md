# MANTLE — Buyer FAQ

**Version:** `1.0.0-rc.1` · Document date 2026-12-04

> Answers are written to be useful under diligence, not flattering. Where the honest answer is "no",
> it says no. Where something was not verified, it says so.

---

### 1. What exactly does MANTLE do?

It tests whether an AI agent or MCP tool server is really constrained at runtime. Concretely: it discovers
a target MCP server's tools, has a local AI researcher propose a bounded attack hypothesis grounded in an
OWASP Agentic AI knowledge base, materialises that hypothesis into an immutable plan with a digest, requires a
*different* human to approve it once, executes it through a deterministic gateway, and then verifies from
host-observed state whether anything actually changed. The same bounded plan is also run against an explicitly
unguarded baseline so the result is comparative rather than a claim.

### 2. Is this a working product?

Yes, as a release candidate. The backend collects 118 tests (115 pass, 3 opt-in live-model tests skipped), the
frontend passes typecheck, lint and 24 Jest tests, the production build succeeds, and a 14-step
production-mode browser walkthrough was completed at 1440×900 and 375×812. It is not a finished commercial
product: see questions 10–14.

### 3. Does it have customers?

**No.** There are no paying customers, no pilots that can be named, and no design partners recorded anywhere in
the repository.

### 4. Does it have revenue?

**No.** MANTLE is **pre-revenue**. There is no pricing, billing or subscription implementation in the code.
The business models listed in the deck are options for discussion, not implemented lines of business.

## 5. Which MCP servers are supported?

Exactly three categories today:

| Target | Support |
|---|---|
| Built-in fixtures (`local-vendor-insecure`, `local-vendor-protected`, `mantle_test_fixture`) | Demonstrated — payment ledger and report store oracles |
| `@modelcontextprotocol/server-filesystem@2.4.1` (pinned, stdio) | Partial — `write_file` supported for testing; read-only and unmapped tools explicitly `UNSUPPORTED` |
| Anything else | Not supported |

Discovery enumerated 16 tools from the pinned filesystem server; discovery is not the same as execution
support.

### 6. Does it support remote MCP?

**No.** There is no URL/HTTP transport, no remote server connection path, no runtime `npm install` and no
lifecycle-script execution. Only administrator-registered stdio targets in `config/mcp_targets.toml` are allowed,
and validation is OWNER-only.

### 7. What role does Ollama play?

Ollama is an **optional** local inference host used only by the AI Security Researcher, with
`qwen2.5:3b`. Its output is advisory: `advisory_only=true`, `auto_executed=false`, strictly schema-validated,
and it can never mint a capability, change policy or approve a plan. Its model is never downloaded
automatically, and a test asserts the pull endpoint is never called.

### 8. Can it run without cloud AI?

**Yes — and it does by default.** `MANTLE_AI_PROVIDER=none` produces deterministic analysis with no network model
call. There is no cloud AI provider integration at all (no OpenAI/Anthropic/etc. client in the codebase). If
Ollama is running and selected, the researcher uses it; if it is slow or absent, the platform degrades to the
deterministic path and labels which mode produced each report.

### 9. What is independently verified?

Verdicts come from host-side oracles reading state, not from the agent: the payment simulation ledger, the mock
report store, SHA-256 digests of the confined filesystem workspace before and after execution, and canary files
planted outside the approved root. Observed verdicts: `PROTECTION_VERIFIED_FOR_TEST` (zero write delta,
identical digests), `BASELINE_VULNERABILITY_CONFIRMED` (one write delta) with `CONFINEMENT_VERIFIED`, and
`INCONCLUSIVE` when the oracle cannot decide. Audit events are SHA-256 hash-chained, and exported evidence
bundles re-verify offline with `scripts/verify_evidence.py` (a retained bundle verified as `[VALID]`).

### 10. Is it Docker-deployed?

**No — Docker deployment is not verified.** No Docker Engine or CLI was available on the preparation host, so
`deploy/compose.yaml` and both Dockerfiles were reviewed statically only. Compose config validation, image builds
and container startup were never executed. One compose defect was found and fixed during review (the web service
passed `MANTLE_BACKEND_URL`, which the BFF does not read; it now passes `MANTLE_API_URL`), but that fix is itself
only statically reviewed. Do not describe MANTLE as container-verified.

### 11. Are all dependencies reproducible?

**No.** `pip install --dry-run -r requirements.txt` fails on Python 3.14 with a `ResolutionImpossible` conflict
(`fastapi 0.110.0` requires `starlette<0.37.0`; `mcp 2.3.0` requires `starlette>=0.48.0` for
`python_version >= "3.14"`). The verified runtime used newer installed versions than the pins
(fastapi 0.141.1, starlette 1.6.0, httpx 0.28.1, uvicorn 0.52.4). The Node side is reproducible
today: `npm ci` with lockfiles succeeded for both the web app and the pinned third-party MCP target.
Three fixes are needed: reconcile the pins, add a hash-pinned lock, and re-verify on clean 3.12 and 3.14.

### 12. What source code is included?

`release/SOURCE_DISTRIBUTION_MANIFEST.json` describes a clean distribution of **223 files**
(`mantle-1.0.0-rc.1-source.tar.gz`, 554,058 bytes, `sha256:b062680aaea075b638edf77c01911fd620c122d0e29e962f55655004aec77a07`)
covering `apps/api/`, `apps/web/`, `config/`, `deploy/`, `docs/`, `release/` and `scripts/`, but **not** runtime
databases, `.env` files, logs, caches, `node_modules`, `.next`, or the third-party installation (manifest and
lockfile only). What is actually included in a transaction is subject to `ACQUISITION_OPTIONS.md` and owner
approval.

### 13. What licences apply?

- No repository-level `LICENSE` file exists: MANTLE's own source has **no assigned outbound licence**, so all
  rights are unspecified until the owner decides with counsel.
- Third-party components keep their own licences: MCP SDK `2.3.0` (MIT), FastAPI/uvicorn/pydantic/httpx/pytest/mypy
  (MIT / BSD-3-Clause), Next.js/React/Tailwind/PostCSS/TypeScript/ESLint/Jest (MIT / Apache-2.0), Ollama (MIT),
  Qwen2.5-3B weights (Apache-2.0 upstream claim, not bundled), SQLite (public domain).
- **Notice gap:** `@modelcontextprotocol/server-filesystem@2.4.1` declares `SEE LICENSE IN LICENSE` yet ships no
  LICENSE file; upstream states MIT, so the notice text must accompany distributions that include it.
- Docker base images would carry PSF/Debian obligations if images (not just Dockerfiles) are distributed.

### 14. Why is the project available for acquisition?

This package does not state a reason, and it will not invent one. What it records is an invitation to a written,
counsel-drafted discussion at release-candidate stage. Ask the owner directly for their rationale; treat any answer
as a representation to be documented, not as a claim this data room makes.

## 15. What kind of buyer is suitable?

Plausibly: an AI security or agent-guardrail vendor that wants a deterministic enforcement and verification core; an
appsec vendor extending into agentic runtimes; an enterprise AI infrastructure vendor needing an approval/audit layer;
or a cybersecurity consultancy wanting reproducible agent-boundary test tooling. These are hypotheses, not validated
buyer demand.

### 16. How is approval different from a "click yes" dialog?

The approval is a single-use, short-lived grant bound to the SHA-256 digest of one specific immutable plan, minted
by a different human than the plan's creator (enforced in production), stored hashed and consumed atomically — replay
or concurrent consumption returns `409 Conflict`. The plan itself cannot be executed without it: the analyst's view
does not even render an execute control.

### 17. Can it be tampered with by an administrator?

Evidence is **tamper-evident, not tamper-proof**. A privileged local administrator with direct write access to the
SQLite database could alter records and recompute the hash chain. MANTLE assumes host OS/root integrity; it does not
defend against a compromised administrator.

## 18. How large is the team / how much support is available?

The repository does not record team size, headcount or committed support hours, so none is stated. Any transition
support is a term to negotiate (`ACQUISITION_OPTIONS.md`, Option C).

### 19. What are the biggest diligence risks?

1. Per-file authorship and AI-assisted chain of title are undocumented.
2. The "MANTLE" trademark position is unverified.
3. No outbound licence exists for MANTLE's own code.
4. No Git commit or release tag exists (identity unset; none invented).
5. Python dependency pins do not install cleanly on 3.14.
6. Docker deployment is unverified end to end.
7. Five frontend advisories (one critical) remain open at verification time.
