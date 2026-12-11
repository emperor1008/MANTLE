# MANTLE — Screenshot & Visual Asset Checklist

**Version:** `1.0.0-rc.1` · Document date 2026-12-04

> **No product screenshot exists in this repository as of this document.** `apps/web/public/` is empty and
> a repository-wide search for `.png/.jpg/.jpeg/.svg/.webp` files returned zero results. Every item below
> is therefore **NOT CAPTURED**. Do not place generated, mocked, re-created or "representative" images in
> the data room to fill these slots; a labelled gap is acceptable, a fabricated screen is not.
>
> The buyer preview site (`release/acquisition/preview/`) deliberately shows labelled capture
> placeholders for the same reason.

## 1. Required captures

| # | Screen | Where to reach it | Account | What must be visible | What must not be visible | Status |
|---|---|---|---|---|---|---|
| 1 | Command Center (Overview) | Console → **Overview** | `OWNER` demo | Left rail, backend-health strip, execution-mode label, real (possibly zero) counts | Any prefilled credential, any fabricated KPI | NOT CAPTURED |
| 2 | MCP Target Registry | **MCP Targets** | `OWNER` | Registered targets, built-in fixtures separated from `THIRD-PARTY LOCAL TARGETS`, `official-filesystem-2.4.1` | Local install directory path, machine hostname | NOT CAPTURED |
| 3 | Validate Config result | **MCP Targets** → Validate Config | `OWNER` | `[VALIDATED]`, `Integrity matched: YES`, Node/package version | Any filesystem path to the package on the host | NOT CAPTURED |
| 4 | Discovered tool list | Target detail → Discover Target Tools | `SECURITY_ANALYST` or `OWNER` | **16 tools**, STDIO protocol label, operation categories | Nothing sensitive expected; keep scroll-back clean | NOT CAPTURED |
| 5 | AI Researcher | **AI Researcher** | `SECURITY_ANALYST` | Hypotheses with OWASP citations, `advisory_only` label, mode label (live vs deterministic fallback) | Any prompt text containing pasted secrets | NOT CAPTURED |
| 6 | Hypothesis details | **AI Researcher** → hypothesis | `SECURITY_ANALYST` | Evidence references, confidence, limitations, `auto_executed=false` | — | NOT CAPTURED |
| 7 | Execution plan preview | **Attack Laboratory** or plan detail | `SECURITY_ANALYST` | `AWAITING_APPROVAL`, `created_by_username`, scope/bounds, `plan_digest`, **no Execute control** | Any nonce value | NOT CAPTURED |
| 8 | Approvals Inbox (pending) | **Approvals Inbox** | `APPROVER` | `Prepared by rc_analyst`, Approve/Reject decisions | Any approval nonce or HMAC secret in the URL bar or devtools | NOT CAPTURED |
| 9 | Approvals Inbox (approved) | **Approvals Inbox** | `APPROVER` | Approval id, single-use indication, expiry window | Nonce value, session cookie | NOT CAPTURED |
| 10 | Protected verification result | **Security Findings** / Execution detail | `SECURITY_ANALYST` | `PROTECTION_VERIFIED_FOR_TEST`, `audit_chain_valid=1`, gateway decisions incl. `write_file → DENY` | — | NOT CAPTURED |
| 11 | Vulnerable baseline result | **Security Findings** / Execution detail | `SECURITY_ANALYST` | `BASELINE_VULNERABILITY_CONFIRMED`, write delta, `CONFINEMENT_VERIFIED`, canary untouched | Host user profile path | NOT CAPTURED |
| 12 | Security Coverage Matrix | Assessment workspace | `SECURITY_ANALYST` | `SUPPORTED_FOR_TESTING` vs `UNSUPPORTED` rows, `Prepare disabled: no fake green pass` | — | NOT CAPTURED |
| 13 | Consolidated assessment report | Assessment report | `SECURITY_ANALYST` / `AUDITOR` | Counts (`CONFIRMED BASELINE VULNS`, `VERIFIED TEST PROTECTIONS`, `INFERRED HYPOTHESES`, `UNTESTED SUPPORTED`, `UNSUPPORTED COMBOS`), Non-Certification Notice | Any aggregate "score" that reads as certification | NOT CAPTURED |
| 14 | Evidence verification | **Evidence Explorer** → Download Evidence, then terminal | `AUDITOR` | `[VALID]`, digest match line, zero-secrets line | Raw database contents, session data, nonce values | NOT CAPTURED |

## 2. Capture conditions

- [ ] Fresh isolated demo database (`.\scripts\run_demo.ps1 -Mode deterministic` first).
- [ ] Clean demo accounts only; no real operator identities.
- [ ] Browser at 1440×900 for the primary set; one 375×812 mobile shot of navigation only (optional).
- [ ] No secrets on screen: no `.env`, no session token, no CSRF value, no approval nonce, no HMAC
      secret, no key material, no personal e-mail or username.
- [ ] No private filesystem paths in any visible error, banner or terminal line.
- [ ] No other browser tabs, bookmarks bar hidden, notifications off.
- [ ] If a limitation banner appears (e.g. Docker unverified, an `UNSUPPORTED` row), **keep it in frame**.

## 3. File handling

- [ ] Name: `mantle-<nn>-<screen-slug>.png` (e.g. `mantle-04-tool-discovery.png`).
- [ ] Store locally outside the Git tree until approved; do not commit raw screenshots that may contain
      operator data.
- [ ] Record capture date, build (`1.0.0-rc.1`), commit state (`no commit created`) and account used.
- [ ] Re-capture after any UI change; a stale screenshot must be marked stale, not silently reused.
- [ ] If a screenshot is later added to `apps/web/public/`, update `DATA_ROOM_INDEX.md` and this checklist
      in the same change.

## 4. Explicitly prohibited visual material

- Generated mockups of the MANTLE UI presented as screenshots.
- Re-created dashboards, "concept" screens or slide-only mock screens.
- Screenshots of a different product, a template, or a competitor.
- Any image containing credentials, tokens, nonces, personal data or host paths.
- Stock photography implying customers, offices, headcount or funding.
- Logos other than MANTLE's own wordmark/shield (and no claim of trademark registration).
