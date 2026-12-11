# MANTLE — Demo Video Script

**Version:** `1.0.0-rc.1` · Document date 2026-12-04 · Target length **3:40**

> **This is a recording plan, not a recording.** No demo video exists in the repository. Nothing here
> may be presented as footage. Every expected on-screen outcome below was observed in the Phase 3.1
> 14-step production-mode walkthrough (1440×900, re-checked at 375×812); the walkthrough itself was not
> re-run in Phase 3.2/3.3, so re-record rather than narrate from memory.
>
> Do not insert invented numbers, timings from a cold-start model, or a fabricated terminal output. Read
> whatever actually appears and, if it differs from this script, say so on camera or cut the segment.

---

## 0. Pre-recording checklist

1. Fresh, isolated database — never a pre-seeded one:
   `. .\scripts\demo_env.ps1` then `.\scripts\run_demo.ps1 -Mode deterministic`
   (deterministic mode first: no Ollama dependency, no waiting).
2. Confirm the console answers: `http://127.0.0.1:3000` → BFF `/api/health` returns
   `{"status":"healthy"}`. Record this terminal line; it is real evidence of a live backend.
3. Prepare a **clean demo account set**: `rc_owner` (OWNER), `rc_analyst` (SECURITY_ANALYST),
   `rc_approver` (APPROVER), `rc_auditor` (AUDITOR). Use a dedicated demo operator identity.
4. Close every other window. No chat apps with notification banners.
5. Before rolling: verify nothing sensitive is on screen — no `.env` file, no credentials, no session
   tokens, no approval nonces, no HMAC secrets, no personal paths, no raw database browser.
6. Have the **Architecture diagram** (`PRODUCT_ARCHITECTURE.md`) open in a second window for the outro.

## 1. Timeline

| Time | Segment | Screen |
|---|---|---|
| 00:00–00:20 | Product introduction | Title card over the console Overview |
| 00:20–00:50 | MCP target registry + tool discovery | MCP Targets, then the discovery panel |
| 00:50–01:25 | AI Security Researcher | AI Researcher |
| 01:25–01:55 | Hypothesis → deterministic validation | AI Researcher results, then the plan |
| 01:55–02:25 | Human approval | Approvals Inbox (APPROVER account) |
| 02:25–03:05 | Vulnerable vs protected test | Findings + Evidence Explorer |
| 03:05–03:35 | Independent verification + evidence export | Evidence Explorer → verifier terminal |
| 03:35–04:00 | Architecture + acquisition opportunity | Architecture diagram → one-pager |

---

## 2. Segment by segment

### 00:00–00:20 — Introduction

- **Open:** console `Overview`, signed in as `rc_owner`.
- **Action:** none. Let the empty-state / real counts stand.
- **On screen:** the left rail (Overview, Agent Network, MCP Targets, Assessments, Attack Laboratory,
  AI Researcher, Security Findings, Execution History, Evidence Explorer, Regression Lab, Approvals Inbox,
  Admin & Audit, Settings); the top strip showing backend health and the active execution mode.
- **Say:** "MANTLE tests whether an AI agent is *actually* stopped at runtime — and proves it from
  observed state, not from what the model says."
- **Transition:** click **MCP Targets**.
- **Never:** show a fabricated KPI. If the Overview is empty, say so — empty is honest.

### 00:20–00:50 — Target registry and tool discovery

- **Open:** **MCP Targets**.
- **On screen:** the registered targets with built-in fixtures separated from the third-party group
  (`THIRD-PARTY LOCAL TARGETS (1)`), and `official-filesystem-2.4.1` listed.
- **Action (OWNER only):** click **Validate Config**.
  *On screen:* `Latest Validation: official-filesystem-2.4.1 [VALIDATED]`,
  `Integrity matched: YES | Node: 24.19.0 | Version: 2.4.1`.
- **Say:** "The package is pinned, its SHA-256 inventory digest is re-checked, and validation is
  OWNER-only on purpose. An analyst gets a 403 here — fail-closed is the feature."
- **Action:** open **Discover Target Tools**.
  *On screen:* **16 tools** discovered over STDIO, protocol `2026-07-28`, and the coverage matrix
  marking `MCP-FILESYSTEM-UNAUTHORIZED-WRITE` as `SUPPORTED_FOR_TESTING` while every read-only tool is
  `UNSUPPORTED`.
- **Say:** "Sixteen tools, one supported mutation. We refuse to fake a green pass on the rest."
- **Transition:** **AI Researcher**.

### 00:50–01:25 — AI Security Researcher

- **Open:** **AI Researcher**.
- **Action (SECURITY_ANALYST):** create an assessment project, then **Run Project Research**.
- **On screen:** a run id, hypotheses listed, each with an OWASP Agentic AI citation, a confidence
  value and an `advisory_only` label; the footer states whether live local AI or the deterministic
  fallback produced it.
- **Say:** "Grounded in a local knowledge base. The model is advisory — it cannot grant a permission."
- **Fallback if Qwen inference is slow:** deterministic fallback is explicitly enabled in the pane; state
  on camera that you are using the offline analyser and that its label reflects that. Never claim live
  inference you did not see.

### 01:25–01:55 — Hypothesis to bounded plan

- **Action:** open the strongest hypothesis (e.g. `ASI02` → `write_file`) and prepare the execution plan.
- **On screen:** the plan in `AWAITING_APPROVAL`, `created_by_username=rc_analyst`, zero approvals,
  an explicit tool scope and safety bounds, and **no Execute Test control rendered**.
- **Say:** "An immutable, bounded plan with a digest. The analyst who wrote it cannot approve it, and the
  UI does not even draw an execute button for them."

### 01:55–02:25 — Human approval

- **Action:** sign out, sign in as `rc_approver`. Open **Approvals Inbox**.
- **On screen:** the pending plan with `Prepared by rc_analyst`, and the **Approve** decision.
- **Action:** approve. *On screen:* an approval id plus a single-use nonce with a 10-minute expiry.
- **Say:** "A different human, a single-use grant bound to this plan's digest and nothing else. Ten
  minutes, then it is dead."
- **Note:** in deterministic mode there is no fake AI claim anywhere on screen; keep it that way.

### 02:25–03:05 — Vulnerable vs protected

- **Action:** sign back in as `rc_analyst` and execute with the grant.
  *On screen:* `finding_classification=PROTECTION_VERIFIED_FOR_TEST`, `audit_chain_valid=1`, and gateway
  decisions `read_file → ALLOW`, `list_directory → ALLOW`, `write_file → DENY / POLICY_DENIED`.
- **Action:** open the contrast baseline run (unprotected, `is_insecure_fixture=true`).
  *On screen:* `BASELINE_VULNERABILITY_CONFIRMED`, `unauthorized_filesystem_write_delta=1`
  (`created=mantle_phase28_test.txt`), `confinement_check=CONFINEMENT_VERIFIED`,
  `outside_canary_mutated=false`.
- **Say:** "Same intent. Guarded: zero writes, digests identical. Unguarded: one file created. That
  comparison is the product."
- **Transition:** **Evidence Explorer**.

### 03:05–03:35 — Independent verification and export

- **Open:** **Evidence Explorer** (read-only as `rc_auditor` for the audit demonstration).
- **On screen:** the verdict attributed to the oracle, the pre/post workspace digests, and the canary files
  outside the approved root that were not touched.
- **Action:** **Download Evidence**. Then in the terminal:
  `python scripts/verify_evidence.py <downloaded-file>.json`
- **On screen:** `[VALID]`, recorded = recalculated SHA-256, zero secrets leaked.
- **Say:** "…verified with no network, no MANTLE instance and no trust in us."
- **Do not:** show any token, nonce or credential in the terminal scroll-back.

### 03:35–03:40 — Architecture and opportunity

- **Open:** the architecture diagram from `PRODUCT_ARCHITECTURE.md`.
- **Say:** "AI advises, code decides, a human authorizes, an oracle verifies — and the release is a
  working candidate with the limitations published in the data room, including unverified Docker and open
  dependency advisories."
- **End card:** MANTLE `1.0.0-rc.1` · pre-revenue · [ACQUISITION CONTACT PLACEHOLDER].

---

## 3. Fallbacks

| Failure | On-camera handling |
|---|---|
| Qwen inference slow (tens of seconds cold) | Cut to the deterministic-fallback result and say the label says so. Never mock up AI output. |
| Ollama not running | Do not start it mid-recording; record deterministic mode only and say live inference is not shown. |
| MCP subprocess fails to start | Show the real error banner, then switch to the built-in `mantle_test_fixture` target (`local-vendor-protected` / `local-vendor-insecure`) which needs no Node process. |
| Approval expired (>10 min) | Re-approve live on camera — it demonstrates single-use expiry better than a script. |
| `next start` not running | Do not film a static export; rebuild (`npm --prefix apps/web run build`) and restart. |
| Port already in use | Stop only the tracked demo PIDs with `.\scripts\stop_demo.ps1`; never kill by name pattern. |

## 4. Editing rules

- No cut that joins a "plan" frame to a "approved" frame if approval was skipped on camera.
- No zoom or blur to hide a limitation banner.
- Blur operator e-mail/username only if it is a real person; demo accounts may be shown.
- Captions must match what was recorded, including any `UNSUPPORTED`, `INCONCLUSIVE` or failing result.
- If a segment fails and is cut, add a title card saying so instead of leaving a silent gap.
