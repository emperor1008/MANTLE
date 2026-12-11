# MANTLE — Buyer Outreach Drafts

**Version:** `1.0.0-rc.1` · Drafted 2026-12-04 · **Status: drafts only. Nothing has been sent.**

> Rules for using these drafts:
> - **Do not send from a shared or personal mailbox without the owner's approval**; use a monitored
>   business address and log every send in the diligence record.
> - Never state or imply a price, valuation, existing offer, buyer interest, investor relationship,
>   customer, revenue, or team size. No such fact exists in the repository.
> - Attach or link only the materials in `DATA_ROOM_INDEX.md` §1; nothing else before an NDA.
> - Governance and security claims are not made in outreach; point to the limitations document instead.
> - Follow `BUYER_ACCESS_CHECKLIST.md` before any reply that includes source access.

**Sender identity:** [ACQUISITION CONTACT PLACEHOLDER — owner to supply name, role, e-mail]
**Reply handling:** [PLACEHOLDER — named person responsible for replies, response-time expectation]

---

## 1. Short message to an AI startup founder

**Subject:** Runtime verification for agent tool boundaries — looking for the right owner

> Hi [Name],
>
> I'm [Name], and I'm handling an acquisition conversation for MANTLE, a self-hosted release candidate that
> tests whether AI agents and MCP tool servers are actually constrained at runtime.
>
> The short version: it separates advisory AI from deterministic enforcement. A `ToolGateway`/`PolicyEngine`
> decides every tool call in code, a *different* human mints a single-use approval bound to an immutable plan
> digest, and host-side oracles verify from observed state — ledger, report store, filesystem digests, and
> canaries outside the sandbox — whether anything actually changed. The same bounded plan also runs against an
> explicitly unguarded baseline so the result is comparative rather than a claim.
>
> It's a tested release candidate (`1.0.0-rc.1`): 115 backend tests passing, 24 frontend tests passing, a
> 14-step browser walkthrough, and an offline-verifiable evidence bundle. It's also honestly incomplete — it's
> single-tenant, has no customers, no revenue, unverified Docker deployment, and an unresolved Python dependency
> pin conflict. All of that is written down in the data room rather than buried.
>
> If agent runtime security is on your roadmap, would a 20-minute technical call be useful? I can share a
> two-page summary and the limitations list first, and the fuller technical material under NDA.
>
> [Name] · [role] · [contact]

---

## 2. Message to an AI cybersecurity company

**Subject:** Deterministic agent authorization + approval + independent verification — acquisition discussion

> Hi [Name],
>
> I'm representing MANTLE (`1.0.0-rc.1`), a self-hosted platform for testing AI agents and MCP tool servers,
> and I'm speaking with a small number of security vendors about a possible acquisition.
>
> What may be relevant to you: MANTLE doesn't rely on prompt filtering or LLM judges for enforcement. It
> brokers every tool call through a deterministic gateway and policy engine with capability-scoped tokens, requires
> a separated human approval bound to a plan digest, and verifies real effects with independent oracles
> (payment ledger, report store, filesystem SHA-256 digests, outside-root canaries). The AI layer is strictly
> advisory and cannot mint capabilities. Output is a hash-chained audit trail plus an evidence bundle that
> verifies offline.
>
> Demonstrated scenarios in the released candidate include an unauthorized mock payment and an unauthorized
> vendor report creation, each blocked on the protected path and recorded on a labelled unprotected baseline.
>
> For transparency: no customers, no revenue, single-tenant, Docker deployment not yet verified, and 5 frontend
> dependency advisories open at verification time. The public summary and limitations list are available
> immediately; the deeper technical pack follows an NDA.
>
> Would you be open to a short technical conversation, or to pointing me to the right person on your team?
>
> [Name] · [role] · [contact]

---

## 3. Message to an enterprise software buyer

**Subject:** Self-hosted AI agent security verification — diligence summary available

> Hi [Name],
>
> I'm [Name], coordinating an acquisition process for MANTLE, a self-hosted enterprise application for
> evaluating AI agents and MCP tool servers before internal rollout.
>
> For an enterprise buyer, the practical shape is: a role-gated console (four roles —
> OWNER / SECURITY_ANALYST / APPROVER / AUDITOR), an administrator-managed target registry, scoped assessment
> projects, an approval inbox with separation of duties, and exportable evidence bundles that a third party can
> verify offline without access to your instance. It runs entirely on your own infrastructure — no cloud AI
> provider, and the deterministic analysis mode needs no model at all.
>
> It is delivered as a release candidate, not a finished enterprise product: single-organization and
> single-tenant, no SSO/OIDC integration, no shipped metrics or alerting, and container deployment not yet
> verified. The current verification record and the limitations list are included so your team can assess the gap
> honestly.
>
> If this is relevant to your AI governance or application security roadmap, would a 30-minute briefing be
> useful? I can send the one-page summary and limitations list without an NDA; architecture material follows one.
>
> [Name] · [role] · [contact]

---

## 4. Marketplace listing introduction *(draft for a private/controlled listing, not published)*

> **MANTLE — AI Agent Security Testing & Verification Platform (v1.0.0-rc.1)**
>
> Self-hosted platform that tests whether AI agents and MCP tool servers are actually constrained at runtime.
> Combines deterministic tool authorization, single-use human approvals separated from the plan's creator, and
> independent host-side verification of real side effects instead of relying on what a model claims.
>
> **What it includes:** FastAPI + Next.js source (~223 files in the distribution manifest), deterministic
> security core (ToolGateway, PolicyEngine, capability tokens), MCP stdio discovery and a pinned
> `@modelcontextprotocol/server-filesystem@2.4.1` target, local-AI researcher with a deterministic fallback,
> four-role RBAC, hash-chained audit and offline-verifiable evidence export, assessment projects and coverage
> reporting, plus a Python backend and TypeScript frontend test suite.
>
> **Verified:** 115 backend tests passing (3 opt-in live-model tests skipped), 24 frontend tests, 14-step
> production-mode browser walkthrough, target manifest validated, evidence bundle verified offline.
>
> **Not included / not verified:** no customers, no revenue; no trademark or per-file assignment
> documentation; single-tenant only; Docker deployment unverified; `requirements.txt` does not resolve on
> Python 3.14; 5 open frontend advisories; no outbound licence assigned; third-party components retain their
> own licences.
>
> **Status:** pre-revenue software project offered for acquisition discussion. No price, exclusivity or
> ownership transfer is offered by this listing text. Contact: [PLACEHOLDER].
>
> *Draft only — not published to any marketplace.*

---

## 5. Follow-up after a buyer expresses interest

**Subject:** Re: MANTLE — next steps and what I can send

> Hi [Name],
>
> Thanks for the interest. Three concrete next steps, so nothing stalls:
>
> 1. **Scoping call (30 min).** Your technical lead and mine walk through the protected-vs-baseline
>    demonstration and the limitations list. No NDA needed for that.
> 2. **NDA, then Stage 2 material.** After a mutual NDA I can share the architecture presentation, the
>    technical fact sheet and the source distribution manifest — including the exact archive digest so your team
>    can confirm what it received.
> 3. **Read-only source access, time-boxed.** If it's still a fit, we agree a window and deliver only from the
>    vetted artifact (no databases, no secrets, no logs), with a named reviewer on your side.
>
> To keep expectations calibrated: this is a pre-revenue release candidate. There are no customers to reference,
> no revenue to diligence, and no audited financials; the value under discussion is the technology, the
> verification approach and the documentation. Deal structure options (exclusive acquisition, licence, or
> purchase with transition support) are outlined in the data room, and all of them need the owner's approval
> and counsel review before signature.
>
> If it helps, tell me which of the three matters most to you — the deterministic enforcement core, the
> approval model, or the independent verification and evidence chain — and I'll tailor the technical pack.
>
> [Name] · [role] · [contact]

---

## 6. Before sending — self-check

- [ ] No price, valuation, or "we have other offers" language.
- [ ] No claim of customers, revenue, pilots, investors, funding or team size.
- [ ] No claim of production readiness, Docker verification, or universal MCP compatibility.
- [ ] Limitations stated in the same message that states the capability.
- [ ] Recipient identity verified and logged per `BUYER_ACCESS_CHECKLIST.md`.
- [ ] Attachments limited to the data-room documents, and no secret or database is attached.
- [ ] Owner has approved the send, the sender address, and the named reply handler.
