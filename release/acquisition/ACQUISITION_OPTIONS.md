# MANTLE — Acquisition Scope & Transaction Options

**Version:** `1.0.0-rc.1` · Document date 2026-12-04 · Status: **options only, no deal selected**

> Nothing in this document is an offer, a licence grant, or a transfer of ownership. No price is quoted.
> **The owner must approve every term**, and qualified counsel must draft the agreement. Third-party
> components are never included as MANTLE-owned assets.

## 0. Asset inventory used by all three options

| Asset | Can be included | Default position |
|---|---|---|
| MANTLE application source (223-file distribution, `sha256:b062680a…`) | Yes | Included subject to ownership confirmation |
| Documentation set (`README.md`, `docs/`, `release/acquisition/`) | Yes | Included |
| Test suites and verification harness (`apps/api/tests/`, `apps/web/__tests__/`, `scripts/verify_evidence.py`, `scripts/preflight.ps1`) | Yes | Included |
| Release metadata (`release/RELEASE_MANIFEST.json`, `SOURCE_DISTRIBUTION_MANIFEST.json`) | Yes | Included |
| "MANTLE" name and wordmark | **Conditional** | `OWNER_CONFIRMATION_REQUIRED` — no trademark document exists |
| Third-party components (MCP SDK, filesystem server, Python/Node libraries, base images, Qwen weights) | **No** | Retained under their own licences; recipient fetches or complies separately |
| Databases, demo runtime state, evidence exports, logs | **No** | `EXCLUDED_FROM_TRANSFER` |
| Real secrets, `.env.production`, session/HMAC keys | **No** | Retained and rotated by the seller |
| Personal accounts, e-mail, registries, domains | **No** | Not referenced anywhere in the repository |
| Host-specific paths and usernames | **No** | Neutralised in Phase 3.2; nothing to transfer |
| Per-file authorship / chain of title | **Conditional** | `OWNER_CONFIRMATION_REQUIRED` before any assignment |

---

## Option A — Exclusive product acquisition (asset purchase with IP assignment)

**Shape.** Buyer acquires the agreed software assets and IP rights by written assignment; seller retains no
right to exploit the delivered source commercially.

| Aspect | Term to negotiate |
|---|---|
| Assets potentially included | Application source, documentation, test suites, release metadata, "MANTLE" name *if* the trademark position is clarified |
| Assets normally excluded | Third-party components, runtime data and evidence exports, secrets, personal accounts, domains |
| Ownership verification | Owner representations per file class; AI-assisted contribution provenance; trademark search and registration status |
| Third-party licensing | Buyer accepts dependencies under upstream licences; seller ships the upstream MIT notice for the pinned filesystem package; no sublicensing of third-party code |
| Transition support | Optional, separately priced: N hours of architecture walkthrough and test-harness onboarding |
| Payment & escrow | Milestone-based: diligence access → signature → source delivery → verification window → release of escrow |
| Legal review | Full assignment agreement, IP reps and warranties, schedule of excluded assets, third-party licence schedule |
| Residual rights | Seller must confirm whether it retains any right to reuse components of the code |

**Risk to flag:** without per-file assignment evidence, an exclusive assignment may not be clean. This is the
largest diligence blocker in the repository today.

---

## Option B — Non-exclusive licence

**Shape.** Owner retains ownership; buyer receives defined, time- or scope-limited usage rights (for example,
internal enterprise use, or use as tooling inside a services business).

| Aspect | Term to negotiate |
|---|---|
| Assets potentially included | Source access under licence, documentation, right to modify for internal use |
| Assets normally excluded | Redistribution rights, sublicensing, resale, use of the "MANTLE" name as a product brand |
| Ownership verification | Owner confirms it holds title; buyer accepts the residual ownership position |
| Third-party licensing | Buyer complies with all upstream licences; no relicensing of third-party code |
| Transition support | Included support/update entitlement for a defined period (to be negotiated) |
| Payment & escrow | Licence fee plus support fee; escrow only if source-continuity protection is required |
| Legal review | Licence agreement, scope schedule, audit/verification rights, termination and wind-down |
| Residual rights | Owner retains all rights not expressly licensed |

**Reality check:** today MANTLE's own source carries **no outbound licence at all** (no `LICENSE` file), so
even the seller's right to grant a licence depends on an owner decision and counsel review.

---

## Option C — Asset purchase with limited transition support

**Shape.** Buyer acquires the agreed source and documentation, plus a negotiated transition period (for
example, 30–90 days of engineer availability, architecture handover sessions and defect triage).

| Aspect | Term to negotiate |
|---|---|
| Assets potentially included | Source, documentation, tests, release metadata, transition engineering time |
| Assets normally excluded | Third-party components, runtime data, secrets, personal accounts, brand unless assigned |
| Ownership verification | Same as Option A, plus confirmation of who may answer buyer questions post-close |
| Third-party licensing | Unchanged from Option A; buyer owns the compliance obligations after close |
| Transition support | The defining feature: named hours, response expectations, scope limits (no new features) |
| Payment & escrow | Holdback tied to transition milestones and a working-build acceptance test by the buyer |
| Legal review | Assignment agreement + transition services schedule + limitation-of-liability terms |
| Residual rights | Seller must not reuse transferred code in a competing product during the transition period |

**Honest constraint:** transition support cannot include Docker verification, dependency reconciliation or
security-architecture changes unless separately agreed — those are unresolved items, not hidden work.

---

## 4. Pre-signature conditions for every option

- [ ] Owner approves the transfer scope in writing (`TRANSFER_SCOPE_TEMPLATE.md`).
- [ ] Per-file authorship and AI-assisted contribution chain of title supplied.
- [ ] "MANTLE" trademark position confirmed (registered / unregistered / to be excluded).
- [ ] Decision on an outbound licence for MANTLE's own source, with counsel review.
- [ ] Third-party licence schedule and the upstream MIT notice text agreed.
- [ ] Guarantees and limitations-of-liability wording agreed (no warranty that the software is
      certification-grade or production-proven).
- [ ] Payment/escrow milestones and acceptance criteria agreed.
- [ ] Buyer due-diligence access run under `BUYER_ACCESS_CHECKLIST.md`.

## 5. Explicitly not decided here

No option is recommended, no price or valuation is stated, no exclusivity is promised, no outbound licence is
assigned, and no legal guarantee is made. Where this document and the repository disagree, the repository
wins pending review.
