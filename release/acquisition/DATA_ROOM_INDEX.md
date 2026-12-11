# MANTLE — Acquisition Data Room Index

**Product:** MANTLE — Agentic AI & MCP Security Verification Platform
**Version:** `1.0.0-rc.1` · **Prepared:** 2026-12-03 · **Presentation package added:** 2026-12-04 (Phase 3.3)
**Release status:** `RELEASE_CANDIDATE_READY_WITH_LIMITATIONS` (Phase 3.1), Phase 3.2 documentation complete, Phase 3.3 buyer presentation complete

> This data room contains sanitised technical diligence material. It is **not** a legal opinion, an
> offer, or a representation of ownership. Access should be granted only under the controls in
> `BUYER_ACCESS_CHECKLIST.md`.

## 1. Documents

| # | Document | Purpose | Contains secrets? |
|---|---|---|---|
| 1 | `PRODUCT_OVERVIEW.md` | What MANTLE does, who it is for, stack, possible business models | No |
| 2 | `TECHNICAL_ARCHITECTURE.md` | Components, execution flow, security invariants, data model | No |
| 3 | `IP_ASSET_INVENTORY.md` | Asset-by-asset origin, status, transferability (copy of `docs/IP_ASSET_INVENTORY.md`) | No |
| 4 | `THIRD_PARTY_LICENSE_SUMMARY.md` | Dependency licences, notice obligations, unresolved licence questions | No |
| 5 | `RELEASE_VERIFICATION_SUMMARY.md` | Exactly which checks ran, passed, were skipped, or failed | No |
| 6 | `DEPLOYMENT_OVERVIEW.md` | Installation and deployment paths, including unverified Docker | No (variable names only) |
| 7 | `KNOWN_LIMITATIONS.md` | Authoritative limitations list for this release | No |
| 8 | `TRANSFER_SCOPE_TEMPLATE.md` | Draft included/excluded asset boundary | No |
| 9 | `BUYER_ACCESS_CHECKLIST.md` | Controls required before buyer access | No |
| 10 | `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md` | Questions for qualified counsel | No |

## 1a. Buyer presentation package (Phase 3.3)

| # | Asset | Purpose | Status |
|---|---|---|---|
| 11 | `BUYER_ONE_PAGER.md` | Two-minute buyer summary, capabilities vs. limitations | DOCUMENTED (markdown) |
| 12 | `MANTLE_ACQUISITION_DECK.md` | 10-slide acquisition presentation (markdown deck, no rendered slide file) | DOCUMENTED (markdown) |
| 13 | `PRODUCT_ARCHITECTURE.md` | Architecture presentation with Mermaid diagrams, advisory-vs-enforcement separation | DOCUMENTED (Mermaid syntax reviewed, not rendered by a renderer) |
| 14 | `DEMO_VIDEO_SCRIPT.md` | 3:40 recording plan with exact screens and fallbacks | DOCUMENTED — **no demo video exists** |
| 15 | `SCREENSHOT_CHECKLIST.md` | Required captures and hygiene rules | DOCUMENTED — **0 of 14 captures exist** |
| 16 | `BUYER_TECHNICAL_FACTSHEET.md` | Dependencies, compatibility matrix, enforcement approach, limitations | DOCUMENTED (markdown) |
| 17 | `ACQUISITION_OPTIONS.md` | Three deal-structure options, none selected | DOCUMENTED (markdown) |
| 18 | `BUYER_FAQ.md` | Honest answers, including no customers and no revenue | DOCUMENTED (markdown) |
| 19 | `preview/index.html` + `preview/styles.css` | Static buyer preview website (local only) | DOCUMENTED — **not published** |
| 20 | `BUYER_OUTREACH_DRAFTS.md` | Five unsent outreach drafts | DOCUMENTED — **nothing sent** |

Visual assets: `preview/` contains no image file and `apps/web/public/` is empty; the preview page
shows four labelled "capture pending" frames rather than fabricated product screenshots.

## 2. Primary repository references

| Area | Path |
|---|---|
| Product description | `README.md` |
| Architecture narrative | `docs/ARCHITECTURE.md` |
| Enterprise deployment | `docs/ENTERPRISE_DEPLOYMENT.md` |
| Demo runbook | `docs/DEMO_RUNBOOK.md` |
| Release checklist | `docs/RELEASE_CHECKLIST.md` |
| Phase 3.1 readiness report | `docs/RELEASE_READINESS_PHASE3.1.md` |
| Third-party component inventory | `docs/THIRD_PARTY_COMPONENTS.md` |
| UI/UX design system | `docs/UI_UX_DESIGN_SYSTEM.md` |
| Release manifest | `release/RELEASE_MANIFEST.json` |
| Source distribution manifest | `release/SOURCE_DISTRIBUTION_MANIFEST.json` |
| MCP target registry | `config/mcp_targets.toml` |

## 3. What a buyer may verify independently

1. Extract the source package and confirm the file count and SHA-256 recorded in
   `release/SOURCE_DISTRIBUTION_MANIFEST.json`.
2. Run `python -m compileall -q apps scripts`, `mypy`, `pytest`, `npm ci`, `typecheck`, `lint`,
   `jest`, and `next build` as documented.
3. Validate the MCP target manifest with `python scripts/mantle_targets.py validate`.
4. Verify a retained evidence bundle offline with `python scripts/verify_evidence.py <file>`.
5. Inspect `deploy/compose.yaml` and Dockerfiles (execution requires a Docker host; not verified here).

## 4. What is deliberately absent

- Real secret values, `.env.production`, session tokens, CSRF secrets, HMAC keys, approval nonces.
- SQLite databases and demo runtime state.
- Personal accounts, e-mail, registry credentials.
- Third-party code (fetched from registries under upstream licences).
- Any legal agreement, ownership assignment, or trademark documentation.

## 5. Document status legend

| Status | Meaning |
|---|---|
| VERIFIED | Observed by an executed command in Phase 3.1 or 3.2 |
| DOCUMENTED | Described from repository content, not independently executed |
| NOT VERIFIED | Explicitly not executed in the available environment |
| OWNER_CONFIRMATION_REQUIRED | Requires seller/owner evidence before reliance |

## 6. Change control

Phase 3.2 created this data room. Phase 3.3 added the buyer presentation package (§1a) and no release
binary, dependency pin, product feature, agent, attack template or application design change. No listing was
published, no outreach was sent, and the preview website is not deployed.

Any later edits should be recorded with date, author, and reason; do not silently revise verification
claims. Presentation assets may not introduce a claim that §1–§5 do not support: if a deck or page and the
release manifests disagree, the manifest wins and the claim is marked as requiring review.
