# MANTLE — Transfer Scope Template (DRAFT)

**Status:** DRAFT — not an agreement, not an offer, not legal advice.
**Version:** `1.0.0-rc.1` · **Draft date:** 2026-12-03

> Fill every `[…]` placeholder before use. This template describes the *technical* boundary of a
> possible transfer. It does not grant rights, assign ownership, or state warranties. A qualified
> lawyer must convert it into a binding agreement.

## 1. Parties

| Field | Value |
|---|---|
| Seller / transferor | `[LEGAL ENTITY NAME]`, `[REGISTRATION NUMBER]`, `[ADDRESS]` |
| Buyer / transferee | `[LEGAL ENTITY NAME]`, `[REGISTRATION NUMBER]`, `[ADDRESS]` |
| Effective date | `[DATE]` |
| Governing law | `[JURISDICTION — TO BE DECIDED BY COUNSEL]` |

## 2. Included assets (subject to ownership verification)

| # | Asset | Reference | Condition |
|---|---|---|---|
| 1 | MANTLE source code, backend | `apps/api/` | Ownership/assignment confirmed |
| 2 | MANTLE source code, frontend | `apps/web/` | Ownership/assignment confirmed |
| 3 | Operational and release scripts | `scripts/` | Ownership confirmed |
| 4 | Deployment configuration (source form) | `deploy/` | Ownership confirmed; base images excluded |
| 5 | MCP target registry configuration | `config/mcp_targets.toml` | Contains no secrets |
| 6 | Product and technical documentation | `README.md`, `docs/` | Ownership confirmed |
| 7 | Release metadata | `release/RELEASE_MANIFEST.json` | Ownership confirmed |
| 8 | Test suites and fixtures | `apps/api/tests/`, `apps/web/__tests__/` | Fixtures contain no real credentials |
| 9 | Acquisition data room | `release/acquisition/` | Sanitised; no secrets |
| 10 | Third-party target manifest and lockfile | `tools/third_party/mcp_filesystem/package*.json` | Third-party terms still apply |
| 11 | Brand name and visual identity | "MANTLE" wordmark, `ShieldEmblem.tsx`, design system | **Only if trademark/ownership confirmed by seller** |
| 12 | Local source package (optional) | `mantle-1.0.0-rc.1-source.tar.gz` | Hash recorded; excludes runtime data |

## 3. Excluded assets (default)

| # | Excluded | Reason |
|---|---|---|
| 1 | `deploy/.env.production` and any real secret file | Live credentials; seller retains and should rotate |
| 2 | All SQLite databases (`apps/data/**/*.db`, WAL/SHM) | Runtime state; may contain personal or test data |
| 3 | `apps/data/demo/` contents (logs, PID files, `external_mcp/`, generated DBs) | Disposable demo state |
| 4 | Evidence exports and audit bundles containing session data | Contain operational records and tokens |
| 5 | `node_modules/`, `.next/`, virtual environments, caches | Rebuildable; licensing belongs to upstream |
| 6 | Personal accounts: e-mail, GitHub, npm, Docker Hub, Ollama, cloud accounts | Not project property |
| 7 | API keys, session tokens, CSRF secrets, HMAC keys, approval nonces | Never transferred |
| 8 | Domain names, DNS zones, marketplace listings | None referenced in repository; seller retains unless separately agreed |
| 9 | Third-party code MANTLE does not own | Governed by upstream licences |
| 10 | Any asset whose ownership is not confirmed | Must be resolved before inclusion |

## 4. Conditions precedent

1. Written confirmation of authorship/assignment for all included source files.
2. Resolution of AI-assisted contribution provenance and applicable provider terms.
3. Confirmation of trademark status for "MANTLE" (or explicit exclusion of brand rights).
4. Completion of legal review per `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md`.
5. Secret-scan and personal-data-scan of the exact delivery artifact.
6. Payment or escrow conditions satisfied per the executed agreement.
7. Buyer identity verified and NDA executed before source access.

## 5. Delivery mechanics (proposed)

| Item | Proposal |
|---|---|
| Form | Source archive or read-only repository access, per agreement |
| Integrity | SHA-256 of delivery artifact recorded in the transfer schedule |
| Access window | Time-boxed; access revoked on completion or termination |
| Verification | Buyer may run the documented checks in `release/acquisition/RELEASE_VERIFICATION_SUMMARY.md` |
| Support | `[TBD — days of transition support, if any]` |
| Warranties | `[TBD — to be drafted by counsel; none are given by this document]` |
| Liability | `[TBD — to be drafted by counsel]` |

## 6. Representations the seller should be prepared to support (with evidence)

- Seller has authority to transfer the included assets.
- Included source was not copied from a third party except as identified in
  `docs/THIRD_PARTY_COMPONENTS.md`.
- No secrets or personal data are included in the delivery artifact.
- Known limitations in `KNOWN_LIMITATIONS.md` are disclosed completely and accurately.

## 7. Explicitly not included / not promised

- Any guarantee of security certification, fitness for a particular purpose, or absence of defects.
- Any customer contracts, pipeline, revenue, or user base (none exist in the repository).
- Any obligation to provide ongoing maintenance unless separately agreed.
- Any transfer of third-party accounts or licences that cannot legally be assigned.

## 8. Signature block (draft)

| Party | Name | Title | Signature | Date |
|---|---|---|---|---|
| Seller | `[…]` | `[…]` | `[…]` | `[…]` |
| Buyer | `[…]` | `[…]` | `[…]` | `[…]` |
