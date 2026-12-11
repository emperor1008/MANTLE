# MANTLE — Buyer Access Checklist

**Purpose:** controls to apply before, during, and after granting acquisition diligence access.
**Version:** `1.0.0-rc.1` · **Date:** 2026-12-03

> Never send the source to an unverified buyer. Access is a series of gates, not a single decision.

## 1. Before any disclosure

- [ ] Verify buyer identity: legal entity name, registration number, jurisdiction, website, and the
      individual requesting access (corporate e-mail domain, not a free mailbox).
- [ ] Confirm the requester's authority to conduct diligence (role, mandate).
- [ ] Screen against sanctions/denied-party lists where applicable to your jurisdiction.
- [ ] Execute a mutual NDA covering source code, architecture, security controls, and limitations.
- [ ] Record the access decision, date, approver, and scope in a diligence log.

## 2. Stage 1 — sanitised documentation only (default first step)

- [ ] Share only `release/acquisition/` documents and public-facing `README.md`.
- [ ] Confirm no secret values, credentials, database exports, or personal data are present.
- [ ] Confirm no machine-specific paths or usernames appear (Phase 3.2 neutralised the one embedded
      personal path in a test fixture).
- [ ] Confirm no customer data exists in demo material (demo DBs are excluded by default).
- [ ] Provide the verification summary with its explicit NOT VERIFIED and FAILED items intact — do
      not present a partial pass as a clean bill of health.

## 3. Stage 2 — controlled source access

- [ ] Grant read-only, time-boxed access (private repository invite or a delivered archive).
- [ ] Record the exact delivery artifact and its SHA-256; the Phase 3.2 local package is
      `mantle-1.0.0-rc.1-source.tar.gz` (`sha256:b062680aaea075b638edf77c01911fd620c122d0e29e962f55655004aec77a07`,
      554,058 bytes, 223 files).
- [ ] Deliver only from the vetted artifact: no `.env`, no `.db`, no logs, no `node_modules`, no
      `.next`, no caches, no evidence exports containing session data.
- [ ] Keep `deploy/.env.production` and all real secrets with the seller; rotate any secret the buyer
      may have seen during a demo.
- [ ] Watermark or label documents with buyer name and date; track distribution.
- [ ] Revoke access at the end of the agreed window, or immediately on termination.
- [ ] Require deletion/return confirmation of source copies after diligence ends.

## 4. Stage 3 — technical sessions and demos

- [ ] Run demonstrations against disposable data only, never a seller production instance.
- [ ] Use a dedicated demo operator account; avoid revealing real usernames or passwords on screen.
- [ ] Ensure no live session tokens, approval nonces, or CSRF secrets appear in screen shares,
      recordings, or exported bundles.
- [ ] State limitations live: Docker unverified, Python pins not reproducible on 3.14, npm advisories
      open, no outbound licence, third-party notice gap.

## 5. Stage 4 — commercial and legal gates

- [ ] Use written transfer terms based on `TRANSFER_SCOPE_TEMPLATE.md`, drafted by counsel.
- [ ] Confirm payment or escrow conditions **before** transferring source or rights.
- [ ] Confirm which assets are excluded (accounts, domains, brand, third-party licences).
- [ ] Obtain seller representations with supporting evidence for ownership/assignment.
- [ ] Have counsel complete `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md` before signature.
- [ ] Do not transfer ownership, file registrations, or hand over accounts until the agreement is
      executed and funds/escrow conditions are satisfied.

## 6. Continuous secret hygiene

- [ ] Re-run the secret scan on the exact artifact before each delivery (see Phase 3.2 scan set:
      private keys, AWS/GitHub/Slack/OpenAI-style tokens, secret assignments, personal paths).
- [ ] Re-scan documents for credentials in screenshots or pasted logs.
- [ ] Verify `.gitignore` still excludes `.env*`, `*.db`, `apps/data/demo/`, logs, caches.
- [ ] Confirm the repository has no remote configured and no push occurred (Phase 3.2: no remote set,
      no push, no publication).
- [ ] If any secret was exposed at any point, rotate it and record the rotation.

## 7. Red flags that stop the process

- Buyer refuses identity verification or NDA.
- Request for raw databases, production `.env` files, or live credentials.
- Request to publish the repository or push to a public remote.
- Pressure to skip written terms or escrow.
- Any indication of sanctions or denied-party match.

## 8. Record keeping

Log for each disclosure: date, recipient entity, individual, documents/artifacts, hash, NDA
reference, approver, access end date, and revocation confirmation.
