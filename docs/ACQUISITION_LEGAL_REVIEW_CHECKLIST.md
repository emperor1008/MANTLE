# MANTLE — Acquisition Legal Review Checklist

**Version:** `1.0.0-rc.1` · **Prepared:** 2026-12-03
**For:** qualified legal counsel engaged by the owner

> This document is **not legal advice** and does not create a lawyer-client relationship. It is a
> question list for a lawyer to answer. Every item below is **UNANSWERED** unless the owner records a
> written answer with supporting evidence. No ownership, licence, or warranty is asserted here.

## A. Ownership of code contributions

| # | Question | Status |
|---|---|---|
| L-1 | Who authored each part of the codebase, and is there a written assignment from every contributor (employee, contractor, freelancer) to the selling entity? | UNANSWERED |
| L-1a | Were any contributors located in jurisdictions with different default authorship rules (e.g. moral rights that cannot be waived)? | UNANSWERED |
| L-1b | Do contractor agreements contain present-tense assignment language and waivers of moral rights? | UNANSWERED |
| L-1c | Is there any open-source code copied into the repository outside the declared dependencies (e.g. snippets from forums, Stack Overflow, generated scaffolds)? | UNANSWERED |

## B. AI-assisted development

| # | Question | Status |
|---|---|---|
| L-2 | Which AI coding tools/models were used, under which terms of service, and do those terms permit commercial use and assignment of outputs? | UNANSWERED |
| L-2a | Do any provider terms require attribution, restrict use, or retain rights in generated code? | UNANSWERED |
| L-2b | Is there evidence of human review and acceptance sufficient to support a claim of authorship in AI-assisted portions? | UNANSWERED |
| L-2c | Could any generated code reproduce third-party copyrighted material (training-data reproduction risk)? | UNANSWERED |

## C. Third-party licence obligations

| # | Question | Status |
|---|---|---|
| L-3 | Do the MIT/BSD/Apache-2.0 dependencies impose notice or attribution obligations on the intended distribution form (source-only vs binaries vs container images)? | UNANSWERED |
| L-3a | `@modelcontextprotocol/server-filesystem@2.4.1` ships no LICENSE file though metadata defers to one and upstream README says MIT. What notice must accompany a distribution that installs or bundles it? | UNANSWERED |
| L-3b | Does distributing built Docker images trigger Debian/PSF/MIT notice obligations for base-image contents? | UNANSWERED |
| L-3c | Are the Qwen2.5-3B weights (Apache-2.0 claimed upstream) redistributed? If so, what notices and use restrictions apply? | UNANSWERED |
| L-3d | Are any dependency licences incompatible with the intended outbound licence or commercial model? | UNANSWERED |
| L-3e | Does the absence of a repository-level LICENSE file create ambiguity for buyers or downstream users? | UNANSWERED |

## D. Trademark and brand

| # | Question | Status |
|---|---|---|
| L-4 | Is "MANTLE" used as a trademark, and has any search or registration been performed in relevant classes/jurisdictions? | UNANSWERED |
| L-4a | Is there a risk of conflict with existing "MANTLE" marks (software, security, or adjacent classes)? | UNANSWERED |
| L-4b | Is the shield emblem original, and does it avoid similarity to existing marks? | UNANSWERED |
| L-4c | Should brand rights be included in the transfer, licensed, or excluded? | UNANSWERED |

## E. Domain and account ownership

| # | Question | Status |
|---|---|---|
| L-5 | Are any domain names, DNS zones, e-mail accounts, or marketplace listings associated with MANTLE? (The repository references none.) | UNANSWERED |
| L-5a | If they exist, who owns them, and are they transferable without restriction? | UNANSWERED |
| L-5b | Are GitHub, npm, Docker Hub, or Ollama accounts involved, and can they be transferred under each provider's terms? | UNANSWERED |

## F. Copyright notices and licensing of the product

| # | Question | Status |
|---|---|---|
| L-6 | What outbound licence should MANTLE carry (proprietary, source-available, open source)? Who decides, and what notice text is required? | UNANSWERED |
| L-6a | Are copyright headers required in source files, and whose name should appear? | UNANSWERED |
| L-6b | Does any prior distribution (demo, competition submission, private share) create implied rights or licence estoppel? | UNANSWERED |

## G. Assignment and transaction structure

| # | Question | Status |
|---|---|---|
| L-7 | What assignment instrument transfers the software IP, brand (if included), documentation, and third-party contract benefits? | UNANSWERED |
| L-7a | Are there existing third-party restrictions (competition rules, grant terms, employment invention-assignment rules) affecting transfer? | UNANSWERED |
| L-7b | Is any escrow, holdback, or earn-out appropriate, and how is source delivery conditioned on payment? | UNANSWERED |
| L-7c | What transition support, if any, will the seller provide, and for how long? | UNANSWERED |

## H. Warranties, liability, and risk allocation

| # | Question | Status |
|---|---|---|
| L-8 | What representations and warranties can the seller honestly give (ownership, non-infringement, no malware, disclosed limitations)? | UNANSWERED |
| L-8a | How should known limitations (Docker unverified, dependency pins non-reproducible on 3.14, open npm advisories, no outbound licence) be disclosed to avoid misrepresentation? | UNANSWERED |
| L-8b | What liability caps, exclusions, and disclaimers are appropriate? | UNANSWERED |
| L-8c | Does the product's security purpose create heightened liability or regulatory exposure (e.g. dual-use, export control)? | UNANSWERED |

## I. Data protection and privacy

| # | Question | Status |
|---|---|---|
| L-9 | Do any retained databases, logs, or evidence bundles contain personal data (names, e-mail, IP addresses, credentials)? If so, what is the lawful basis and retention/deletion obligation? | UNANSWERED |
| L-9a | Must demo data be purged before transfer, and is deletion evidence required? | UNANSWERED |

## J. Tax and cross-border payment

| # | Question | Status |
|---|---|---|
| L-10 | How is the transaction taxed in the seller's and buyer's jurisdictions (software vs IP vs goodwill treatment)? | UNANSWERED |
| L-10a | Are withholding taxes, VAT/GST, or transfer-pricing rules applicable? | UNANSWERED |
| L-10b | What currency, payment mechanism, and documentary evidence are required? | UNANSWERED |
| L-10c | Are export-control or sanctions approvals required for the software or the buyer? | UNANSWERED |

## K. Completion checklist for counsel

- [ ] All L-items answered in writing with evidence references.
- [ ] Included/excluded asset schedule agreed (see `release/acquisition/TRANSFER_SCOPE_TEMPLATE.md`).
- [ ] Outbound licence decided and applied.
- [ ] Third-party notices assembled and verified.
- [ ] Assignment instrument drafted, reviewed, and executed.
- [ ] Payment/escrow conditions satisfied before delivery of source or rights.
- [ ] Post-closing obligations recorded (transition support, secret rotation, access revocation).
