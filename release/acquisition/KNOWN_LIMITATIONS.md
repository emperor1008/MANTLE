# MANTLE — Known Limitations

**Version:** `1.0.0-rc.1` · **Document date:** 2026-12-03
**Purpose:** consolidated, non-marketing statement of what is not verified, not implemented, or
constrained. Buyers should treat this as the authoritative limitations list for this release.

## 1. Docker deployment is NOT verified

`docker` and `docker compose` are not installed on the verification host (`docker: command not
found`). `deploy/compose.yaml`, `deploy/docker/Dockerfile.api`, and `deploy/docker/Dockerfile.web`
were reviewed statically only. Compose config validation, image builds, container startup, inter-
service networking, and container health were **not executed**. Do not represent MANTLE as
container-verified.

One compose defect was found and fixed in Phase 3.1: the web service passed `MANTLE_BACKEND_URL`,
which the BFF does not read, so a container would have proxied to itself and returned 502. It now
passes `MANTLE_API_URL=http://api:8000`. This fix is static; it has not been exercised in a container.

## 2. Python dependency pins do not resolve on Python 3.14

`pip install --dry-run -r requirements.txt` fails with `ResolutionImpossible`:

```
fastapi 0.110.0 depends on starlette<0.37.0 and >=0.36.3
mcp 2.3.0 depends on starlette>=0.48.0; python_version >= "3.14"
```

The verified environment is Python 3.14.6 with fastapi 0.141.1, starlette 1.6.0, httpx 0.28.1,
uvicorn 0.52.4 — newer than the pinned specs. Tests pass against that installed set, but a clean
install from `requirements.txt` cannot be reproduced on 3.14. On Python 3.11–3.13 the conditional
`mcp` constraint does not apply and resolution may succeed; **that path was not tested**.

The pins were deliberately **not** changed during Phase 3.2 (release-freeze rule: no dependency
upgrades without owner approval and regression re-verification). Recommended remediation: reconcile
`requirements.txt` to the verified versions, add a hash-pinned lock file, and re-run the full suite on
a clean Python 3.12 and 3.14 environment.

## 3. Frontend dependency advisories

`npm --prefix apps/web audit --json` reports **5 advisories (4 high, 1 critical)** at verification
time, including the Next.js 13.5.6 Server Actions SSRF advisory. MANTLE does not use Next.js Server
Actions and routes all browser traffic through an explicit allowlist BFF bound to loopback. Upgrades
were intentionally deferred to post-freeze maintenance; do not mutate pins inside the freeze.

## 4. No repository-level outbound licence

There is no `LICENSE` file in the repository. MANTLE's own source therefore has **no assigned
outbound licence**; all rights are unspecified until the owner chooses one with legal review. Do not
describe the code as MIT, Apache, proprietary, or "source available" without an owner decision.

## 5. Third-party notice gap

`@modelcontextprotocol/server-filesystem@2.4.1` declares `"license": "SEE LICENSE IN LICENSE"` but
the published npm tarball contains no `LICENSE` file. Upstream README states MIT. Distributions that
include the pinned package must carry the upstream MIT notice text; the missing file is a
notice-compliance gap to close before redistribution.

## 6. Scope constraints by design

- **Single organization, single tenant.** No tenant isolation, no multi-organization administration.
- **No public SaaS.** No registration, subscription, billing, or quota implementation.
- **SQLite only.** No PostgreSQL/MySQL adapter; no horizontal scaling or job queue.
- **Local AI only.** No cloud AI provider; Ollama is optional and never auto-downloaded.
- **Bounded MCP execution.** Only explicit allowlisted operations against pinned targets; no remote
  URLs, no unpinned servers, no runtime `npm install`, no shell/RCE probes.
- **No certification.** Passing deterministic red-team scenarios is not universal AI security
  certification or a substitute for independent assessment.
- **Host integrity assumed.** A compromised local root/administrator can read the database, secrets,
  and evidence; MANTLE does not defend against that.

## 7. Verification coverage limits

- Three backend tests are opt-in and require a live model: `test_ai_agents.py`,
  `test_ai_foundation.py`, `test_benchmark_and_mcp.py` (`MANTLE_RUN_LIVE_OLLAMA_TESTS=1`). They were
  skipped in this phase; live-model behavior is not claimed.
- The 14-step browser walkthrough was executed in Phase 3.1. It was **not repeated** in Phase 3.2,
  because the demo servers were stopped during cleanup and no functional UI change was made.
- The Step 9 clean-copy check verified source completeness, static checks, frontend installs
  (`npm ci`), tests, and production build. It could **not** verify a Python clean-environment install
  (§2).
- Evidence verification was executed against a retained Phase 3.1 bundle, not a newly generated one.

## 8. Upstream Windows filesystem limitation

The pinned filesystem MCP server documents that on Windows it cannot fully anchor a directory
replaced with a junction/symlink between validation and use. MANTLE adds SHA-256 workspace digests
and outside-root canary checks, which detect resulting changes, but the upstream check/use window
remains. Do not describe the Windows filesystem target as race-free.

## 9. Provenance and ownership documentation gaps

- No per-file authorship or contributor assignment records exist in the repository.
- AI-assisted development is documented only at phase level, not per file.
- No trademark, domain, or chain-of-title documents are present.
These are diligence blockers for a clean IP transfer until the owner supplies them. See
`docs/IP_ASSET_INVENTORY.md` and `docs/ACQUISITION_LEGAL_REVIEW_CHECKLIST.md`.

## 10. Operational gaps for production

- No SSO/OIDC integration (local accounts only).
- No automated TLS certificate management; a reverse proxy is assumed.
- No metrics/alerting integration shipped.
- Backup/restore scripts are PowerShell-based and verified on Windows only.
- Login rate limiting is in-process; it is not a distributed rate limiter.
