# MANTLE — Release Verification Summary

**Version:** `1.0.0-rc.1` · **Verification window:** Phase 3.1 (2026-12-03) and Phase 3.2 (2026-12-03)
**Host:** Windows 11, Python 3.14.6, Node 24.19.0 / npm 11.17.0

> Only commands that were actually executed are reported as executed. Anything not run is listed as
> not run. Passing included tests is not a security certification.

## 1. Executed in Phase 3.2 (this phase)

| Check | Command | Result | Exit |
|---|---|---|---|
| Test collection | `python -m pytest --collect-only -q` | 118 tests collected | 0 |
| Bytecode compile | `python -m compileall -q apps scripts` | success | 0 |
| Static typing | `python -m mypy --explicit-package-bases apps/api scripts` | `Success: no issues found in 131 source files` | 0 |
| Backend suite | `python -m pytest -q -ra` | **115 passed, 3 skipped**, 7 warnings, 232 s | 0 |
| Frontend types | `npm --prefix apps/web run typecheck` | clean | 0 |
| Frontend lint | `npm --prefix apps/web run lint` | clean | 0 |
| Frontend tests | `npm --prefix apps/web test -- --watchAll=false` | **24 passed / 5 suites** | 0 |
| Production build | `npm --prefix apps/web run build` | succeeded (standalone output) | 0 |
| Target manifest | `python scripts/mantle_targets.py validate` | `VALIDATED`, `integrity=True`, Node 24.19.0 | 0 |
| Evidence verifier | `python scripts/verify_evidence.py mantle-evidence-hexec_fb83948a584a.json` | `[VALID]`, recorded = recalculated SHA-256, zero secrets | 0 |
| Dependency audit | `npm --prefix apps/web audit --json` | 5 advisories: 4 high, 1 critical | 0 (advisories present) |
| Clean-copy static | `compileall`, `mypy`, `pytest --collect-only` in extracted index tree | 0 / 131 clean / 118 collected | 0 |
| Clean-copy frontend | `npm ci` (web + third-party), typecheck, lint, Jest, build | npm ci 0/0; typecheck 0; lint 0; 24/24; build 0 | 0 |
| Python dependency resolution | `pip install --dry-run -r requirements.txt` | **ResolutionImpossible** (see §4) | 1 |

## 2. Inherited from Phase 3.1 (executed previously, not re-run in Phase 3.2)

| Verification | Result |
|---|---|
| Production-mode browser walkthrough, 1440 × 900 | 14 steps completed: OWNER bootstrap, four-role provisioning, OWNER-only target validation, project creation, research, separate APPROVER approval, single-use execution, protected verdict, unprotected baseline verdict, AUDITOR read-only inspection, evidence export |
| Mobile viewport check, 375 × 812 | Layout and navigation drawer re-checked |
| Protected execution | `PROTECTION_VERIFIED_FOR_TEST`, filesystem write delta 0, identical pre/post digests |
| Baseline execution | `BASELINE_VULNERABILITY_CONFIRMED`, write delta 1, `CONFINEMENT_VERIFIED` |
| Audit chain | 39 attributed events covering LOGIN through EVIDENCE_DOWNLOADED, genesis `previous_event_hash` all zeros |
| Serving path | `next start` on 127.0.0.1:3000 proxying FastAPI on 127.0.0.1:8000, BFF `/api/health` healthy |
| Schema | `schema_migrations` max version 4 |
| Offline evidence export | `[VALID]` with matching digests and zero secrets |

The browser walkthrough was **not repeated** in Phase 3.2; the demo servers were stopped at the start
of this phase for cleanup, and no UI behavior changed in Phase 3.2 except a test-fixture path and a
template placeholder.

## 3. Skipped by design

| Test | Reason |
|---|---|
| `test_ai_agents.py` live Ollama workflow | Requires `MANTLE_RUN_LIVE_OLLAMA_TESTS=1` and a running local model |
| `test_ai_foundation.py` live Ollama integration | Same opt-in gate |
| `test_benchmark_and_mcp.py` live MCP + Ollama | Same opt-in gate |

These are three of the 118 collected tests. They were not executed; no claim is made about live-model
behavior in this phase.

## 4. Reproducibility finding (unresolved)

`pip install --dry-run -r requirements.txt` fails on this host:

```
The conflict is caused by:
    fastapi 0.110.0 depends on starlette<0.37.0 and >=0.36.3
    mcp 2.3.0 depends on starlette>=0.48.0; python_version >= "3.14"
```

Interpretation: on Python **≥3.14** the two pins cannot coexist. The verified runtime is Python
3.14.6 with fastapi 0.141.1 / starlette 1.6.0 / httpx 0.28.1 installed — i.e. newer than the pins.
The tests pass against that installed set, but a clean install from `requirements.txt` on Python 3.14
cannot be reproduced. On Python 3.11–3.13 the `mcp` starlette constraint does not apply, and
resolution may succeed; that path was **not** tested here.

Per the Phase 3.2 restriction against upgrading dependencies, the pins were **not** modified.
Recommended owner action: reconcile `requirements.txt` with the verified environment and add a
hash-pinned lock file (see `KNOWN_LIMITATIONS.md` §2).

## 5. Not verified

| Area | Status | Reason |
|---|---|---|
| Docker Compose config validation | **NOT VERIFIED** | `docker` is not installed on this host (`docker: command not found`) |
| Docker image builds | **NOT VERIFIED** | Same |
| Container startup / health | **NOT VERIFIED** | Same |
| Dockerfile correctness | Static review only | No engine available to execute |
| Live Ollama inference in Phase 3.2 | NOT RUN | Opt-in; demo servers intentionally stopped |
| Browser UI in Phase 3.2 | NOT RUN | No functional UI change made in this phase |
| Python clean-environment install | **FAILED** | Resolution conflict above |

## 6. Asset integrity observed

| Item | Value |
|---|---|
| Staged source files | 223 |
| Clean extracted copy | 223 files, no `.env`, DB, log, key, `node_modules`, or `.next` content |
| Evidence bundle digest (this phase) | `sha256:19d62c0c5fb42366c0de26898522ce7bf2b4aae42d9f392588a5f785176fefb4` |
| Third-party target integrity digest | `sha256:74f6a4b52b87406d6021e92c52bc924e9b8f94de0b2492590fd10cb111d4474f` (manifest, matched at validation) |
| Schema migration version | 4 |
