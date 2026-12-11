# MANTLE — Test Coverage Report

## Automated Test Inventory
1. **Frontend Unit & Component Integration Suites (`apps/web/__tests__/`)** — **7 test suites, 40 tests total**:
   - `__tests__/api-proxy.test.ts`: Next.js API route allowlist, path traversal rejection, header/cookie filtering, upstream timeout/error normalization.
   - `__tests__/mantle-ui.test.tsx`: Core dashboard workflows, run execution, error handling, history, evidence inspection, regression creation/rerun.
   - `__tests__/redesign-ui.test.tsx`: 47 doodle icons, Command Index overlay, 3D Neural Core, Agent Network, Operational Dial, Timeline, EvidenceViewer copy, `/404`, `/icons`.
   - `__tests__/researcher-ui.test.tsx`: Local Ollama researcher UI, MCP discovery, KB search, execution plan preview/approve/execute/export.
   - `__tests__/phase29-targets-assessments.test.tsx`: Target Registry validation/discovery and Scoped Assessment Projects workflow & consolidated reports.
   - `__tests__/phase210-enterprise.test.tsx`: Login view, Approvals Inbox, RBAC Admin & Audit gating, Read-only safeguards.
   - `__tests__/bugfixes-regression.test.tsx` *(added)*: 7 targeted regression tests for `copyTextSafely`, `downloadJsonFile`, `EvidenceViewer` copy fallback, `AbortError` handling, `ExecutionTimeline` reset, `RegressionLabView` modal attack sync, `CommandIndexOverlay` Enter focus guard, and `Home` bootstrap project auto-select stability.

2. **Backend Automated Test Suites (`apps/api/tests/`)** — **18 test files, 119 collected tests**:
   - Includes `test_phase210_enterprise.py::test_login_rate_limiter_preserves_ip_limits_across_user_reset` *(added)* verifying IP-level rate limits survive per-user resets and read-only checks do not allocate empty buckets.
   - Note on skipped tests: 3 optional live-Ollama tests (`test_optional_live_ollama_*`) skip cleanly when a live `qwen2.5:3b` Ollama daemon is absent.

## Static Analysis & Build Verification
- Frontend TypeScript: `tsc --noEmit` (0 errors)
- Frontend ESLint: `eslint . --ext .js,.jsx,.ts,.tsx` (0 errors, 0 warnings)
- Frontend Production Build: `next build` (compiled & generated `/`, `/404`, `/icons`, `/api/[...path]`)
- Backend Type Check: `python -m mypy apps\api` (0 issues across 127 source files)
