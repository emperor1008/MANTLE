# MANTLE — Fix History

Chronological record of every repair cycle executed during the full-project bug-hunt and verification process.

## Cycle 1 — State Lifecycle, Auth Rate-Limiting, Canvas Rendering, Accessibility & UI Polish

### Changes Applied
1. **`apps/web/pages/index.tsx`**
   - Replaced `activeProjectDetail` dependency inside `loadTargetsAndProjects` with `hasAutoSelectedProjectRef` (`useRef(false)`), stopping unnecessary bootstrap tear-downs and request aborts (`BUG-001`).
   - Replaced inline blob download logic with shared `downloadJsonFile` (`BUG-006`).
   - Passed `sessionStatus?.user?.username ?? 'human-operator'` consistently in `handleApprovePlan` (`BUG-008`).

2. **`apps/api/auth/rate_limit.py`**
   - Fixed `LoginRateLimiter.reset_for_user` to clear only `_user_attempts[norm_user]` so authenticating as another user never resets IP throttling (`BUG-002`).
   - Switched `is_limited` to `.get()` lookups and pruned empty buckets to avoid allocating empty deques for arbitrary unknown usernames/IPs (`BUG-002`).

3. **`apps/web/lib/api.ts`**
   - Updated `requestJson` catch block to detect `AbortError` via `err.name === 'AbortError'` across realms/Error subclasses (`BUG-005`).

4. **`apps/web/lib/download.ts` (new shared helper) + `EvidenceViewer.tsx` + `ExecutionDetailView.tsx` + `AssessmentWorkspaceView.tsx`**
   - Consolidated 4 duplicated JSON blob download implementations into `downloadJsonFile` with 1000ms deferred `URL.revokeObjectURL` (`BUG-006`).
   - Added `copyTextSafely` with `navigator.clipboard.writeText` + `document.execCommand('copy')` fallback and accurate `"Copied"` / `"Copy unavailable"` state in `EvidenceViewer.tsx` (`BUG-006`).

5. **`apps/web/components/views/AssessmentWorkspaceView.tsx`, `TargetRegistryView.tsx`, `ResearcherView.tsx`**
   - Replaced non-existent Tailwind tokens (`border-emerald*`, `ring-emerald*`, `focus:border-emerald*`) and off-theme `focus:border-emerald-500` with `jade` theme classes (`BUG-003`).

6. **`apps/web/components/network/AgentNetworkGraph.tsx` & `apps/web/components/three/NeuralBrain3D.tsx`**
   - Added fallback rounded-rect path when `ctx.roundRect` is unavailable (`BUG-004`).
   - Sorted `projectedHitsRef` front-to-back (`z` ascending) so foreground nodes win click hits (`BUG-004`).
   - Added `ResizeObserver`, `window` resize redraws, hover hit detection (`AgentNetworkGraph`), `onPointerCancel` cleanup, and `redrawRef.current()` triggers for paused/reduced-motion Rotate 45°, Reset View, and drag interactions (`BUG-004`).

7. **`apps/web/components/layout/CommandIndexOverlay.tsx` & `AppShell.tsx`**
   - Focused `CommandIndexOverlay` dialog on open and prevented global `Enter` listener from hijacking focused interactive buttons/links (`BUG-007`).
   - Added `invisible ... lg:visible` on closed mobile `<aside>` so hidden off-screen navigation buttons are excluded from mobile tab order (`BUG-007`).

8. **`apps/web/components/redteam/ExecutionTimeline.tsx`, `ExecutionDetailView.tsx`, `RegressionLabView.tsx`, `pages/icons.tsx`**
   - Synced `ExecutionTimeline` expansion state on execution switch (`key={activeResult.execution.execution_id}` + `useEffect`) (`BUG-008`).
   - Synced `attackId` and `expectedVerdict` to `sourceRunId`'s first attack summary inside `RegressionLabView.openCreator()` (`BUG-008`).
   - Added empty-state banner when icon filter returns 0 matches in `pages/icons.tsx` (`BUG-008`).

### Regression Tests Added
- `apps/api/tests/test_phase210_enterprise.py::test_login_rate_limiter_preserves_ip_limits_across_user_reset`
- `apps/web/__tests__/bugfixes-regression.test.tsx` (7 new regression tests across download/clipboard, EvidenceViewer failure state, AbortError classification, ExecutionTimeline reset, RegressionLabView modal sync, CommandIndexOverlay Enter focus safety, and Home project auto-select bootstrap stability).
