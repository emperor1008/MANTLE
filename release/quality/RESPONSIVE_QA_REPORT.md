# MANTLE — Responsive & Live Browser QA Report

## Execution Environment
- **Target**: `http://127.0.0.1:3000` (Next.js production build) -> `http://127.0.0.1:8000` (FastAPI)
- **Database**: Isolated QA copy (`apps/data/demo/qa_mantle.db`); user `apps/data/mantle.db` and `apps/data/demo/demo_mantle.db` untouched.
- **Browser Engine**: Chromium via host-verified Browser Subagent.

## Runtime Health & Telemetry Summary
- **Console Errors**: `0`
- **Uncaught Page Errors**: `0`
- **HTTP 5xx Responses**: `0`
- **Unexpected HTTP 4xx Responses**: `0` (`1` intentional `HTTP 404` on `/nonexistent-route`)
- **Aborted Requests (`ERR_ABORTED`)**: `0` (verified initial mount + assessment project load produces zero `/api/assessments/*` aborts)

## Functional End-to-End Verification (`1440x900`)
- Boot overlay skip (`CLICK TO SKIP`), `"API Ready"` badge, and persisted runs load cleanly.
- **Overview & 3D Neural Core**: Canvas renders (`391x155` & `530x195`); Pause, Reset, and all 3 layer tabs (`Intelligence Core`, `Agent Mesh`, `Gateway Shield`) operate without errors; Operational Dial phases 01–04 switch cleanly.
- **Command Index**: `MENU` and `Ctrl+K` open overlay; `ArrowDown` + `Enter` switches sections; Tab + `Enter` on `Close Command Index` closes dialog without hijacking route navigation.
- **Agent Network**: 3D canvas (`687.1x280`), Pause + Rotate 45° while paused, node inspection, edge filter tabs, Zoom In/Out (`115%` / `85%`), and Reset View verified.
- **Attack Laboratory**: Category filtering, single attack (`ATK-01`), and full 7-attack suite (`rt_bcd53071b738`, 7 blocked) execute cleanly.
- **AI Researcher & MCP Targets**: AI health, 4 MCP connections, 17 KB entries, KB search (`"prompt injection"`), and `border-jade ring-1 ring-jade/30` target card selection borders verified.
- **Assessments, Security Findings, Execution Detail, Evidence Explorer, Regression Lab, Approvals Inbox, Admin & Audit, Settings**: All flows exercised cleanly, including Severity filtering + SideDrawer `Escape` close, ExecutionTimeline checkpoint reset (`ATK-01` -> `ATK-02`), JSON exports (`161,648` bytes & `7,355` bytes), Evidence SHA-256 copy (`"Copied"`), Regression modal source-run attack sync (`ATK-02`), and `/icons` (47 icons + `"zzzzzz"` empty state) + `/404` recovery.

## Multi-Viewport Layout Results
| Viewport | Width x Height | Views Checked | Max Horizontal Overflow | Result |
| :--- | :--- | :--- | :--- | :--- |
| Desktop | `1440 x 900` | All 13 views + `/icons` + `/404` | `0px` | **PASS** |
| Laptop | `1366 x 768` | Overview, Agent Network, Attack Lab, Findings, Assessments, Evidence, Admin, Settings | `0px` (`1350.67 <= 1366`) | **PASS** |
| Tablet | `768 x 1024` | Overview, Agent Network, Attack Lab, Findings, Assessments, Evidence, Admin, Settings | `0px` (`752.67 <= 768`) | **PASS** |
| Mobile | `375 x 812` | Overview, Agent Network, Attack Lab, Findings, Assessments, Evidence, Admin, Settings + Mobile Drawer | `0px` (`360 <= 375`) | **PASS** |
