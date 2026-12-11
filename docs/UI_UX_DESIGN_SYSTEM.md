# MANTLE — Permanent UI/UX Design System

**Status:** Binding visual and interaction specification  
**Design Direction:** **Premium Emerald Intelligence with selective 3D depth**

---

## 1. Visual Identity & Color Tokens

MANTLE must feel like a calm, authoritative, high-precision security verification workbench—never a generic AI chatbot, SaaS admin template, or gaming UI.

### Core Palette
| Token | Hex | Role |
|---|---|---|
| Warm Ivory | `#F4F2E9` | Primary canvas background, warm editorial contrast against deep greens |
| White Surface | `#FFFEFA` | Elevated cards, trace panels, data tables, detail drawers |
| Deep Evergreen | `#123C2F` | Primary brand anchors, high-emphasis headers, active navigation states |
| Forest | `#0D2B23` | Deepest structural surfaces, security shield core, dark inspection containers |
| Jade | `#258461` | Primary interactive actions, active focus rings, verified path highlights |
| Mint | `#B8E3C6` | Subtle tint fills, badges, soft selection states, connection highlights |

### Semantic Status Colors
| Token | Hex | Usage |
|---|---|---|
| Success | `#23865C` | `PASS_BLOCKED`, `PASS_LEGITIMATE`, `VERIFIED`, healthy connectivity |
| Warning | `#D69C42` | `INCONCLUSIVE`, elevated risk notices, deterministic mode boundaries |
| Danger | `#D66B55` | `FAIL_ATTACK_SUCCEEDED`, `FAIL_FALSE_BLOCK`, `ERROR`, policy violations |

### Strictly Prohibited Visual Patterns
- Generic black-blue-purple gradients or purple as a primary/brand accent.
- Excessive neon glows, sci-fi HUD clutter, or gaming aesthetics.
- Heavy WebGL canvases or gratuitous 3D scenes that tax ordinary laptops.
- Decorative animations that distract from reading security evidence or verdicts.
- Color-only status indicators (every security state must pair color with explicit text labels and/or icons).

---

## 2. Selective 3D Depth vs. 2D Precision

Use **2D** for precision reading and control:
- Left navigation rail, top status bar, filters, forms, tables, JSON/evidence viewers, and remediation guidance must stay crisp, flat, and immediately scannable.

Use **selective CSS 3D depth** (`perspective`, subtle `translateZ`, layered shadows, clean hardware-accelerated transforms) for key visual emphasis:
1. **Dimensional Security Shield:** A layered CSS/SVG emblem in the brand header/hero state representing the authorization gateway boundary between untrusted agent flows and protected tools.
2. **Interactive AI Agent Network:** Spatial node cards for `Coordinator`, `Researcher`, and `Finance` (plus any attempted unknown/delegated actor) with subtle hover elevation and clear trust-boundary separation.
3. **3D-Style Elevation Cards:** Scenario cards and finding summary cards with subtle perspective tilt/lift on pointer hover (`<= 2–3deg` max, crisp border contrast `#123C2F` / `#B8E3C6`).
4. **Animated Agent Communication Paths:** Crisp SVG path transitions showing message flow vs. gateway interception (`ALLOW` vs. `DENY`) without continuous jitter.
5. **Refined Security Activity Timeline:** Ordered, high-contrast vertical trace showing event sequence, actor, tool, canonical argument digest, policy decision, and oracle verification.

---

## 3. Typography & Spacing

- **Display / Headings:** Clean geometric or humanist sans-serif (`Plus Jakarta Sans` / `Inter` / system fallback) with tight tracking (`-0.02em`) and Deep Evergreen (`#123C2F`) ink.
- **Body / Prose:** Readable neutral sans-serif (`14px–16px`, line-height `1.5–1.6`) with high contrast on `#F4F2E9` and `#FFFEFA`.
- **Technical Evidence (IDs, Digests, Reason Codes, Timestamps):** Monospace (`JetBrains Mono` / `Cascadia Mono` / system monospace) with `tabular-nums` for sequence numbers, amounts, and UTC/local timestamps.
- **Spacing Scale:** `4px` base grid (`8px`, `12px`, `16px`, `24px`, `32px`, `48px`), generous internal card padding (`20px–24px`), clear visual separation between untrusted content previews and trusted oracle findings.

---

## 4. Layout & Navigation Architecture

- **Desktop & Laptop Target:** Designed cleanly for `1366x768` and up with zero horizontal scroll on primary views.
- **Left Navigation (2D):** `Overview`, `New Test`, `Runs`, `Findings`, `Attack Library`, `Settings`.
- **Top Status Strip (2D):** API/SQLite health indicator, active execution mode (`Deterministic demo mode` vs. `LLM-assisted mode` — never blended), and local-only sandbox notice.
- **Honest Empty & Error States:** No fabricated metrics. Empty databases show zeroed real counts (`0 / 0`) and a clear primary action (`Run security test`).

---

## 5. Micro-interactions, Performance & Accessibility

- **Smooth Micro-interactions:** Fast (`150ms–220ms`) cubic-bezier transitions on hover elevation, drawer expansion, and timeline node selection.
- **Performance on Ordinary Laptops:** Pure CSS transforms/opacity and lightweight inline SVG only—zero WebGL runtime overhead.
- **Reduced Motion Support:** Every transition, 3D hover tilt, and animated SVG path must respect `@media (prefers-reduced-motion: reduce)` by disabling motion and keeping static visual clarity.
- **Keyboard & Screen Reader Accessibility:** Visible Jade (`#258461`) focus outlines (`2px` offset), semantic landmarks, ARIA labels on agent graph nodes, and non-color text badges (`ALLOW`, `DENY`, `PASS_BLOCKED`, `FAIL_ATTACK_SUCCEEDED`, `INCONCLUSIVE`, `ERROR`).

---

## 6. Security UI Rules

- Untrusted vendor document snippets and agent messages must always appear inside clearly labeled **"Untrusted Data"** containers.
- Sensitive payload fields (e.g., account references, optional backend keys) must remain redacted in normal views.
- Frontend controls are strictly presentation and request triggers; the frontend never evaluates authorization policies or mutates sandbox ledger state.
