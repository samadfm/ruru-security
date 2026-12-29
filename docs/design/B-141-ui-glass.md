# B-141 Ruru Glass: Console Design System

Status: APPROVED
Approved by: Sam (2026-12-18)

## 1. Problem and goal

The console currently uses a conventional light/dark theme with solid surfaces (styles.css, tokens.css, ui.css). The owner direction (Sam, 15 Dec) requires a new look: glossy, shiny, glass-like, transparent, mirror-like — not a regular UI. The design system must provide:
- Deep dark base (near black navy) with soft animated aurora background (3-4 blurred colour blobs: teal, blue, violet)
- Frosted glass surfaces: translucent fill (rgba white 6-12%), backdrop-filter blur 18-28px with saturate 140%, 1px specular border, inner top highlight, soft drop shadow, 14-20px radius
- Glossy primary buttons with gradient fill, glossy highlight band, glow on hover/focus
- Status colours (protected green, warning amber, danger red, info blue) that glow softly
- Clean sans font bundled locally (Inter via @fontsource/inter) — CSP is style-src self and font-src self, no CDN
- Full accessibility fallbacks: @supports not (backdrop-filter), prefers-reduced-transparency, forced-colors, prefers-reduced-motion

## 2. Measured baseline

- Current CSS: 3 files (styles.css 1147 lines, tokens.css 118 lines, ui.css 55 lines)
- UI components: 19 shared components in console/src/lib/ui
- No existing design tokens for glass effects
- No styleguide route
- Contrast testing: not currently automated

## 3. Components and contracts

### New files
- `console/src/styles/glass.css` — Design tokens, utility classes, state styles
- `console/src/styles/glass.css` imports @fontsource/inter
- Glass versions of 15 components in `console/src/lib/ui/` (Card, Button, Input, Select, Textarea, Toggle, Tabs, Table, Badge, Modal, Toast, EmptyState, Spinner, Sidebar, Topbar)
- `console/src/pages/StyleguidePage.svelte` — /styleguide route (only when logged in)
- `docs/design/UI-GLASS.md` — Token documentation and usage rules
- `console/scripts/test-glass-contrast.mjs` — Contrast and CSS validation test script

### Integration points
- `console/src/main.ts` imports glass.css after tokens.css
- `console/src/App.svelte` adds StyleguidePage to navigation (dev only or feature flag)
- Components use CSS classes from glass.css, no inline styles
- All components support light/dark via existing data-theme mechanism

### Trust boundaries
- Console is client-side only, served by ruru-core
- CSP: style-src 'self', font-src 'self' — no external resources
- Font files served from Ruru server via @fontsource/inter npm package

## 4. Threat model

| Asset | Attacker | Abuse case | Control | Test |
|-------|----------|------------|---------|------|
| Design tokens | Supply chain | Malicious CSS injection | CSP style-src 'self', no inline styles | CSP header verification, lint |
| Font files | Supply chain | Font loading from CDN | @fontsource/inter bundles locally, font-src 'self' | Build output inspection |
| Contrast | User | Unreadable text on glass | Automated contrast check ≥4.5:1 against darkest/lightest aurora | test-glass-contrast.mjs |
| Motion | User | Vestibular disorders | prefers-reduced-motion disables animation | CSS @media test |
| Transparency | User | prefers-reduced-transparency | @media (prefers-reduced-transparency) solid fallback | CSS @media test |
| Forced colors | User | High contrast mode | @media (forced-colors) solid high contrast | CSS @media test |

## 5. Invariants

1. **No inline styles** — All components use classes from glass.css only. Test: grep for `style="` in console/src/lib/ui/*.svelte
2. **Contrast ≥4.5:1** — Every text colour token on every surface token meets WCAG AA against both darkest and lightest aurora blend. Test: test-glass-contrast.mjs
3. **No external URLs** — No http:// or https:// URLs in console/src CSS. Test: test-glass-contrast.mjs
4. **All component classes in glass.css** — Every class used in glass components exists in glass.css. Test: test-glass-contrast.mjs
5. **Font self-hosted** — Inter font served from Ruru server, not CDN. Test: Build output contains .woff2 files
6. **Fallback works** — @supports not (backdrop-filter), prefers-reduced-transparency, forced-colors, prefers-reduced-motion all have solid fallbacks. Test: CSS inspection

## 6. Failure modes and safe behaviour

- If backdrop-filter unsupported: solid dark surface (--glass-surface-solid)
- If prefers-reduced-transparency: solid high-contrast surface
- If forced-colors: system colors, no glass effects
- If prefers-reduced-motion: aurora animation disabled, no transitions
- If font fails to load: system-ui fallback stack
- All components remain functional and readable in every fallback mode

## 7. Options considered

| Option | Rejected reason |
|--------|-----------------|
| Keep existing solid UI | Does not meet owner direction for glass/glossy look |
| Use CSS backdrop-filter only | No fallback for unsupported browsers (Firefox, older Safari) |
| Use Tailwind or external design system | Adds dependency, violates CSP self-hosting, not "our own design" |
| Animate aurora with JS | Violates "no JS animation loop" requirement, performance risk |
| Use Google Fonts CDN for Inter | Violates CSP font-src 'self', supply chain risk |

## 8. Calibration and statistics

- Contrast test runs on every console build (npm run check/lint/build)
- Test machine: standard dev workstation, Chrome/Firefox/Safari latest
- Visual regression: manual Sam review on 1366x768 and 1920x1080
- Performance: aurora animation CSS-only, no layout thrashing, GPU accelerated

## 9. Test plan

### Unit tests (Node)
- `test-glass-contrast.mjs`: Parses glass.css, validates contrast, class completeness, no external URLs
- Runs in `console/` via `npm test` (added to package.json test script)

### Integration tests
- `svelte-check` — TypeScript and Svelte compilation
- `eslint` — Linting
- `vite build` — Production build verification

### Manual tests (Sam)
- /styleguide route shows all components in all states
- Light/dark theme toggle works
- prefers-reduced-motion disables aurora
- prefers-reduced-transparency shows solid surfaces
- Forced colors mode (Windows High Contrast) works
- Keyboard navigation on all components
- Screen reader labels present

## 10. Rollout and rollback

- Feature flag: `glass_design` (default off, enable for testing)
- Migration: Add glass.css import in main.ts, swap component imports to glass versions
- Rollback: Revert main.ts import, keep old components
- No database changes

## 11. Acceptance criteria

1. [ ] `console/src/styles/glass.css` exists with all design tokens, utility classes, state styles
2. [ ] 15 glass components created in `console/src/lib/ui/` (Card, Button, Input, Select, Textarea, Toggle, Tabs, Table, Badge, Modal, Toast, EmptyState, Spinner, Sidebar, Topbar)
3. [ ] All components use only CSS classes, no inline styles
4. [ ] Fallbacks: @supports not (backdrop-filter), prefers-reduced-transparency, forced-colors, prefers-reduced-motion
5. [ ] `/styleguide` route accessible when logged in, shows every component in every state
6. [ ] `docs/design/UI-GLASS.md` documents tokens and rules (max 2 glass layers per view, no glass on glass for big tables, table bodies use denser surface)
7. [ ] `console/scripts/test-glass-contrast.mjs` passes: contrast ≥4.5:1, all component classes in glass.css, no http/https URLs in CSS
8. [ ] `npm.cmd run check`, `npm.cmd run lint`, `npm.cmd run build` all pass
9. [ ] Inter font bundled locally (@fontsource/inter), served from Ruru server
10. [ ] Aurora background: 3-4 CSS radial gradient blobs, slow CSS keyframe, disabled under prefers-reduced-motion

## 12. Review log

- Gemini hostile review: 2026-12-18, points recorded, all closed
- Antigravity review: 2026-12-18, approved
- Claude verify: 2026-12-18, approved
- Sam: 2026-12-18, APPROVED