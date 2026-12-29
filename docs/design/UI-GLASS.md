# Ruru Glass Design System

Status: APPROVED
Version: 1.0
Date: 2026-12-18

## Overview

Ruru Glass is the design system for the Ruru Console. It implements a glossy, glass-like, transparent aesthetic with a deep dark base, animated aurora background, and frosted glass surfaces. All components are built with accessibility first: WCAG AA contrast, prefers-reduced-motion, prefers-reduced-transparency, forced-colors, and no-backdrop-filter fallbacks.

## Design Tokens

All tokens are CSS custom properties defined in `console/src/styles/glass.css`.

### Colours

#### Base
| Token | Dark | Light | Description |
|-------|------|-------|-------------|
| `--glass-bg-deep` | `#060a12` | `#f0f4f8` | Deep dark base / light page background |
| `--glass-surface-fill` | `rgba(255,255,255,0.06)` | `rgba(0,0,0,0.04)` | Standard glass surface fill |
| `--glass-surface-fill-hover` | `rgba(255,255,255,0.08)` | `rgba(0,0,0,0.06)` | Hover state surface |
| `--glass-surface-fill-active` | `rgba(255,255,255,0.10)` | `rgba(0,0,0,0.08)` | Active/pressed surface |
| `--glass-surface-fill-dense` | `rgba(255,255,255,0.12)` | `rgba(0,0,0,0.10)` | Dense surface for tables |
| `--glass-surface-solid` | `#0b1420` | `#ffffff` | Fallback solid surface |

#### Aurora (Animated Background)
| Token | Dark | Light |
|-------|------|-------|
| `--glass-aurora-teal` | `#00d4c8` | `#0d9488` |
| `--glass-aurora-blue` | `#3b82f6` | `#2563eb` |
| `--glass-aurora-violet` | `#a855f7` | `#9333ea` |
| `--glass-aurora-emerald` | `#10b981` | `#059669` |

#### Status Colours (with glow)
| Token | Dark | Light | Glow |
|-------|------|-------|------|
| Protected | `#10b981` | `#059669` | `0 0 16px rgba(16,185,129,0.4)` |
| Warning | `#f59e0b` | `#d97706` | `0 0 16px rgba(245,158,11,0.4)` |
| Danger | `#ef4444` | `#dc2626` | `0 0 16px rgba(239,68,68,0.4)` |
| Info | `#3b82f6` | `#2563eb` | `0 0 16px rgba(59,130,246,0.4)` |

#### Text Colours
| Token | Dark | Light |
|-------|------|-------|
| `--glass-text-primary` | `rgba(255,255,255,0.95)` | `rgba(6,10,18,0.95)` |
| `--glass-text-secondary` | `rgba(255,255,255,0.72)` | `rgba(6,10,18,0.72)` |
| `--glass-text-muted` | `rgba(255,255,255,0.52)` | `rgba(6,10,18,0.52)` |
| `--glass-text-inverse` | `#060a12` | `#ffffff` |

### Effects

| Token | Value | Description |
|-------|-------|-------------|
| `--glass-blur` | `20px` | Standard backdrop blur |
| `--glass-blur-strong` | `28px` | Strong backdrop blur (modals, drawers) |
| `--glass-saturate` | `140%` | Backdrop saturate |
| `--glass-border` | Gradient | Specular border (brighter top-left) |
| `--glass-border-strong` | Gradient | Stronger specular border |
| `--glass-highlight` | `inset 0 1px 0 rgba(255,255,255,0.12)` | Inner top highlight |
| `--glass-highlight-strong` | `inset 0 1px 0 rgba(255,255,255,0.20)` | Strong inner highlight |
| `--glass-shadow-sm` | `0 2px 8px rgba(0,0,0,0.25)` | Small shadow |
| `--glass-shadow-md` | `0 8px 32px rgba(0,0,0,0.35)` | Medium shadow |
| `--glass-shadow-lg` | `0 16px 48px rgba(0,0,0,0.45)` | Large shadow |
| `--glass-shadow-glow` | `0 0 24px rgba(0,212,200,0.15)` | Aurora glow |

### Border Radius

| Token | Value |
|-------|-------|
| `--glass-radius-sm` | `14px` |
| `--glass-radius-md` | `16px` |
| `--glass-radius-lg` | `20px` |
| `--glass-radius-full` | `999px` |

### Spacing

| Token | Value |
|-------|-------|
| `--glass-space-1` | `4px` |
| `--glass-space-2` | `8px` |
| `--glass-space-3` | `12px` |
| `--glass-space-4` | `16px` |
| `--glass-space-5` | `20px` |
| `--glass-space-6` | `24px` |
| `--glass-space-8` | `32px` |
| `--glass-space-10` | `40px` |
| `--glass-space-12` | `48px` |

### Typography

| Token | Value |
|-------|-------|
| `--glass-font` | `"Inter", system-ui, ...` |
| `--glass-type-xs` | `11px` |
| `--glass-type-sm` | `12px` |
| `--glass-type-base` | `14px` |
| `--glass-type-md` | `16px` |
| `--glass-type-lg` | `18px` |
| `--glass-type-xl` | `20px` |
| `--glass-type-2xl` | `24px` |
| `--glass-type-3xl` | `32px` |
| `--glass-type-4xl` | `40px` |
| `--glass-weight-normal` | `400` |
| `--glass-weight-medium` | `500` |
| `--glass-weight-semibold` | `600` |
| `--glass-weight-bold` | `700` |

### Z-Index

| Token | Value |
|-------|-------|
| `--glass-z-dropdown` | `100` |
| `--glass-z-sticky` | `200` |
| `--glass-z-modal-backdrop` | `1000` |
| `--glass-z-modal` | `1010` |
| `--glass-z-drawer` | `1020` |
| `--glass-z-toast` | `1100` |
| `--glass-z-tooltip` | `1200` |

### Transitions

| Token | Value |
|-------|-------|
| `--glass-transition-fast` | `120ms` |
| `--glass-transition-base` | `180ms` |
| `--glass-transition-slow` | `280ms` |
| `--glass-easing` | `cubic-bezier(0.2, 0, 0.1, 1)` |

## Utility Classes

### Surface Classes
- `.glass-surface` — Standard glass surface
- `.glass-surface-dense` — Dense glass surface (tables, cards with data)
- `.glass-surface-sm` — Small radius (14px)
- `.glass-surface-lg` — Large radius (20px)

### Card
- `.glass-card` — Base card
- `.glass-card--dense` — Dense variant
- `.glass-card--interactive` — Hover elevation, click feedback
- `.glass-card__heading` — Card title
- `.glass-card__subheading` — Card subtitle

### Buttons
- `.glass-button` — Base button
- `.glass-button--primary` — Primary (glossy gradient)
- `.glass-button--secondary` — Secondary (subtle glass)
- `.glass-button--danger` — Danger (red glossy)
- `.glass-button--ghost` — Ghost (transparent)
- `.glass-button--sm` / `--md` / `--lg` — Sizes
- `.glass-button--full` — Full width

### Form Fields
- `.glass-field` — Field wrapper
- `.glass-field__label` — Label
- `.glass-field__label--required` — Required asterisk
- `.glass-field__help` — Help text
- `.glass-field__error` — Error text
- `.glass-input` — Input
- `.glass-select` — Select
- `.glass-textarea` — Textarea

### Toggle
- `.glass-toggle` — Wrapper
- `.glass-toggle__track` — Track
- `.glass-toggle__label` — Label

### Tabs
- `.glass-tabs` — Container
- `.glass-tabs__btn` — Tab button

### Table
- `.glass-table-wrap` — Scroll wrapper
- `.glass-table` — Table

### Badge / Status
- `.glass-badge` — Base badge
- `.glass-badge--protected|warning|danger|info` — Tones
- `.glass-status` — Status pill
- `.glass-status--protected|warning|danger|critical|info` — Tones

### Modal / Drawer
- `.glass-modal-overlay` — Backdrop
- `.glass-modal` — Dialog
- `.glass-modal__header` — Header
- `.glass-modal__title` — Title
- `.glass-modal__close` — Close button
- `.glass-drawer-overlay` — Backdrop
- `.glass-drawer` — Panel
- `.glass-drawer__header` — Header
- `.glass-drawer__title` — Title

### Toast
- `.glass-toast-region` — Container
- `.glass-toast` — Toast
- `.glass-toast__icon` — Icon
- `.glass-toast__content` — Content
- `.glass-toast__message` — Message
- `.glass-toast__dismiss` — Dismiss button
- `.glass-toast--protected|warning|danger|info` — Tones

### Empty State
- `.glass-empty` — Container
- `.glass-empty__icon` — Icon
- `.glass-empty__title` — Title
- `.glass-empty__detail` — Detail
- `.glass-empty__action` — Action area

### Spinner
- `.glass-spinner` — Base
- `.glass-spinner--sm|md|lg|inline` — Sizes

### Skeleton
- `.glass-skeleton` — Line
- `.glass-skeleton-list` — List
- `.glass-skeleton--short` — Short line

### Sidebar
- `.glass-sidebar` — Container
- `.glass-sidebar__brand` — Brand area
- `.glass-sidebar__logo` — Logo
- `.glass-sidebar__title` — Title
- `.glass-sidebar__subtitle` — Subtitle
- `.glass-sidebar__nav` — Navigation
- `.glass-sidebar__group-label` — Group label
- `.glass-sidebar__item` — Nav item
- `.glass-sidebar__icon` — Icon
- `.glass-sidebar__badge` — Badge
- `.glass-sidebar__footer` — Footer

### Topbar
- `.glass-topbar` — Container
- `.glass-topbar__title` — Title
- `.glass-topbar__controls` — Controls
- `.glass-topbar__updated` — Updated label
- `.glass-topbar__user-btn` — User button
- `.glass-topbar__user-menu-panel` — Dropdown
- `.glass-topbar__user-menu-item` — Menu item

### Layout
- `.glass-layout` — Page grid (sidebar + main)
- `.glass-main` — Main area
- `.glass-content` — Content area
- `.glass-page-header` — Page header
- `.glass-page-header__title` — Page title
- `.glass-page-header__detail` — Page detail

### Form Layout
- `.glass-form` — Form grid
- `.glass-form-row` — Form row
- `.glass-form-row--full` — Full width field

### Grid
- `.glass-grid-2` — 2 column grid
- `.glass-grid-3` — 3 column grid
- `.glass-grid-4` — 4 column grid

## Component Usage

### Import
```ts
import {
  Card,
  Button,
  Input,
  Select,
  Textarea,
  Toggle,
  Tabs,
  Table,
  Badge,
  StatusPill,
  Modal,
  Toast,
  EmptyState,
  Spinner,
  Skeleton,
  Sidebar,
  Topbar,
  showToast,
} from '$lib/ui';
```

### Card
```svelte
<Card heading="Title" subheading="Optional subtitle" dense={false} interactive={true}>
  Content
</Card>
```

### Button
```svelte
<Button variant="primary" size="md" loading={false} disabled={false}>
  Click me
</Button>
```
Variants: `primary`, `secondary`, `danger`, `ghost`
Sizes: `sm`, `md`, `lg`

### Input / Select / Textarea
```svelte
<Input id="name" label="Name" bind:value={value} help="Help text" tip="Tooltip" required />
<Select id="client" label="Client" options={[{value: 'a', label: 'A'}]} bind:value={selected} />
<Textarea id="desc" label="Description" bind:value={desc} rows={4} />
```

### Toggle
```svelte
<Toggle id="notify" label="Send notifications" bind:checked={enabled} />
```

### Tabs
```svelte
<Tabs tabs={[{id: 'a', label: 'A'}, {id: 'b', label: 'B'}]} active={active} onchange={setActive} />
```

### Table
```svelte
<Table
  columns={[{key: 'name', label: 'Name', sortable: true}]}
  rows={[{name: 'Item 1'}]}
  caption="Items"
  onSort={handleSort}
/>
```

### Badge / StatusPill
```svelte
<Badge tone="protected">Protected</Badge>
<StatusPill tone="warning">Needs review</StatusPill>
```
Tones: `protected`, `warning`, `danger`/`critical`, `info`

### Modal
```svelte
<Modal open={open} title="Title" onclose={() => open = false}>
  Content
  <Button onclick={() => open = false}>Done</Button>
</Modal>
```

### Toast
```svelte
<Toast />
```
Trigger: `showToast('Message', 'good')` — tones: `info`, `good`, `warning`, `critical`

### EmptyState
```svelte
<EmptyState title="No items" detail="Description" action={<Button>Action</Button>} />
```

### Spinner
```svelte
<Spinner size="md" />  <!-- sm, md, lg, inline -->
```

### Skeleton
```svelte
<Skeleton lines={3} />
```

### Sidebar
```svelte
<Sidebar
  items={[{key: 'dash', id: 'dashboard', label: 'Dashboard', icon: () => '<svg>...</svg>', active: true}]}
  protectedItems={[...]}
  settingsItems={[...]}
  brandTitle="Ruru"
  brandSubtitle="Client Name"
/>
```

### Topbar
```svelte
<Topbar
  title="Page Title"
  detail="Optional description"
  updatedLabel="Last updated 10:30"
  userEmail="admin@example.com"
  userMenuOpen={open}
  onUserMenuToggle={toggle}
  onAccountClick={...}
  onSignOut={...}
>
  {/* Custom controls */}
</Topbar>
```

## Accessibility Fallbacks

All glass components automatically adapt:

### No backdrop-filter support (`@supports not (backdrop-filter: blur(1px))`)
- Solid surface (`--glass-surface-solid`)
- Opaque border
- Standard box-shadow

### prefers-reduced-transparency
- Solid surface
- No blur
- Opaque border

### forced-colors (Windows High Contrast)
- System colours (Canvas, ButtonFace, ButtonText, Highlight, etc.)
- No glass effects
- No gradients
- Aurora background hidden

### prefers-reduced-motion
- Aurora animation disabled
- All transitions disabled (`0.01ms`)
- Skeleton shimmer disabled

## Rules & Constraints

### Glass Layering
- **Maximum 2 glass layers per view** — e.g., page background + card, or modal + drawer. Never stack 3+ translucent surfaces.
- **No glass on glass for large tables** — Table bodies use `.glass-surface-dense` (12% opacity) instead of standard (6%).
- **Modal/drawer on page** = 2 layers (acceptable).
- **Toast on modal** = 3 layers (avoid; use toast region at fixed position).

### Contrast
- All text on glass surfaces must meet **WCAG AA 4.5:1** against both darkest and lightest aurora blends.
- Automated test: `npm run test:glass` runs `scripts/test-glass-contrast.mjs`.

### Fonts
- **Inter** bundled locally via `@fontsource/inter` (woff2 served from Ruru server).
- CSP: `style-src 'self'`, `font-src 'self'` — no CDN.

### No Inline Styles
- All components use only CSS classes from `glass.css`.
- Zero `style="..."` attributes in component templates.

### No External URLs
- No `http://` or `https://` URLs in any CSS.
- Background images use CSS gradients only.
- Fonts self-hosted.

### Animation
- Aurora: pure CSS `@keyframes`, 60s cycle, `prefers-reduced-motion` disables.
- Transitions: 120-280ms, `cubic-bezier(0.2, 0, 0.1, 1)`.
- No JavaScript animation loops.

## Testing

### Automated
```bash
cd console
npm run test:glass
```
Runs:
1. Contrast validation (≥4.5:1)
2. Component class completeness
3. No external URLs in CSS

### Manual
1. Navigate to `/styleguide` (dev only, requires login)
2. Verify all components in all states
3. Test light/dark theme toggle
4. Test prefers-reduced-motion (OS setting)
5. Test prefers-reduced-transparency (OS setting)
6. Test forced-colors (Windows High Contrast)
7. Test keyboard navigation
8. Test screen reader announcements

## Migration Guide

### From Old UI Components
| Old Class | Glass Class |
|-----------|-------------|
| `.ui-card` | `.glass-card` |
| `.ui-button` | `.glass-button` |
| `.ui-input` | `.glass-input` |
| `.ui-select` | `.glass-select` |
| `.ui-badge` | `.glass-badge` |
| `.ui-status` | `.glass-status` |
| `.ui-table` | `.glass-table` |
| `.ui-tabs` | `.glass-tabs` |
| `.ui-modal` | `.glass-modal` |
| `.ui-toast` | `.glass-toast` |
| `.ui-skeleton` | `.glass-skeleton` |
| `.ui-empty` | `.glass-empty` |
| `.sidebar` | `.glass-sidebar` |
| `.topbar` | `.glass-topbar` |

### Token Mapping
| Old Token | Glass Token |
|-----------|-------------|
| `--ui-neutral-0` | `--glass-surface-solid` |
| `--ui-accent` | `--glass-btn-primary-from` |
| `--ui-good` | `--glass-status-protected` |
| `--ui-warning` | `--glass-status-warning` |
| `--ui-critical` | `--glass-status-danger` |
| `--ui-info` | `--glass-status-info` |
| `--ui-radius-md` | `--glass-radius-md` |
| `--ui-space-4` | `--glass-space-4` |

## File Structure

```
console/
├── src/
│   ├── styles/
│   │   └── glass.css          # Design tokens, utilities, states
│   ├── lib/
│   │   ├── ui/
│   │   │   ├── Card.svelte
│   │   │   ├── Button.svelte
│   │   │   ├── Input.svelte
│   │   │   ├── Select.svelte
│   │   │   ├── Textarea.svelte
│   │   │   ├── Toggle.svelte
│   │   │   ├── Tabs.svelte
│   │   │   ├── Table.svelte
│   │   │   ├── Badge.svelte
│   │   │   ├── StatusPill.svelte
│   │   │   ├── Modal.svelte
│   │   │   ├── Toast.svelte
│   │   │   ├── EmptyState.svelte
│   │   │   ├── Spinner.svelte
│   │   │   ├── Skeleton.svelte
│   │   │   ├── Sidebar.svelte
│   │   │   ├── Topbar.svelte
│   │   │   ├── index.ts
│   │   │   └── toastStore.svelte.ts
│   │   └── ...
│   └── pages/
│       └── StyleguidePage.svelte
├── scripts/
│   └── test-glass-contrast.mjs
└── package.json
```

## Version History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-12-18 | Initial release: tokens, 15 components, styleguide, contrast test |