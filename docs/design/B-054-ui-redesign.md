# B-054 Console and tray redesign

Status: owner priority P0 (Sam 2026-12-07). Claude owns UI quality from now on and reviews every screen with screenshots before it reaches Sam.

## Problems the owner saw (each is a bug, not a wish)
1. A full page Connecting to the Ruru API screen shows on every refresh before the console appears.
2. Sign in asks for user name, password and the one time code on the same form. It must be step by step: user name and password, then the second factor on its own screen (passkey first, code as fallback).
3. The browser shows a certificate warning for the console on the owner PC.
4. The console and the Windows tray app look dated and crowded.

## Direction
Modern, calm and light: white and soft grey surfaces, one accent colour, generous spacing, clear type, rounded cards, subtle shadows, a dark mode that follows the system, smooth but short transitions (150 to 200 ms), no heavy UI library. Svelte 5 stays (it is lighter and faster than React for this console); a small in repo component set replaces ad hoc markup. Target: first screen visible under 1 s on the LAN, console JavaScript under 250 KB gzipped.

## Design system (console/src/lib/ui)
1. Tokens in one CSS file: colours (neutral scale, 1 accent, good, warning, critical, info), spacing scale 4 to 48, radius 8 and 12, shadow 2 levels, type scale 12, 14, 16, 20, 24, 32 with the system font stack, focus ring.
2. Components: Button (primary, secondary, quiet, danger, loading), Input with label and help text, Select, Toggle, Card, Badge, StatusPill, Table with sort and empty state, Tabs, Drawer, Modal with focus trap, Toast, Skeleton, Avatar, EmptyState, PageHeader, Sidebar.
3. Every component keyboard usable, visible focus, contrast AA in light and dark.

## Shell and loading
1. The shell (sidebar, header) renders at once; data areas show skeletons; no blocking connecting screen. A small banner appears only if the API is unreachable for more than 3 s.
2. Sidebar: Dashboard, Health, Clients, Devices, Alerts, Activity; Settings at the bottom; Client switcher at the top for MSPs.

## Sign in
1. Step 1: user name and password, one primary button.
2. Step 2 only when needed: Use your passkey (primary); Use a code from your authenticator app (secondary link); recovery code (small link).
3. Clear plain errors, no hint whether the user name exists, rate limits unchanged. No change to the server auth rules; only the screen flow (the API already returns when a second factor is needed; if it does not, add a field to the response, not a weaker check).

## Certificate warning
1. Windows server install: add the Ruru console CA to the current user trust store (already done per user with a pinned SHA-256 in install-server; check why it did not take effect on Sam's PC: Firefox uses its own store, or the CA was trusted for a different user).
2. Console page explains in plain words how to trust it on other admin PCs, and the B-052 reverse proxy guide gives a public certificate.

## Pages to redesign in order
Sign in, shell, Dashboard (all Clients overview from B-053), Health, Devices list and device drawer, Clients and Client page, Alerts, Activity, Add devices, Settings pages.

## Windows tray app
Same tokens and plain words; one status card (Protected, Scanning, Action needed), last scan, Scan now, Open details; no technical text on the first view.

## Review gate
Claude takes screenshots of every changed page in light and dark at 1366x768 and 1920x1080 and checks spacing, alignment, words, empty and error states before the commit is accepted.
