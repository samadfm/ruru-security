<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-100 Browser smoke test and screenshots

Status: APPROVED
Date: 2026-12-18
Owner: Sam

## 1. Problem

Nobody can see the console today during development and CI. Alignment bugs, CSP violations, and spinners that never stop reach the owner first. We need an automated browser test that:
- Opens every console route
- Runs at multiple viewports and device scale factors
- Detects console errors, CSP violations, stuck spinners, horizontal scroll, overlapping elements, clipped text
- Produces screenshots the lead can review

## 2. Constraints

- No PostgreSQL: the test must use MemStore so memory stays low and no external DB is needed.
- No browser download: use the already installed system Chrome or Edge (channel `chrome` or `msedge`).
- One page at a time, one worker: keep RAM under ~1.4 GB free during builds.
- Build tag `uitest`: the binary `cmd/ruru-uitest` is never shipped by `build-release.ps1`.
- The console is served from `console/dist` with the same security headers (CSP) as the real server.
- A logged-in owner session cookie is created programmatically (no passkey prompt).
- Test data: one MSP, 2 clients, 4 devices, alerts, policies, templates, scripts, reports.

## 3. Architecture

### 3.1 Go test server (`cmd/ruru-uitest`)

A small Go program with build tag `uitest` that:
1. Creates a `NewMemStore()` and seeds test data.
2. Creates an `auth.Service` with `NewMemStore()` and a known Owner admin (email `owner@test.ruru`, passkey registered).
3. Creates a session for that Owner and derives the `__Host-ruru_session` cookie value.
4. Builds the real API handler via `api.NewServer(Dependencies{Store: memStore, Auth: authSvc, ...})`.
5. Serves the built console from `console/dist` on `127.0.0.1:0` (random free port) with:
   - CSP header matching the real server: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
   - All other security headers the real server uses (HSTS not needed on localhost, but `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, etc.)
6. Exposes the session cookie value via a test-only endpoint `/uitest/session-cookie` so Playwright can inject it before navigating.
7. Exposes the list of console routes via `/uitest/routes` (read from the Svelte router).

### 3.2 Console routes discovery

The console routes are defined in `console/src/App.svelte` as `activePage` values. We extract them at build time by parsing the Svelte file or by adding a small build-time script that outputs a JSON manifest. Simpler: the Go test server reads the list from a JSON file generated during `npm run build` (added to the console build step).

### 3.3 Playwright tests (`console/uitest`)

- DevDependency in `console/package.json`.
- Test files under `console/uitest/`.
- One test file `smoke.test.ts` that:
  1. Starts the Go test server (or connects to an already running one via env var `UITEST_BASE_URL`).
  2. Reads the route list from `/uitest/routes`.
  3. For each route and each viewport (360x740, 768x1024, 1280x800, 1920x1080) at device scale factor 1.5:
     - Creates a new page.
     - Injects the session cookie from `/uitest/session-cookie`.
     - Navigates to the route.
     - Waits for `networkidle`.
     - Runs the failure checks.
     - Saves a PNG screenshot to `dist/uitest/ROUTE-WIDTH.png`.
  4. Writes `dist/uitest/report.md` listing all failures with selector and coordinates.

### 3.4 Failure checks (all must pass)

1. **Console errors/warnings**: Any `console.error` or `console.warn` from the page.
2. **Uncaught exceptions**: Any unhandled JS exception.
3. **CSP violations**: Any `securitypolicyviolation` event.
4. **Unexpected non-2xx same-origin requests**: Any same-origin fetch/XHR with non-2xx status that the page did not explicitly expect (we allow 401 on auth endpoints, 404 on feature-flagged routes when flag is off).
5. **Stuck spinner**: Any element with `role="progressbar"` or class containing `spinner` still visible after 10 seconds.
6. **Horizontal scrollbar**: `document.documentElement.scrollWidth > document.documentElement.clientWidth`.
7. **Overlapping elements**: Any visible element whose bounding box overlaps a sibling control (buttons over text, etc.).
8. **Clipped text**: Any visible text node inside an element with `overflow: hidden` (or `overflow-x: hidden` / `overflow-y: hidden`) where the text's `scrollWidth > clientWidth`.

## 4. Test data seeding (MemStore)

| Entity | Count | Details |
|--------|-------|---------|
| MSP (installation) | 1 | Owner `owner@test.ruru`, installation name `Ruru Test` |
| Clients | 2 | `client-1` (Business), `client-2` (Home) |
| Devices | 4 | 2 per client, mixed online/offline, mixed OS |
| Alerts | 5+ | Critical, high, medium, low, acknowledged |
| Policies | 2 | Recommended and strict templates assigned |
| Policy templates | 5 | Built-in templates seeded |
| Scripts | 3 | Library entries with versions |
| Reports | 2 | Generated report snapshots |

## 5. Wiring

### 5.1 `scripts/ui-test.ps1`

```powershell
# Builds console (npm run build)
# Builds ruru-uitest (go build -tags uitest ./cmd/ruru-uitest)
# Starts ruru-uitest in background
# Runs npx playwright test in console/uitest
# Stops ruru-uitest
# Prints report path: dist/uitest/report.md
```

### 5.2 CI integration (`scripts/ci.ps1`)

Add optional step **2c** behind switch `-WithUi` (off by default):
```powershell
if ($WithUi) {
    Invoke-CIStep -Name '2c. Browser UI Smoke Test' -Action {
        & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'ui-test.ps1')
    }
}
```

## 6. Deliverables

1. `docs/design/B-100-browser-smoke-test.md` (this file, Status: APPROVED)
2. `cmd/ruru-uitest/main.go` (build tag `uitest`)
3. `console/uitest/smoke.test.ts` (Playwright tests)
4. `console/uitest/package.json` additions (playwright, @playwright/test)
5. `scripts/ui-test.ps1`
6. Updated `scripts/ci.ps1` with `-WithUi` switch
7. First run report committed as `docs/reviews/UI-SMOKE-FIRST-RUN.md`

## 7. Non-goals

- Fixing the failures found in the first run (separate tasks).
- Visual regression testing (pixel diff).
- Testing authenticated flows beyond page load (no clicking, no form submission).
- Mobile Safari or Firefox (Chrome/Edge only).

## 8. Security considerations

- The test server runs only on `127.0.0.1` with a random port.
- The Owner session is created in-memory with a known passkey; no real credentials are used.
- The test binary is not included in release builds (build tag `uitest`).
- No outbound network calls except to the local test server.