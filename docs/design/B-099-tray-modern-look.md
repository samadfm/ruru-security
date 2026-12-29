# B-099 Tray modern look (glass / frosted)

Status: DRAFT
Date: 2026-12-20

## 1. Problem and goal

The tray window in cmd/ruru-tray/main_windows.go is drawn with Win32 GDI. It paints solid dark surfaces over the whole window and uses square corners and the default light title bar. The owner direction is a modern glass or frosted look on Windows 11 that matches the Ruru Glass design system used by the console. The goal is to define what is needed to apply a DWM backdrop (Mica or Acrylic), rounded corners, and dark mode to the tray window, keep GDI painted content readable over the backdrop, and keep the Windows 10 fallback working. This is a design document only. No code changes except this file.

## 2. Measured baseline (the physics)

- Tray window base size: 720 x 540 at 96 DPI, min 560 x 420, max 1200 x 900 (cmd/ruru-tray/main_windows.go:122-128).
- Current paint: solid GDI fills (colBgDark, colHeaderBg, colSidebar, colCardBg) over the whole client area (paintWindow at cmd/ruru-tray/main_windows.go:1645).
- Window corners: square (default, no DWMWA_WINDOW_CORNER_PREFERENCE set). TARGET: rounded.
- Title bar: default light theme (no DWMWA_USE_IMMERSIVE_DARK_MODE set). TARGET: dark.
- Backdrop: none (opaque solid surfaces). TARGET: Mica or Acrylic on Windows 11.
- Layout helper: computeContentLayout is the single source of content and button positions (main_windows.go:1302). TARGET: unchanged by the visual change.
- Windows 10: no DWM backdrop support. TARGET: solid dark look identical to today.
- All numbers above marked TARGET where not yet measured by a run.

## 3. Components and contracts

### Components touched
- cmd/ruru-tray/main_windows.go: trayApp, newTrayApp, createWindow, paintWindow, handleDPIChange, handleSize, cleanup.
- dwmapi.dll (late bound via windows.NewLazySystemDLL like existing DLLs in main_windows.go): DwmSetWindowAttribute.
- user32.dll: existing procs already declared (CreateWindowExW, SetWindowPos, etc.).

### Contracts
- createWindow sets window-level DWM attributes after the window handle exists and before the first paint.
- computeContentLayout remains the single source of positions for content, card, scrollbar, and buttons. Backdrop and corner attributes do not change coordinates.
- GDI painted card surface (colCardBg) stays opaque enough that all text meets contrast over Mica, Acrylic, and the Windows 10 solid fallback.
- Dark mode attribute applies to the non-client area (title bar, borders). Client area colours are managed by GDI paint and are unchanged.
- Windows 10 fallback: if DwmSetWindowAttribute is unavailable or fails, the window keeps the current solid look with square corners.

### Trust boundaries
- The tray window is a local UI only. It shows status received over the authenticated IPC pipe. The backdrop is visual only and carries no security decision.
- dwmapi.dll is a system DLL. Late binding follows the existing pattern in main_windows.go (lazy DLL + NewProc).

## 4. Threat model

| Asset | Attacker | Abuse case | Control | Test |
|-------|----------|------------|---------|------|
| Tray window readability | User | Text becomes unreadable over a translucent backdrop | Opaque card surface behind all text; contrast audit | Unit test for card opacity, manual Sam review |
| Window availability | User / bug | DwmSetWindowAttribute failure leaves window broken or invisible | Fall back to solid look on error; never skip window creation | Unit test for fallback path |
| Device reachability | Bug | Visual change accidentally hides server address or status | No change to status text or poll loop; isolation keeps server addresses reachable | Existing status tests unchanged |

Out of scope: any security control. The backdrop does not affect authentication, signatures, or IPC. A compromised backdrop setting cannot weaken protection.

## 5. Invariants

1. computeContentLayout is the only source of content and button positions. No backdrop code hardcodes coordinates. Test: grep for hardcoded x/y in backdrop-related code.
2. Window creation never fails solely because a DWM attribute is unavailable. Test: fallback unit test.
3. All GDI text is painted over an opaque surface of sufficient contrast. Test: card opacity constant + contrast review.
4. Windows 10 behaviour is unchanged (solid surfaces, square corners). Test: version-gated code path test.

## 6. Failure modes and safe behaviour

- DwmSetWindowAttribute returns error (Windows 10 or older Windows 11): keep solid dark look, square corners, default title bar. Log to tray.log, do not retry, do not crash.
- Backdrop makes a region look translucent: the card surface is opaque, so text and buttons remain readable. No region relies on the backdrop showing through text.
- Layered window or per-pixel alpha is not used. If a future change adds a layered window, disable ClearType (non-antialiased or grayscale text) on that content because subpixel antialiasing does not compose correctly over alpha.
- DPI change or window resize after attributes are applied: attributes persist on the window handle; layout recomputes via computeContentLayout. No re-application needed.
- Never leave a device unreachable: the tray keeps polling the agent over IPC regardless of visual state.

## 7. Options considered

| Option | Reason rejected |
|--------|-----------------|
| Do nothing (keep solid look) | Does not meet the owner direction for a modern glass look on Windows 11 |
| Mica backdrop only | Mica adapts to the wallpaper and can reduce contrast behind dark text; Acrylic is the safer default for a security status window. Offer Mica as an option behind the backdrop type constant, default Acrylic. |
| Acrylic backdrop only | Acrylic is supported on Windows 11 22H2+. Mica is also supported there. Either satisfies the goal; Acrylic is chosen as default for readability. |
| Layered window with alpha (WS_EX_LAYERED) | Complex, breaks click-through and accessibility, requires ClearType off and manual compositing. Rejected in favor of DwmSetWindowAttribute which DWM handles. |
| Third party UI framework | Adds dependencies, violates the pure-Go zero-dependency tray design, not our own design. |

Winning option: DwmSetWindowAttribute with DWMWA_SYSTEMBACKDROP_TYPE set to Acrylic (Mica optional), DWMWA_WINDOW_CORNER_PREFERENCE set to round, DWMWA_USE_IMMERSIVE_DARK_MODE enabled, opaque GDI card surface, Windows 10 solid fallback.

## 8. Calibration and statistics

- No runtime performance target (visual only). TARGET: DwmSetWindowAttribute called once at window creation, no per-frame cost.
- Contrast: all text on the card surface meets WCAG AA 4.5:1 against the darkest and lightest backdrop blend. TARGET, not yet measured.
- Test machine: standard dev workstation, Windows 11 and Windows 10 VMs. TARGET.

## 9. Test plan

### Unit tests (Go)
- TestDwmFallbackOnError: DwmSetWindowAttribute failure leaves window created and solid.
- TestBackdropAttributesApplied: constants and attribute values match the documented DWM values.
- TestComputeContentLayoutUnchanged: layout output identical with and without backdrop attributes (positions unaffected).
- TestWindows10Fallback: version-gated path skips DWM calls on Windows 10.

### Manual tests (Sam)
- Windows 11: window shows frosted backdrop, rounded corners, dark title bar, readable text.
- Windows 10: window looks identical to today (solid dark, square corners).
- DPI change and resize: no visual breakage, positions correct.
- Dark / light system theme: title bar follows dark mode setting.

## 10. Rollout and rollback

- No database changes, no migrations, no feature flag needed (visual only).
- Rollback: remove the DwmSetWindowAttribute calls and revert to the current solid look. The layout helper and paint code are unchanged, so rollback is low risk.
- Tested on a disposable copy: N/A (no schema change).

## 11. Acceptance criteria

1. docs/design/B-099-tray-modern-look.md exists with Status: DRAFT.
2. The design names the DWM attributes: DWMWA_SYSTEMBACKDROP_TYPE (Mica or Acrylic), DWMWA_WINDOW_CORNER_PREFERENCE (rounded), DWMWA_USE_IMMERSIVE_DARK_MODE (dark).
3. The design names the Windows 10 fallback (solid dark, square corners, default title bar).
4. The design explains how GDI painted content stays readable over the backdrop (opaque card surface, ClearType off if layered content is ever added).
5. The design states computeContentLayout from task 135 stays the single source of positions.
6. The design contains a step list small enough for single tasks (see section 12).
7. No code changes except this design file.
8. Review log section present; awaiting Sam approval before implementation tasks are created.

## 12. Step list (single tasks, implementation later)

1. Add dwmapi.dll lazy DLL and proc declaration for DwmSetWindowAttribute in cmd/ruru-tray/main_windows.go.
2. Add DWM constants: DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_ACRYLIC, DWMSBT_MICA, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DWMWA_USE_IMMERSIVE_DARK_MODE.
3. Apply backdrop type (Acrylic default), rounded corners, and dark mode in createWindow after the window handle exists, with error fallback to the solid look.
4. Verify the GDI card surface (colCardBg) is opaque and contrast is sufficient over Mica and Acrylic; adjust alpha or surface colour if needed.
5. Windows 10 fallback path: skip DWM calls when the attribute proc is unavailable or the call fails.
6. Add unit tests for fallback, attributes, and layout unchanged.
7. Run gofmt, go build, go vet, go test for cmd/ruru-tray.
8. Manual Sam review on Windows 11 and Windows 10.

## 13. Review log

- Gemini hostile review: pending
- Antigravity review: pending
- Claude verify: pending
- Sam: pending (Status: DRAFT, awaiting approval)
