# Ruru Update System

Owner: Claude. Requested by Sam on 2026-12-01: how we push updates safely.

An update channel is the most valuable target an attacker can take over, because it reaches every Ruru user at once. Ruru therefore uses **The Update Framework (TUF)** through the open source **go-tuf v2** library (CNCF project). TUF is designed to stay safe even if the download server or 1 signing key is compromised.

## 1. What gets updated

| Type | Contents | How often | Restart needed |
|---|---|---|---|
| Content | Detection rules (RDL), posture checks, threat domain lists for web protection, AI knowledge and model catalogue | Daily or faster | No |
| Program | New Ruru version (signed MSI) | Monthly, plus urgent security fixes | Service restart only |
| Engine | Microsoft Defender signatures and engine | Handled by Windows | No |

## 2. How it works

1. Ruru publishes TUF metadata and files to a static location: GitHub Releases plus 1 mirror. No custom update server to hack.
2. `ruru-core` runs the TUF client: it checks signatures, versions and expiry on every metadata file, so old (rollback) or frozen updates are rejected.
3. Content bundles are applied atomically: new rules load into a staging area, pass validation and tests, then switch over. If anything fails, the previous bundle stays active.
4. Program updates: core downloads the MSI through TUF, checks its Authenticode signature matches the Ruru publisher, then installs it with Windows Installer. The old version is kept for 1 click rollback.

## 3. Keys

| Role | Key storage | Used for |
|---|---|---|
| Root | Offline, 2 of 3 hardware keys (Sam plus 2 trusted holders) | Signing which keys are trusted |
| Targets | Offline hardware key | Signing release files |
| Snapshot and timestamp | Online in the release pipeline | Proving freshness |
| Code signing certificate | Hardware token | Authenticode on binaries |

Losing an online key does not let anyone push malicious files, because targets are signed offline.

## 4. Channels and rollout

| Channel | Who | Purpose |
|---|---|---|
| Stable | Everyone by default | Tested releases |
| Beta | Volunteers | Early testing |
| Lab | Our test VMs only | Every build |

Program updates roll out in stages: 5 percent of devices, then 25, then 100 percent, each after 48 hours with no crash or false positive spike (only measured if the user opted into anonymous health stats; otherwise based on beta feedback).

## 5. User control

* Content updates: automatic by default, can be paused.
* Program updates: user chooses automatic, ask first, or manual.
* Offline mode: updates can be loaded from a USB stick or file, still verified by TUF.
* The Hub (Phase 8) can act as a local update mirror and approve versions for a whole family or business.
