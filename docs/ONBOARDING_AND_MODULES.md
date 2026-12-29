# Ruru Onboarding, Clients and Security Modules

Owner: Claude. Version 0.1, 2026-12-01. Decision: ADR-025 (Sam's flow). Builds on `docs/PLATFORM.md` and `docs/PROTOCOL.md`.

## 1. Sam's flow, step by step

```
First start of Ruru Server
  1. Setup wizard: create the Owner account (MFA required), name this Ruru installation
  2. Create the first Client (for a business using Ruru for itself, this is their own company)
Client page
  3. Add devices: choose OS and group, download the installer made for this client
  4. Install the agent on devices; each device appears under this client only
Devices list
  5. Tick 1 or many devices (or a group), click Choose protection
  6. Tick security modules: Antivirus, EDR, USB control, Web protection, Firewall,
     Patching, Email security, XDR, ITDR, Data guard (each shows Included or Paid)
  7. Pick a policy template for each ticked module (Recommended, Strict, Custom)
  8. Click Apply
Agent
  9. Receives the signed policy, turns on only the ticked modules, reports status
 10. Console shows each module as On, Turning on, Needs attention, or Off
```

The agent binary always contains every module, but a module that is not turned on uses no CPU, no memory beyond its code, no event sessions and no timers (section 5).

## 2. Words used in the console

| Console word | Meaning | Technical name |
|---|---|---|
| Installation | 1 Ruru Server | Server |
| Client | A company protected by this Ruru Server | Tenant |
| Group | A set of devices inside a client, for example Laptops or Servers | Device group |
| Protection | The security modules turned on for a device | Module set |
| Rules | Settings for each module | Policy |
| Plan | What this client is allowed to use | Entitlement |

A business using Ruru for itself sees 1 client and can hide the client switcher. An IT provider sees all its clients.

## 3. Setup wizard (first start only)

1. Choose language and time zone.
2. Create the Owner account: email, strong password, then register a passkey or authenticator app (cannot be skipped).
3. Server address check: the wizard tests whether agents can reach the address it will put in installers.
4. Create the first client: name, country, contact email.
5. Optional: upload a licence file (Business or Provider edition). Without it, Community modules are available.
6. Finish: the Dashboard opens with a 3 step checklist: Add devices, Choose protection, Connect email.

The wizard is reachable only from the local machine or with a one time setup code printed in the Server log, so nobody on the network can claim a fresh Server before its owner does.

## 4. Modules, plans and entitlements

### 4.1 Modules

| Module | Device side | Server side | Status |
|---|---|---|---|
| Antivirus (Defender management, scans, quarantine) | Yes | Status, alerts | Released |
| Security score (posture) | Yes | Scores, reports | Released |
| EDR (detect and respond on device) | Yes | Alerts, cases, response | Released |
| USB control | Yes | Rules, approvals | Released |
| Web protection (DNS filtering) | Yes | Categories, lists | Released |
| Firewall | Yes | Rules | Released |
| Patching | Yes | Approvals, rings | Released |
| Inventory | Yes (always on, it is light) | Device and software list | Released |
| Email security | No | Microsoft 365 or Google connectors | Phase 4 |
| ITDR (identity) | Only on domain controllers | Identity connectors | Phase 4 |
| XDR (cross source cases) | No | Correlation engine | Phase 4 |
| Data guard | Yes | Reports | Phase 5 |
| MDR workflow | No | Queue, SLA, reports | Phase 4 |
| Password vault | No | Deploy, manage, audit | Preview (off by default) |
| Browser extension | No | Password vault, AI safe paste | Preview (off by default) |
| Ransomware restore | Yes | Audit | Preview (off by default) |
| Application control | Yes | Audit mode only | Preview (off by default) |
| Software install | Yes | Signed manifests only | Preview (off by default) |
| Mac agent enrollment | Yes | PKG, MDM | Beta (off by default) |

### 4.2 Three layers decide whether a module runs

1. **Installation licence:** which modules this Ruru Server may use at all. Community modules always; paid modules only with a valid signed licence file (`docs/BUSINESS.md` section 4).
2. **Client plan:** which modules this client may use, set by the installation Owner. An IT provider uses this to sell different packages to different clients, and the console counts devices per module per client for billing exports.
3. **Device protection:** which allowed modules are actually turned on for each device or group.

A module runs on a device only if all 3 layers allow it. The console never shows a tick box the plan does not allow; it shows the module greyed out with a short reason such as Not in this client's plan.

### 4.3 Which modules are paid

Sam decides the final split (ADR-025 updates ADR-022). Recommended split, to keep Ruru trusted as open source while earning from what businesses value most:

| Community (free) | Business and Provider (paid) |
|---|---|
| Antivirus management, Security score, Inventory, USB control, Firewall, basic EDR alerts | Email security, ITDR, XDR cases, automatic response playbooks, Data guard, MDR workflow, multi client Provider console, SSO with SAML, reports, high availability |
| Patching for Windows updates | Third party app patching with rings |
| Web protection with malware and phishing lists | Web protection categories for content filtering |

Preview and Beta features (off by default, enabled by Owner in Settings):
- Password vault
- Browser extension (published first for Microsoft Edge; managed devices via Edge enterprise policy)
- Ransomware restore (audit only in this release)
- Application control (audit mode only)
- Software install (only from manifests signed with the offline release key)
- Mac agent enrollment (Beta, via PKG or MDM)

There is no interactive remote shell in this release. Signed scripts remain as the way to run code on devices.

Important: under AGPL v3 anyone can remove a licence check from AGPL code. So paid modules must live in the separately licensed `ee/` code (ADR-022) and are only compiled into the official Business and Provider builds. The free build simply does not contain them.

## 5. How a module is turned on in the agent

Each module implements the same small interface:

```go
type Module interface {
    Name() string
    Start(ctx context.Context, policy json.RawMessage, deps Deps) error // idempotent
    Apply(policy json.RawMessage) error                                  // live update
    Stop(ctx context.Context) error                                      // releases everything
    Health() Health
}
```

* The **module manager** compares the new effective policy with the running set: starts newly ticked modules, applies changed settings, stops modules that were unticked.
* Stopping a module must release its ETW session, timers, goroutines, file handles and caches; a test checks that memory returns to the baseline after start and stop 100 times.
* Modules never talk to each other directly; they publish to and read from the agent's internal event bus, so turning 1 off never breaks another.
* Starting order and dependencies are declared (for example EDR needs the telemetry core; USB control does not).
* If a module crashes or exceeds its resource budget repeatedly, the manager stops it, reports Needs attention to the Server, and keeps all other modules running.

## 6. What the console shows

* **Device row:** name, user, OS, last seen, security score, and a small icon per module (On, Turning on, Needs attention, Off).
* **Choose protection screen:** large tick boxes with 1 line explanations in plain words, a template picker, and a summary of what will change before Apply (for example: 12 devices will turn on USB control and block storage devices).
* **Bulk changes** above 50 devices, or any change that turns protection off, need 2 person approval.

## 7. Console tasks

T-044 (Antigravity): add the setup wizard, Clients list and Client page, Add devices screen, Choose protection screen and module status icons to the console skeleton with mock data.
T-045 (Antigravity): `internal/agent/modules` manager and interface, with 2 sample modules wrapping existing posture and Defender status code, plus the start and stop memory test.
