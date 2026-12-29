# Ruru Posture Check Format v0.3

Owner: Claude. Task: B-051 phase 1. Version 0.3 adds owner friendly wording for health rules.

Each posture check is 1 YAML file in `posture/checks/`, named after its ID. Checks are declarative: they describe what to read and what value is expected. They can never contain scripts or commands. This keeps the catalogue safe to load inside `ruru-core` and easy for anyone to audit.

## 1. Fields

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | `RURU-POS-0000` format, never reused |
| `version` | int | yes | Bump when logic changes |
| `title` | string, max 80 | yes | Plain language, written as the good state |
| `plain_title` | string, max 60 | no | Short wording for a small business owner |
| `business_risk` | string, max 280 and 2 sentences | no | What may happen to the business when this check fails |
| `group` | enum | yes | `protection`, `updates`, `accounts`, `network`, `data`, `backup` |
| `weight` | int 1 to 10 | yes | Importance in the score |
| `platforms` | list | yes | `windows10`, `windows11`, `linux` |
| `probe` | object | yes | How to read the current value (section 2) |
| `expect` | object | yes | What a pass looks like (section 3) |
| `on_probe_error` | enum | yes | `unknown` or `not_applicable` |
| `requires` | list | no | Preconditions; if any is false the check returns `not_applicable`. v0.2 values: `defender_is_active_av` (Defender is the active antivirus, not replaced by another product registered in `ROOT\SecurityCenter2`) |
| `reason` | string, max 600 | yes | Why it matters, plain language |
| `fix.manual` | list of string | yes | Steps the user can follow in Windows |
| `fix.automatic` | enum | yes | `none` or `ipc`. With `ipc`, the fix is looked up by `check_id` in a hardcoded Go fix table; YAML can never name an IPC command or arguments |
| `fix.strengthens` | bool | yes | Must be `true` for `posture.fix_apply` to allow it |
| `fix.tamper_sensitive` | bool | no | Change may be blocked by Tamper Protection |
| `references` | list of string | no | Titles of public guidance used as background |
| `tests` | list | yes | Fixtures for unit tests (section 5) |

## 2. Probe types

Only these probe types exist. Adding a type needs an ADR and code review.

Loader safety rules:
* `namespace` must be in the allow list: `ROOT\Microsoft\Windows\Defender`, `ROOT\StandardCimv2`, `ROOT\CIMV2`, `ROOT\SecurityCenter2`.
* `class`, `property` and every `where` key must match `^[A-Za-z_][A-Za-z0-9_]*$`.
* `where` values are escaped as WQL string literals; only equality is supported.
* `wmi_all` returning 0 instances evaluates to `on_probe_error`, never a vacuous pass.
* Avoid slow WMI classes (for example `Win32_OptionalFeature`, which can trigger heavy servicing activity); use a registry probe or a builtin instead.

| Type | Fields | Reads |
|---|---|---|
| `wmi_property` | `namespace`, `class`, `property`, optional `where` (simple equality only) | A WMI property through COM |
| `wmi_all` | same as above | Every instance; `expect` applies to all of them |
| `registry_value` | `hive` (`HKLM` only), `path`, `name` | A registry value. Missing value returns `missing` |
| `builtin` | `name` | A named Go function in `internal/posture/builtin`, reviewed code only |

Linux checks may use these reviewed builtins: `linux_pending_security_updates`
(integer), `linux_unattended_upgrades` (boolean), `linux_firewall_active`
(boolean), `linux_ssh_permit_root_login` (string),
`linux_ssh_password_authentication` (string), and `linux_reboot_required`
(boolean). Checks only run when `platforms` includes the running operating
system; checks for other systems are omitted from results and scoring.

## 3. Expect operators

| Operator | Value | Meaning |
|---|---|---|
| `equals` | scalar | Exact match |
| `not_equals` | scalar | |
| `in` | list | Value is in the list |
| `lte` / `gte` | number | Numeric comparison |
| `true` / `false` | none | Boolean |
| `missing_is` | `pass` or `fail` | Optional, how to treat a missing registry value |

## 4. Scoring

* Each check returns `pass`, `fail`, `unknown` or `not_applicable`.
* Group score and total score: `round(100 * sum(weight of pass) / sum(weight of pass and fail))`.
* `unknown` and `not_applicable` are left out of the maths but shown to the user, and more than 3 `unknown` results show a warning that the score is incomplete.

## 5. Tests

Each check lists fixtures. The test harness feeds the fixture value to the evaluator instead of reading the real machine.

```yaml
tests:
  - given: true
    want: pass
  - given: false
    want: fail
```

Every check needs at least 1 pass fixture and 1 fail fixture. Checks with a registry probe also need a `missing` fixture.
