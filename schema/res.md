# Ruru Event Schema (RES) v0.1

Owner: Claude. Task: T-004. Status: version 0.1, revision 2 after Antigravity review MSG-0014.

RES is Ruru's own normalised event format. Every collector in ruru-sense converts raw telemetry into RES before anything else sees it. ruru-mind rules, the store and the console only ever read RES.

## 1. Conventions

* Encoding: JSON in transit and in the store, UTF-8.
* Field names: `snake_case`, lower case.
* Time: RFC 3339 in UTC with nanoseconds, for example `2026-12-01T03:40:12.123456789Z`.
* IDs: UUID version 7 strings (time ordered).
* Unknown or unavailable values are omitted, never set to empty strings.
* Every string field has a maximum length, counted in UTF-8 bytes. Longer values are truncated on a valid UTF-8 character boundary (never in the middle of a multi byte character) and the event gets the tag `truncated`.
* Reserved for the Hub (ADR-014): optional envelope fields `tenant_id` and `group_id`. Collectors never set them; only the Hub adds them when events leave the device.
* Paths are stored as the full Windows path in their original case, plus a lower case copy in `*_norm` fields for matching.

## 2. Common envelope (every event)

| Field | Type | Max | Required | Meaning |
|---|---|---|---|---|
| `res_version` | string | 8 | yes | Schema version, `0.1` |
| `event_id` | string | 36 | yes | UUID v7 |
| `time` | string | 35 | yes | When the event happened on the device |
| `ingest_time` | string | 35 | yes | When ruru-sense received it |
| `category` | enum | | yes | `process`, `file`, `network`, `dns`, `logon`, `persistence`, `defender`, `posture`, `ruru` |
| `action` | string | 32 | yes | Category specific verb, listed per category below |
| `outcome` | enum | | no | `success`, `failure`, `unknown` |
| `host` | object | | yes | See 2.1 |
| `user` | object | | no | See 2.2 |
| `process` | object | | no | The acting process, see 3 |
| `source` | object | | yes | See 2.3 |
| `tags` | array of string | 16 items, 32 each | no | Free labels such as `truncated`, `redacted` |

### 2.1 host

| Field | Type | Max |
|---|---|---|
| `id` | string | 36 |
| `name` | string | 255 |
| `os_build` | string | 32 |

`host.id` is a random UUID created at install time. It is not derived from hardware serials.

### 2.2 user

| Field | Type | Max |
|---|---|---|
| `sid` | string | 184 |
| `name` | string | 256 |
| `domain` | string | 256 |
| `is_admin` | bool | |

### 2.3 source

| Field | Type | Max | Example |
|---|---|---|---|
| `collector` | string | 32 | `etw_process`, `security_log`, `defender_wmi`, `persist_poll` |
| `provider` | string | 128 | `Microsoft-Windows-Kernel-Process` |
| `raw_id` | string | 32 | Provider event ID, for traceability |

## 3. process object

Used both as the main subject of `process` events and as the actor on other events.

| Field | Type | Max | Meaning |
|---|---|---|---|
| `guid` | string | 36 | Ruru process key, stable even when Windows reuses a PID. Recipe: UUID v5 with namespace `db5d9671-6077-468e-a60f-9828b9afb494` and name `<host.id>:<pid in decimal>:<start time as Unix nanoseconds in decimal>`. Every component must use exactly this recipe |
| `command_decoded` | string | 8192 | Decoded text of a PowerShell `-EncodedCommand` (or abbreviation) argument, after redaction, so rules can see what actually ran |
| `pid` | int | | Windows process ID |
| `start_time` | string | 35 | Process creation time |
| `image` | string | 1024 | Full path of the executable |
| `image_norm` | string | 1024 | Lower case copy |
| `name` | string | 260 | File name only |
| `command_line` | string | 8192 | After redaction (section 6) |
| `integrity` | enum | | `untrusted`, `low`, `medium`, `high`, `system` |
| `elevated` | bool | | Token is elevated |
| `session_id` | int | | Windows session |
| `sha256` | string | 64 | Filled lazily, may be missing |
| `signer` | object | | `{ "status": "valid" | "invalid" | "unsigned" | "unknown", "subject": string(256) }` |
| `parent` | object | | `{ "guid", "pid", "image", "name" }` |
| `user` | object | | Same shape as 2.2 |

## 4. Categories and actions

### 4.1 process
Actions: `start`, `end`.
Extra fields on `end`: `exit_code` (int).

### 4.2 file
Actions: `create`, `modify`, `delete`, `rename`.

| Field | Type | Max |
|---|---|---|
| `file.path` | string | 1024 |
| `file.path_norm` | string | 1024 |
| `file.old_path` | string | 1024 |
| `file.size` | int | |
| `file.sha256` | string | 64 |
| `file.extension` | string | 32 |
| `file.zone_id` | int | Mark of the Web zone, 3 means downloaded from the internet |
| `file.origin_url` | string | 2048 | From the Zone.Identifier stream. Only scheme, host, port and path are kept: user info (`user:pass@`), query string and fragment are always removed |

### 4.3 network
Actions: `connect`, `accept`, `listen`.

| Field | Type | Max |
|---|---|---|
| `net.direction` | enum | `outbound`, `inbound` |
| `net.protocol` | enum | `tcp`, `udp` |
| `net.local_ip` | string | 45 |
| `net.local_port` | int | |
| `net.remote_ip` | string | 45 |
| `net.remote_port` | int | |
| `net.remote_is_private` | bool | |

### 4.4 dns
Action: `query`.

| Field | Type | Max |
|---|---|---|
| `dns.query` | string | 253 |
| `dns.type` | string | 8 |
| `dns.status` | int | |
| `dns.answers` | array of string | 16 items, 256 each (IP addresses and names such as CNAME targets) |

### 4.5 logon
Actions: `logon`, `logoff`, `logon_failed`, `account_created`, `account_changed`, `group_member_added`, `privilege_used`.

| Field | Type | Max |
|---|---|---|
| `logon.type` | enum | `interactive`, `network`, `batch`, `service`, `unlock`, `remote_interactive`, `cached`, `other` |
| `logon.id` | string | 32 |
| `logon.source_ip` | string | 45 |
| `logon.workstation` | string | 256 |
| `logon.failure_reason` | string | 128 |
| `logon.target_user` | object | Same shape as 2.2 |
| `logon.group` | string | 256 |

### 4.6 persistence
Actions: `added`, `changed`, `removed`.

| Field | Type | Max |
|---|---|---|
| `persist.mechanism` | enum | `run_key`, `service`, `scheduled_task`, `startup_folder`, `wmi_subscription`, `winlogon`, `other` |
| `persist.location` | string | 1024 | Registry key, task path or folder |
| `persist.name` | string | 256 |
| `persist.target` | string | 8192 | Command or binary that will run, after redaction |
| `persist.old_target` | string | 8192 |

### 4.7 defender
Actions: `detection`, `remediation`, `setting_changed`, `status`, `scan_started`, `scan_finished`, `signature_updated`.

| Field | Type | Max |
|---|---|---|
| `defender.threat_name` | string | 256 |
| `defender.threat_id` | string | 32 |
| `defender.severity` | enum | `low`, `moderate`, `high`, `severe`, `unknown` |
| `defender.path` | string | 1024 |
| `defender.action_taken` | string | 64 |
| `defender.setting` | string | 128 |
| `defender.old_value` | string | 256 |
| `defender.new_value` | string | 256 |
| `defender.tamper_protected` | bool | |

### 4.8 posture
Actions: `checked`, `changed`.

| Field | Type | Max |
|---|---|---|
| `posture.check_id` | string | 32 |
| `posture.state` | enum | `pass`, `fail`, `unknown`, `not_applicable` |
| `posture.previous_state` | enum | Same values |
| `posture.expected` | string | 256 |
| `posture.actual` | string | 256 |
| `posture.weight` | int | 1 to 10 |

### 4.9 ruru (self events)
Actions: `started`, `stopped`, `config_changed`, `response_action`, `ipc_denied`, `rules_loaded`, `health`.

| Field | Type | Max |
|---|---|---|
| `ruru.component` | string | 32 |
| `ruru.detail` | string | 1024 |
| `ruru.command` | string | 64 | IPC command name, for `response_action` and `ipc_denied` |
| `ruru.client_pid` | int | |
| `ruru.client_image` | string | 1024 |

## 5. Alert object (produced by ruru-mind)

Alerts are not events; they reference events.

| Field | Type | Max | Meaning |
|---|---|---|---|
| `alert_id` | string | 36 | UUID v7 |
| `time` | string | 35 | When the rule fired |
| `rule_id` | string | 32 | For example `RURU-PROC-0001` |
| `rule_version` | int | | |
| `severity` | enum | | `info`, `low`, `medium`, `high`, `critical` |
| `title` | string | 128 | Short plain language title |
| `explanation` | string | 2048 | Plain language: what happened, why it matters |
| `attack_techniques` | array of string | 8 items | MITRE ATT&CK IDs, reference only |
| `evidence` | array of string | 64 items | `event_id` values |
| `status` | enum | | `new`, `acknowledged`, `resolved`, `false_positive` |
| `suggested_actions` | array of string | 8 items | IPC command names the user may choose |

## 6. Privacy and redaction

Processing order for every event, fixed:

1. Collector caps each raw string at 64 KiB.
2. Collector decodes PowerShell encoded commands into `process.command_decoded`.
3. Redactor runs on `command_line`, `command_decoded`, `persist.target` and `persist.old_target`.
4. Fields are truncated to their maximum length (truncating after redacting means a secret can never be cut in half and leak its first part).
5. The finished event goes to ruru-mind and to the store. Rules therefore always see the same redacted event that is stored, so detections are reproducible from stored data.

Redactor rules:

* Redact secret shaped values only: password and token style arguments (for example `-Password x`, `--token=x`, `/p:x`), `Authorization` and `Bearer` values, connection string `Password=` and `Pwd=` parts, URL user info, private key blocks, and known API key formats.
* Replace with `[REDACTED:<kind>:len=<n>]`, for example `[REDACTED:password:len=12]`, and add the tag `redacted`.
* Never blanket redact base64 or hex blobs: encoded payloads are evidence. They are decoded into `command_decoded` where possible and kept.

Other rules:

* ruru-vault never writes matched sensitive values into any event; only data type, count and a salted hash. The `vault` category arrives in RES v0.2 (Phase 4); T-014 does not implement it yet.
* Events never contain file contents.

## 7. Example

```json
{
  "res_version": "0.1",
  "event_id": "0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11",
  "time": "2026-12-01T03:40:12.123456789Z",
  "ingest_time": "2026-12-01T03:40:12.130002000Z",
  "category": "process",
  "action": "start",
  "outcome": "success",
  "host": { "id": "6f1c2a7e-0d4b-4c55-8f0e-2b9a1d7c3e40", "name": "HOME-PC", "os_build": "26100.2605" },
  "user": { "sid": "S-1-5-21-1111-2222-3333-1001", "name": "sam", "domain": "HOME-PC", "is_admin": false },
  "process": {
    "guid": "b7d1e9a0-3c2f-5a4b-9e8d-7f6a5b4c3d2e",
    "pid": 8124,
    "start_time": "2026-12-01T03:40:12.120000000Z",
    "image": "C:\\Users\\sam\\Downloads\\invoice.exe",
    "image_norm": "c:\\users\\sam\\downloads\\invoice.exe",
    "name": "invoice.exe",
    "command_line": "\"C:\\Users\\sam\\Downloads\\invoice.exe\"",
    "integrity": "medium",
    "elevated": false,
    "session_id": 1,
    "signer": { "status": "unsigned" },
    "parent": { "pid": 5520, "image": "C:\\Windows\\explorer.exe", "name": "explorer.exe" }
  },
  "source": { "collector": "etw_process", "provider": "Microsoft-Windows-Kernel-Process", "raw_id": "1" }
}
```

## 8. Versioning

* Adding optional fields: minor version bump (0.1 to 0.2).
* Renaming, removing or changing a field type: major version bump and a migration note in `docs/DECISIONS.md`.
