# Ruru IPC Design v0.1

Owner: Claude. Task: T-005. Status: version 0.2, updated after Antigravity review MSG-0014. Implements ADR-006.

This is the only way any process talks to `ruru-core`. If a capability is not listed here, core does not offer it.

Version 1 assumes a single interactive user per PC. Shared PCs with Fast User Switching are supported for protection, but the console shows device wide data to any interactive user. Per user scoping arrives with the Hub (ADR-014).

## 1. Pipes

| Pipe | Full name | Allowed clients (SDDL) | Commands |
|---|---|---|---|
| User pipe | `\\.\pipe\ruru-user` | `D:P(A;;GA;;;SY)(A;;0x0012018b;;;IU)` | Tier 0 and Tier 1 |
| Admin pipe | `\\.\pipe\ruru-admin` | `D:P(A;;GA;;;SY)(A;;0x0012018b;;;BA)` | Tier 2 only |

Access mask `0x0012018b` is `FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES`. It deliberately excludes `FILE_CREATE_PIPE_INSTANCE` (`0x4`, the same bit as `FILE_APPEND_DATA`), so no non SYSTEM principal can create a rogue instance of a Ruru pipe. Never use `GW` or `GA` for anyone except SYSTEM.

Server rules:

1. Core creates the first instance of each pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` at service start, before any other component runs.
2. Pipes use `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS`.
3. Maximum 8 concurrent instances per pipe.
4. For every connection core records the client PID (`GetNamedPipeClientProcessId`), session ID and image path, and logs them on every Tier 1 and Tier 2 call.
5. Admin pipe: before each Tier 2 command core calls `ImpersonateNamedPipeClient`, opens the thread token, and requires all of: elevated token (`TokenElevation`), BUILTIN\Administrators enabled in `TokenGroups`, integrity level High or System (`TokenIntegrityLevel`). Then `RevertToSelf`. Any failure returns `E_NOT_ELEVATED`. An identification level token is enough for these checks.

Client rules:

1. Every client opens a Ruru pipe with `CreateFileW(..., SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)`. A rogue server can then never impersonate the client, even if it wins a race while core is restarting. This is mandatory for `ruru-elevate.exe`.
2. Before sending anything, the client verifies the server: it reads the `RuruCore` service PID from the Service Control Manager (`QueryServiceStatusEx`, which works for standard users) and compares it with `GetNamedPipeServerProcessId`. Mismatch or service not running means disconnect with no data sent.
3. The ui bridge never holds an admin pipe connection. A privileged action launches `ruru-elevate.exe` through UAC with a single request.
4. `ruru-elevate.exe` must show its own confirmation dialog after elevation, because the UAC prompt only shows the program name. The dialog states the exact action and target in plain language (for example: Stop the program invoice.exe, process 8124, started from Downloads), defaults to Cancel, and only then sends the Tier 2 request. Running at High integrity, it is protected from same user input spoofing by UIPI.

## 2. Message format

Each pipe message is 1 UTF-8 JSON object. Maximum size 1 MiB; larger messages are rejected with `E_TOO_LARGE` and the connection is closed.

Request:

```json
{ "v": 1, "id": "0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11", "cmd": "alerts.list", "args": { "status": "new", "limit": 50 } }
```

Response:

```json
{ "v": 1, "id": "0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11", "ok": true, "result": { } }
```

```json
{ "v": 1, "id": "0193a2c4-7f10-7c3a-9d2e-5b1f0a6c8e11", "ok": false, "error": { "code": "E_BAD_REQUEST", "message": "limit must be between 1 and 500" } }
```

Decoding rules:

* Unknown top level fields and unknown `args` fields are rejected (strict decoding).
* Duplicate keys at any level are rejected (Go `encoding/json` silently keeps the last one, so the decoder must check with a token pass first).
* Any data after the first JSON object is rejected.
* Maximum nesting depth is 8.
* `v` must be `1`. `id` must be a valid UUID. `cmd` must be in the table for this pipe.
* Each command has a Go struct with explicit limits; validation runs before any handler code.
* Error messages never include internal paths, stack traces or raw Windows error text.

Note: version 0.1 of the architecture mentioned a signed request envelope. It is dropped: any key the ui bridge holds is readable by same user malware, so a signature adds no security. Protection comes from pipe ACLs, tiers and the elevation check.

## 3. Commands

### Tier 0: read only (user pipe)

Heavy queries are rate limited so same user malware cannot exhaust CPU or memory across 8 pipe instances: `events.query` 10 per minute, `audit.list` and `alerts.list` 30 per minute, shared across all connections from the same client PID.

| Command | Args | Returns |
|---|---|---|
| `system.status` | none | Version, uptime, component health |
| `score.get` | none | Score out of 100 and per group scores |
| `posture.list` | `group` optional | Checks with state, reason and fix steps |
| `alerts.list` | `status` optional, `limit` 1 to 500, `cursor` optional | Alert summaries |
| `alerts.get` | `alert_id` | Full alert plus evidence events |
| `alerts.summary_for_ai` | `alert_id` | Redacted summary built by core for ruru-ai |
| `events.query` | `category`, `from`, `to` (max 24 hours), `limit` 1 to 1000 | RES events |
| `defender.status` | none | Defender state including Tamper Protection |
| `settings.get` | none | Current Ruru settings |
| `audit.list` | `limit` 1 to 500, `cursor` optional | Audit log entries |

### Tier 1: safe actions (user pipe)

These can be triggered by same user malware, so each one must be harmless if abused. Each is rate limited.

| Command | Args | Rate limit | Notes |
|---|---|---|---|
| `defender.scan_quick` | none | 1 per 10 minutes | Runs `MpCmdRun.exe -Scan -ScanType 1` |
| `defender.scan_full` | none | 1 per 6 hours | `-ScanType 2` |
| `defender.scan_custom` | `path` | 6 per 10 minutes | Canonicalises existing local file, folder, or drive root (`^[A-Za-z]:\\`), rejects UNC, `\\?\`/`\\.\` device paths, network drives, reparse points, and paths over 1024 chars; runs `MpCmdRun.exe -Scan -ScanType 3 -File <path>` with argv only (no shell) |
| `defender.update_signatures` | none | 1 per 30 minutes | `-SignatureUpdate` |
| `posture.rescan` | none | 1 per 5 minutes | |
| `alerts.acknowledge` | `alert_id` | 60 per minute | Marks as seen only. Acknowledged alerts stay in the active queue, shown exactly like new ones, until resolved through Tier 2. An acknowledgement from any client other than `ruru-ui-bridge` raises its own alert |
| `vault.scan_start` | none | 1 per hour | Core duplicates the calling user's token (rejecting session 0) and starts `%ProgramFiles%\Ruru\ruru-vault-worker.exe` with `CreateProcessAsUserW`, a clean environment block and no inherited handles except its result pipe. 1 active worker per user, otherwise `E_BUSY` |

### Tier 2: privileged actions (admin pipe, elevated token required)

| Command | Args | Notes |
|---|---|---|
| `guard.process_kill` | `pid`, `process_guid` | Both must match a live process, so a reused PID is never killed. Refuses protected targets (section 4) |
| `guard.file_quarantine` | `path`, `sha256` | Handle based procedure in section 5a, never path based |
| `guard.file_restore` | `quarantine_id` | Restores with `CREATE_NEW` only (never overwrites), and refuses if any parent folder is a reparse point |
| `guard.firewall_block_ip` | `remote_ip`, `direction`, `expires_hours` 1 to 720 or 0 for no expiry | Rule name prefix `Ruru:` |
| `guard.firewall_block_program` | `image_path` | Program must exist and must not be protected |
| `guard.firewall_unblock` | `rule_id` | Only rules created by Ruru |
| `guard.persistence_disable` | `persist_id` | Backs up the entry first |
| `guard.persistence_restore` | `persist_id` | |
| `guard.isolate_enable` | `confirm: true` | Blocks all traffic except loopback and DHCP. `isolate_expires_at` is stored in SQLite so the 24 hour auto expiry still happens after a reboot |
| `guard.isolate_disable` | none | |
| `defender.harden` | `setting` from allow list | Only changes that increase protection, for example turn on real time protection or set an ASR rule to Block. Returns `E_TAMPER_PROTECTED` with guidance if blocked |
| `posture.fix_apply` | `check_id` | Only checks whose fix is marked `strengthens: true` |
| `alerts.resolve` | `alert_id`, `note` | Removes the alert from the active queue |
| `alerts.mark_false_positive` | `alert_id`, `reason` | |
| `settings.set` | Typed settings object | For example opting a rule into automatic response |

### Never exposed

No command exists, on any pipe, for: disabling or weakening Defender, adding Defender exclusions, stopping or uninstalling Ruru, deleting or editing the audit log, loading rule bundles from an arbitrary path, running arbitrary programs or scripts, or reading arbitrary files. These are done by the user through Windows itself, or by the signed installer.

## 4. Protected targets

`guard.process_kill` and `guard.firewall_block_program` refuse:

* Process IDs 0 and 4, and the images `smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `lsass.exe`, `svchost.exe` when under `%SystemRoot%\System32`, plus `MsMpEng.exe`, `NisSrv.exe`, `MpDefenderCoreService.exe`, `SecurityHealthService.exe`
* Any Ruru process
* Any protected process (PPL) as reported by Windows

`guard.file_quarantine` refuses paths under `%SystemRoot%`, `%ProgramFiles%\Ruru`, `%ProgramData%\Ruru` and `%ProgramData%\Microsoft\Windows Defender`. These roots are resolved at runtime with `SHGetKnownFolderPath`, never hardcoded as `C:\`.

All protected root and image comparisons use the canonical path from `GetFinalPathNameByHandleW(h, VOLUME_NAME_DOS)` with the `\\?\` prefix removed and case folded. This defeats 8.3 short names such as `C:\PROGRA~1`.

## 5. Path rules

Raw input checks, before any cleaning. Reject if the path:

* Does not match `^[A-Za-z]:\\` (so no `\\?\`, `\\.\`, UNC `\\`, forward slash forms such as `//?/C:/`, or relative paths)
* Contains `/`, control characters, or a `..` segment
* Contains `:` anywhere after the drive letter (alternate data streams)
* Has any component ending in a space or a dot (Windows strips these silently)
* Has any component that is a reserved device name: `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, with or without an extension
* Exceeds 1024 characters

Then clean the path, open a handle, and compare the input with `GetFinalPathNameByHandleW` (prefix removed, case insensitive). A difference means a symlink or junction was involved and the request is rejected.

## 5a. Quarantine procedure

1. Open the file once with `FILE_FLAG_OPEN_REPARSE_POINT`, share mode read only (no write or delete sharing), access `GENERIC_READ | DELETE`.
2. Using that handle: confirm `FILE_ATTRIBUTE_REPARSE_POINT` is not set, `nNumberOfLinks == 1`, and the final path is not under a protected root.
3. Hash the content from that same handle and compare with the requested `sha256`. Mismatch returns `E_CONFLICT`.
4. Copy from the handle into `%ProgramData%\Ruru\quarantine\<quarantine_id>.bin`, encrypted with a per install key, ACL SYSTEM only.
5. Delete the original through the same handle with `SetFileInformationByHandle(FileDispositionInfoEx)`.
6. Record original path, hash, owner, time and alert ID.

## 6. Errors

| Code | Meaning |
|---|---|
| `E_BAD_REQUEST` | Malformed JSON, unknown field, failed validation |
| `E_UNKNOWN_CMD` | Command not offered on this pipe |
| `E_NOT_ELEVATED` | Tier 2 without an elevated Administrators token |
| `E_RATE_LIMIT` | Too many calls |
| `E_NOT_FOUND` | Target does not exist |
| `E_CONFLICT` | Target changed since it was observed (PID reuse, hash mismatch) |
| `E_PROTECTED_TARGET` | Target is on the protected list |
| `E_TAMPER_PROTECTED` | Windows blocked the change; guidance returned |
| `E_TOO_LARGE` | Message over 1 MiB |
| `E_BUSY` | Component busy, retry later |
| `E_INTERNAL` | Unexpected error, details only in the local log |

## 7. Audit

Every Tier 1 and Tier 2 call, allowed or denied, writes an audit entry and a RES `ruru` event: time, pipe, command, argument summary (no sensitive values), client PID, client image, user SID, elevation state, result code. The audit table is append only from code; there is no delete path.

## 8. Required tests

* Fuzz test for the request decoder (Go native fuzzing), including duplicate keys, trailing data and deep nesting.
* Lab test: a standard user process cannot create an extra instance of either pipe.
* Lab test: a client opening with `SECURITY_IDENTIFICATION` cannot be impersonated by a rogue server.
* Path tests for 8.3 names, trailing dots and spaces, reserved names and forward slash forms.
* Quarantine tests for hardlinks, reparse points and a file swapped during the operation.
* For every command: valid call, each invalid argument, unknown extra field, oversized message.
* Tier misuse: every Tier 2 command sent on the user pipe returns `E_UNKNOWN_CMD`; on the admin pipe without elevation returns `E_NOT_ELEVATED`.
* PID reuse test for `guard.process_kill`.
* Path rule tests including junction and ADS cases.
* Rate limit tests for every Tier 1 command.
