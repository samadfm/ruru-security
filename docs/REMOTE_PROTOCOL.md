<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Ruru Remote Desktop Binary Protocol (v1)

This document defines the binary message format relayed over WebSocket between a Ruru endpoint agent and the Ruru browser console through the Ruru server relay, as well as the local Windows named pipe IPC channel between the session 0 agent service and the user session tray process.

## Transport and session start

1. The admin starts a session with `POST /api/v1/clients/{clientID}/remote-sessions` using passkey step up. The server creates a session ID, a random 256 bit `session_key`, a 10 minute join expiry, and a signed command (`remote.session.start`) targeting the device.
2. The admin co-signs the `remote.session.start` command envelope and opens a binary WebSocket to `/api/v1/clients/{clientID}/remote-sessions/{sessionID}/ws`. Only the admin who created the session may join from the console.
3. On its policy check in, the agent verifies the signed `remote.session.start` command (rejecting unsigned, expired, or replayed commands).
4. The agent opens an outbound mTLS WebSocket to `/agent/v1/remote-sessions/{sessionID}/ws` with header `X-Ruru-Session-Key: <session_key>`.
5. The Ruru server pairs both sockets on `session_id` and relays binary frames only. Frame contents are never logged or stored.
6. The session 0 `ruru-agent` service checks the active interactive console user (`WTSGetActiveConsoleSessionId` and `WTSQueryUserToken`). If no user is signed in, the agent sends `SessionStatus` `5` (`no_user_session`) and closes the session.
7. Otherwise, the service opens the local named pipe `\\.\pipe\ruru-remote-desktop` with a protected DACL granting full access to `SYSTEM` and read/write access exclusively to the signed in user's SID, and waits for `ruru-tray` (running in the user session) to connect. If the tray does not connect in time, the agent sends `SessionStatus` `6` (`tray_unavailable`) and closes the session.
8. For `attended` sessions, the agent sends `SessionStatus` `1` (`awaiting_consent`), shows the local tray consent prompt, and drops all remote input until the user clicks Accept. The user can click Disconnect now at any time, which ends the session from both the service and the tray side.

## Local service to tray IPC (Windows session 0 split)

Because Windows services run in session 0 and cannot capture or inject input into an interactive user desktop, `ruru-agent` keeps the outbound mTLS WebSocket, consent state, input validation, and rate limits, while `ruru-tray` performs GDI `BitBlt` screen capture, 64 by 64 JPEG tile diffing, and `SendInput` inside the logged in user's desktop session.

* Pipe path: `\\.\pipe\ruru-remote-desktop` (`PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, max 1 instance).
* Pipe ACL (SDDL): `D:P(A;;GA;;;SY)(A;;0x0012018b;;;<userSID>)`. Only `SYSTEM` and the active console user's numeric SID (`S-1-5-21-...` or `S-1-12-1-...`) are allowed. Broad groups (`AU`, `WD`, `BU`) are rejected.
* Mutual process verification: the service verifies the client's session ID matches the active console session and its token user SID matches `<userSID>`. The tray opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and verifies `GetNamedPipeServerProcessId` matches the `RuruAgent` Windows service PID before reading or writing.
* Framing: every IPC message is a 4 byte big endian unsigned `length` (`1` to `2 MiB`) followed by `length` payload bytes.
* Payloads reuse the v1 binary protocol opcodes below (`0x01` Frame from tray to service, `0x02` through `0x05` input events from service to tray, `0x06` `StatusEnded` in either direction) plus two local control opcodes:
  * `0x81` `CaptureRequest` (service to tray): 2 bytes `[0x81, flags]` where bit `0x01` requests a full keyframe.
  * `0x82` `CaptureError` (tray to service): `[0x82, utf8_reason]` when desktop capture fails in the user session.

## Framing rules (WebSocket)

* All integers are big endian unsigned unless noted as signed (`int16`).
* Every WebSocket binary message starts with a 1 byte `message_type`.
* Messages larger than the relay limit (2 MiB) or text frames are rejected and close the session.

## Message types

### `0x01` Frame (agent to console)

Screen updates are divided into 64 by 64 pixel tiles. Only tiles whose pixels changed since the previous frame are included, each encoded as JPEG (quality 60). Screen capture is capped at 10 frames per second.

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `type` | `uint8` | 1 | `0x01` |
| `width` | `uint16` | 2 | Full screen width in pixels |
| `height` | `uint16` | 2 | Full screen height in pixels |
| `tile_count` | `uint16` | 2 | Number of tiles following (max 4096) |

Followed by `tile_count` tile records:

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `x` | `uint16` | 2 | Tile left X coordinate in pixels |
| `y` | `uint16` | 2 | Tile top Y coordinate in pixels |
| `w` | `uint16` | 2 | Tile width in pixels (1 to 64) |
| `h` | `uint16` | 2 | Tile height in pixels (1 to 64) |
| `jpeg_len` | `uint32` | 4 | Byte length of the JPEG tile payload |
| `jpeg` | `bytes` | `jpeg_len` | Baseline JPEG bytes (quality 60) |

### `0x02` MouseMove (console to agent)

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `type` | `uint8` | 1 | `0x02` |
| `x` | `uint16` | 2 | Cursor X coordinate in remote screen pixels |
| `y` | `uint16` | 2 | Cursor Y coordinate in remote screen pixels |

### `0x03` MouseButton (console to agent)

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `type` | `uint8` | 1 | `0x03` |
| `button` | `uint8` | 1 | `0` left, `1` middle, `2` right |
| `down` | `uint8` | 1 | `1` button pressed, `0` button released |
| `x` | `uint16` | 2 | Cursor X coordinate in remote screen pixels |
| `y` | `uint16` | 2 | Cursor Y coordinate in remote screen pixels |

### `0x04` MouseWheel (console to agent)

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `type` | `uint8` | 1 | `0x04` |
| `delta_x` | `int16` | 2 | Horizontal scroll delta (wheel ticks) |
| `delta_y` | `int16` | 2 | Vertical scroll delta (positive up, negative down) |

### `0x05` KeyEvent (console to agent)

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `type` | `uint8` | 1 | `0x05` |
| `vk_code` | `uint16` | 2 | Windows virtual key code (`1` to `254`) |
| `down` | `uint8` | 1 | `1` key down, `0` key up |

### `0x06` SessionStatus (agent to console)

| Field | Type | Size (bytes) | Description |
|---|---|---|---|
| `type` | `uint8` | 1 | `0x06` |
| `status` | `uint8` | 1 | `1` awaiting consent, `2` accepted, `3` denied, `4` ended, `5` no user signed in, `6` tray app not running or desktop unavailable |

## Planned next (not in this release)

The following capabilities are intentionally excluded from v1 and planned for a later release:

* Secure desktop support (UAC prompts and the Windows lock screen)
* Clipboard synchronisation
* File transfer
