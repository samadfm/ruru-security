<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Ruru Remote Desktop Binary Protocol (v1)

This document defines the binary message format relayed over WebSocket between a Ruru endpoint agent and the Ruru browser console through the Ruru server relay.

## Transport and session start

1. The admin starts a session with `POST /api/v1/clients/{clientID}/remote-sessions` using passkey step up. The server creates a session ID, a random 256 bit `session_key`, a 10 minute join expiry, and a signed command (`remote.session.start`) targeting the device.
2. The admin co-signs the `remote.session.start` command envelope and opens a binary WebSocket to `/api/v1/clients/{clientID}/remote-sessions/{sessionID}/ws`. Only the admin who created the session may join from the console.
3. On its policy check in, the agent verifies the signed `remote.session.start` command (rejecting unsigned, expired, or replayed commands).
4. For `attended` sessions, the agent shows the local tray consent prompt and ignores all remote input until the user clicks Accept. The user can click Disconnect now at any time.
5. The agent opens an outbound mTLS WebSocket to `/agent/v1/remote-sessions/{sessionID}/ws` with header `X-Ruru-Session-Key: <session_key>`.
6. The Ruru server pairs both sockets on `session_id` and relays binary frames only. Frame contents are never logged or stored.

## Framing rules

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
| `status` | `uint8` | 1 | `1` awaiting consent, `2` accepted, `3` denied, `4` ended |

## Planned next (not in this release)

The following capabilities are intentionally excluded from v1 and planned for a later release:

* Secure desktop support (UAC prompts and the Windows lock screen)
* Clipboard synchronisation
* File transfer
