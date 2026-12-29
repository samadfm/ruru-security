# Ruru Integration API

Ruru is fully API driven. Everything the console can do, the API can do, because the console itself is just a client of this API.

## Base URL

```
https://<your-ruru-server>:9443/api/v1
```

The API is served on the Console port (9443) with the same TLS certificate. It is **not** on the agent port (8443).

## Authentication

### Console (browser)

Session cookie (`__Host-ruru_session`), CSRF token, Origin and Fetch Metadata checks. Not for integrations.

### Integrations: API Tokens

1. In the console, go to **Settings → API tokens** (Expert mode, Owner or MSP Admin).
2. Click **Create token**.
3. Choose **scopes** (see below).
4. Set **expiry** (default 90 days).
5. Click **Create** (passkey step up).
6. **Copy the token immediately** — it is shown only once. Stored only as a hash.

Use the token in the `Authorization` header:

```
Authorization: Bearer <token>
```

### Scopes

| Scope | Description |
|-------|-------------|
| `read:status` | Server health, version, basic status |
| `read:alerts` | List and get alerts |
| `write:alerts` | Acknowledge, resolve alerts |
| `read:events` | Query RES events (process, file, network, etc.) |
| `read:metrics` | Prometheus `/metrics` endpoint |
| `read:devices` | Device inventory, posture, software, patches |
| `read:policies` | Policy documents and effective policies |
| `action:tier1` | Safe actions: scan, patch, collect diagnostics, refresh policy |

**Tier 2 actions (isolate, kill, quarantine, firewall changes, weakening protection) are never available to API tokens.** They always require the elevated confirmation flow in the console with passkey step up.

### Token binding

- **Default**: Loopback only (127.0.0.1). The API is only reachable from the server itself.
- **Expert setting**: Listen on LAN with HTTPS. Requires a certificate you provide, plus an allow list of client IPs. Configured in **Settings → API → Network binding**.

### Rate limits

Per token, per minute:
- Read endpoints: 120 requests/minute
- Write endpoints: 30 requests/minute
- Event queries: 10 requests/minute (can return large payloads)

Exceeding returns `429 Too Many Requests` with `Retry-After` header.

## REST API endpoints

### Status and health

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/status` | `read:status` | Version, uptime, database, CA, agent listener |
| `GET` | `/healthz` | none | Kubernetes liveness probe (no auth) |

### Installation (MSP level)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/installation` | `read:status` | Installation info, edition, licence |
| `GET` | `/installation/clients` | `read:status` | List all Clients (MSP Admin only) |
| `GET` | `/installation/admins` | `read:status` | List all admins (Owner only) |
| `GET` | `/installation/api-tokens` | `read:status` | List API tokens (Owner only) |

### Clients

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/clients` | `read:devices` | List Clients you have access to |
| `GET` | `/clients/{id}` | `read:devices` | Client details |
| `GET` | `/clients/{id}/devices` | `read:devices` | List devices in Client |
| `GET` | `/clients/{id}/groups` | `read:devices` | List device groups |
| `GET` | `/clients/{id}/policies` | `read:policies` | List policies |
| `GET` | `/clients/{id}/policies/{pid}` | `read:policies` | Policy document |
| `GET` | `/clients/{id}/alerts` | `read:alerts` | List alerts |
| `GET` | `/clients/{id}/alerts/{aid}` | `read:alerts` | Alert details |
| `POST` | `/clients/{id}/alerts/{aid}/acknowledge` | `write:alerts` | Acknowledge alert |
| `POST` | `/clients/{id}/alerts/{aid}/resolve` | `write:alerts` | Resolve alert |
| `GET` | `/clients/{id}/score` | `read:status` | Security score summary |
| `GET` | `/clients/{id}/reports` | `read:status` | Available reports |

### Devices

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/devices` | `read:devices` | List devices (filtered by your access) |
| `GET` | `/devices/{id}` | `read:devices` | Device details |
| `GET` | `/devices/{id}/inventory` | `read:devices` | Hardware, software, network, users |
| `GET` | `/devices/{id}/posture` | `read:devices` | Posture checks and score |
| `GET` | `/devices/{id}/patches` | `read:devices` | Missing and installed patches |
| `GET` | `/devices/{id}/effective-policy` | `read:policies` | Merged effective policy |
| `POST` | `/devices/{id}/actions/scan-quick` | `action:tier1` | Start quick scan |
| `POST` | `/devices/{id}/actions/scan-full` | `action:tier1` | Start full scan |
| `POST` | `/devices/{id}/actions/refresh-policy` | `action:tier1` | Force policy refresh |
| `POST` | `/devices/{id}/actions/collect-diagnostics` | `action:tier1` | Collect diagnostics bundle |

### Events (RES)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/events` | `read:events` | Query events with filters |
| `GET` | `/events/{id}` | `read:events` | Single event details |

**Query parameters for `/events`:**
- `category`: `process`, `file`, `network`, `dns`, `usb`, `registry`, `defender`, `email`, `identity`
- `device_id`: Filter by device
- `from`, `to`: ISO 8601 timestamps
- `limit`: Max results (default 100, max 1000)
- `cursor`: Pagination cursor

### Alerts

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/alerts` | `read:alerts` | List alerts with filters |
| `GET` | `/alerts/{id}` | `read:alerts` | Alert details |
| `POST` | `/alerts/{id}/acknowledge` | `write:alerts` | Acknowledge |
| `POST` | `/alerts/{id}/resolve` | `write:alerts` | Resolve |

**Query parameters for `/alerts`:**
- `status`: `new`, `acknowledged`, `resolved`
- `severity`: `critical`, `high`, `medium`, `low`
- `client_id`: Filter by Client
- `device_id`: Filter by device
- `from`, `to`: Date range
- `limit`, `cursor`: Pagination

### Policies

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `GET` | `/policies` | `read:policies` | List policies |
| `GET` | `/policies/{id}` | `read:policies` | Policy document (JSON) |
| `GET` | `/policies/{id}/effective` | `read:policies` | Effective policy for a device/group |

### Enrollment (for building custom installers)

| Method | Path | Scope | Description |
|--------|------|-------|-------------|
| `POST` | `/enrollment-tokens` | `action:tier1` | Create enrollment token |
| `GET` | `/enrollment-tokens` | `read:devices` | List tokens |
| `DELETE` | `/enrollment-tokens/{id}` | `action:tier1` | Revoke token |

## Metrics (Prometheus)

**Endpoint:** `GET /metrics` (requires `read:metrics` scope, or no auth if enabled on loopback)

**Format:** Prometheus text exposition format.

**Key metrics:**

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `ruru_server_up` | Gauge | — | 1 if server healthy |
| `ruru_server_version` | Gauge | `version` | Server version info |
| `ruru_client_devices_total` | Gauge | `client_id`, `client_name` | Device count per Client |
| `ruru_device_score` | Gauge | `client_id`, `device_id`, `device_name` | Security score (0–100) |
| `ruru_device_online` | Gauge | `client_id`, `device_id` | 1 if heartbeat < 3 min ago |
| `ruru_alerts_total` | Counter | `client_id`, `severity`, `status` | Alert counts |
| `ruru_patch_missing_total` | Gauge | `client_id`, `device_id`, `severity` | Missing patches |
| `ruru_defender_state` | Gauge | `client_id`, `device_id`, `feature` | Defender feature on/off |
| `ruru_agent_version` | Gauge | `client_id`, `device_id`, `version` | Agent version |
| `ruru_db_connections` | Gauge | — | Active PostgreSQL connections |
| `ruru_http_requests_total` | Counter | `method`, `path`, `status` | HTTP request counts |
| `ruru_http_request_duration_seconds` | Histogram | `method`, `path` | Request latency |

**Grafana dashboards:** Pre built dashboards available in `grafana/dashboards/` (to be published).

## Event export (SIEM)

Stream RES events and alerts to a SIEM.

### Configuration

1. Go to **Settings → Integrations → Event export**.
2. Choose **Format**: JSON Lines, Syslog (RFC 5424), or CEF.
3. Enter **Destination**: Host, port, protocol (TCP/TLS/UDP).
4. For TLS: Upload CA certificate, client certificate, and key.
5. Choose **Categories**: Which event categories to export.
6. Click **Test connection** (Owner passkey step up).
7. Click **Enable**.

### JSON Lines format

One JSON object per line, newline delimited:

```json
{"timestamp":"2026-12-10T10:30:00Z","category":"process","event_type":"create","device_id":"dev-123","client_id":"cli-456","data":{"pid":1234,"image_path":"C:\\Windows\\System32\\cmd.exe","command_line":"cmd /c whoami"}}
```

### Syslog (RFC 5424)

Structured data elements for RES fields.

### CEF

Common Event Format for ArcSight, Splunk, etc.

## Webhooks

Receive signed HTTP POSTs for alerts and score changes.

### Configuration

1. Go to **Settings → Integrations → Webhooks**.
2. Click **Add webhook**.
3. Enter:
   - **URL** (HTTPS only, no localhost/private IPs unless explicitly allow listed)
   - **Secret** (used for HMAC SHA-256 signature, shown once)
   - **Events**: `alert.created`, `alert.acknowledged`, `alert.resolved`, `score.changed`, `device.online`, `device.offline`
   - **Clients**: Which Clients (for MSP) or `all`
4. Click **Test** (sends a test payload).
5. Click **Save** (Owner passkey step up).

### Payload

```json
{
  "event": "alert.created",
  "timestamp": "2026-12-10T10:30:00Z",
  "client_id": "cli-456",
  "client_name": "Acme Corp",
  "data": {
    "alert_id": "alt-789",
    "severity": "high",
    "title": "Suspicious process execution",
    "device_name": "laptop-01",
    "device_id": "dev-123"
  }
}
```

### Signature verification

```
X-Ruru-Signature: sha256=<hex>
X-Ruru-Timestamp: <unix-timestamp>
```

Verify: `HMAC_SHA256(secret, timestamp + "." + body) == signature`

Reject if timestamp > 5 minutes old (prevents replay).

### Retries

- Exponential backoff: 1m, 2m, 4m, 8m, 16m, 32m (max 1 hour)
- Max 10 attempts
- `Retry-After` header respected
- No redirects followed
- Private/loopback IPs refused unless allow listed (SSRF protection)

## MCP Server (Model Context Protocol)

Lets AI assistants (Claude, Gemini, etc.) query Ruru through the Model Context Protocol.

### Status

**Phase 1 (read only):** Devices, posture scores, alerts, software, patches, reports.
**Phase 2 (actions):** Scan, patch, install, uninstall, isolate — each becomes a pending signed command requiring human approval in console with passkey step up.

### Configuration

1. Go to **Settings → Integrations → MCP**.
2. Click **Enable MCP** (Owner passkey step up).
3. Choose **Transport**: `stdio` (local) or `streamable-http` (remote).
4. For remote: Configure OAuth 2.1 with PKCE against Ruru's own sign in.
5. Create **MCP tokens** per Client with scopes: `read:status`, `read:alerts`, `read:events`, `read:devices`, `read:reports`.
6. Copy the connection details for your AI client.

### Transports

| Transport | Use case | Auth |
|-----------|----------|------|
| `stdio` | Claude Desktop, Claude Code, local tools | Local token file |
| `streamable-http` | Remote AI agents, web apps | OAuth 2.1 + PKCE |

### Security

- **Read only in Phase 1**. No actions possible.
- **All device text is untrusted**. Tool results mark it as data, cap length, strip control characters (limits prompt injection).
- **Every MCP call audited** with token ID, tool, tenant, outcome.
- **Tokens are per tenant**, scoped by tool group, have expiry, revocable.
- **RLS applies** as for any API call.

## OpenAPI specification

The full OpenAPI 3.1 specification is at:

```
https://<your-ruru-server>:9443/api/openapi.yaml
```

Or download from the console: **Settings → API → Download OpenAPI spec**.

## Versioning

- Current version: `v1`
- Breaking changes only in a new version path (`/api/v2/`)
- Minor additions (new fields, new endpoints) in `v1` without version bump
- Deprecated endpoints marked in OpenAPI spec and console, removed in next major version

## Error format

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid query parameter: 'from' must be ISO 8601",
    "details": {"field": "from", "expected": "ISO 8601 timestamp"}
  }
}
```

**Common error codes:**
- `UNAUTHORIZED` — Invalid or missing token
- `FORBIDDEN` — Token lacks required scope
- `NOT_FOUND` — Resource not found or not in your tenant
- `VALIDATION_ERROR` — Request validation failed
- `RATE_LIMITED` — Too many requests
- `INTERNAL_ERROR` — Server error (check audit log)

## Examples

### Get all devices with low security score (cURL)

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://ruru.example.com:9443/api/v1/devices" | \
  jq '.devices[] | select(.score < 70) | {name: .name, score: .score, client: .client_name}'
```

### Acknowledge all new critical alerts (Python)

```python
import requests

headers = {"Authorization": f"Bearer {TOKEN}"}
resp = requests.get("https://ruru.example.com:9443/api/v1/alerts",
                    params={"status": "new", "severity": "critical"},
                    headers=headers)
for alert in resp.json()["alerts"]:
    requests.post(f"https://ruru.example.com:9443/api/v1/alerts/{alert['id']}/acknowledge",
                  headers=headers)
```

### Export events to file (last 24 hours)

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://ruru.example.com:9443/api/v1/events?from=2026-12-09T00:00:00Z&to=2026-12-10T00:00:00Z&limit=10000" \
  > events.jsonl
```

## SDKs and clients

| Language | Package | Status |
|----------|---------|--------|
| Go | `github.com/ruru-security/ruru-go` | Planned |
| Python | `ruru-python` | Planned |
| TypeScript | `@ruru/security-api` | Planned |
| PowerShell | `Ruru.Api` module | Planned |

Community contributions welcome.

## Support

- **Documentation**: This page, OpenAPI spec
- **Issues**: GitHub Issues (tag `api`)
- **Discussions**: GitHub Discussions
- **Security**: See [SECURITY.md](../SECURITY.md)