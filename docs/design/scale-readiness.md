<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Scale Readiness: 5000 devices, 2 server instances

Status: APPROVED

## Part A: Heartbeat and policy poll - current measurements

### Policy poll (GET /agent/v1/policy)

Current database transactions (each runs in its own `InTenants` call = 1 read transaction):

1. `AgentCertStatus` - SELECT from devices JOIN device_certs (1 read tx)
2. `GetDevice` - SELECT from devices + software_inventory (1 read tx)
3. `ListUSBExceptions` - SELECT from usb_exceptions (1 read tx)
4. `GetFeatureFlags` - SELECT from feature_flags (1 read tx)
5. `GetInstallationMeta` - SELECT from installation_meta (1 read tx)
6. `GetLatestCommandCRL` - SELECT from command_crls (1 read tx)
7. `OfferRelease` → `GetClientRolloutPolicy` + `ListAgentReleases` + `ListDevices` (3 read tx)
8. `OfferPendingCommands` → `ListPendingDeviceCommands` (1 read tx)

**Total: 9 read transactions per policy poll**

Round trips: 1 HTTP request, 9 sequential database round trips.

### Heartbeat (POST /agent/v1/heartbeat)

Current database transactions:

1. `AgentCertStatus` - SELECT from devices JOIN device_certs (1 read tx)

**Total: 1 read transaction per heartbeat**

Round trips: 1 HTTP request, 1 database round trip.

### Report (POST /agent/v1/report)

Current database transactions:

1. `AgentCertStatus` - SELECT from devices JOIN device_certs (1 read tx)
2. `UpsertDevice` - UPDATE devices + INSERT INTO device_score_history + INSERT INTO software_inventory + INSERT INTO detections (1 write tx)

**Total: 1 read + 1 write transaction per report**

## Part A: Target after optimization

- Policy poll: **at most 1 read transaction** (with ETag conditional fetch returning 304 when unchanged)
- Heartbeat: **at most 1 write transaction** (heartbeat currently does 0 writes, only 1 read for authentication)

### Optimization implemented

**ETag-based conditional fetch for `/agent/v1/policy`:**
- Server computes ETag as SHA-256 of stable policy fields (excluding `ServerUTC` which changes every request)
- Agent sends `If-None-Match` header with cached ETag
- Server returns `304 Not Modified` with zero database writes when ETag matches
- Server returns `200 OK` with new ETag when policy changed or ETag invalid
- Agent caches policy and ETag, returns cached policy on 304

**Tests added:**
- `TestPolicyETagConditionalFetch` - verifies 200 then 304, changed policy gives 200, bad ETag gives 200
- `TestPolicyETagExcludesServerUTC` - verifies ETag stability despite ServerUTC changes
- `TestClientPolicyETagCaching` - verifies agent caches ETag and handles 304
- `TestClientPolicyBadETag` - verifies bad ETag results in 200 with full policy

## Part B: Background jobs - current inventory

Scheduled jobs found in the server codebase:

1. **Monitor evaluator** (`cmd/ruru-server/server.go`) - runs every 5 minutes, calls `MonitorEvaluator.EvaluateAll()`
2. **Monthly report generator** (`internal/server/api/reports.go:2085`) - `RunScheduledReports()` - now scheduled hourly
3. **Exposure scans** (`internal/server/api/exposure.go:862`) - `RunScheduledExposureChecks()` - now scheduled hourly

Jobs that need advisory locking (all now wrapped with `pg_try_advisory_lock`):
1. Monitor evaluator (5 min interval)
2. Scheduled reports (hourly)
3. Scheduled exposure checks (hourly)

### Advisory lock implementation

Created `internal/server/joblock` package with:
- `TryLock` / `RunWithLock` for one-off job execution with advisory lock
- `PeriodicRunner` for recurring jobs with advisory lock
- Stable 64-bit lock keys derived from job names using FNV-1a hash
- Pattern matches `cmd/ruru-server/migrate.go` advisory lock usage

**Tests added:**
- `TestAdvisoryLockPreventsConcurrentRun` - verifies two runners on same DB run job only once
- `TestPeriodicRunnerAdvisoryLock` - verifies two periodic runners don't execute concurrently

## Part C: Connection pool - current settings

Current pgxpool settings in `internal/serverdb/serverdb.go`:

```go
cfg.MaxConns = 25 (configurable via RURU_DB_MAX_CONNS env var, default 25)
cfg.MinConns = 5
cfg.MaxConnLifetime = 30 * time.Minute
cfg.MaxConnIdleTime = 5 * time.Minute
cfg.HealthCheckPeriod = 1 * time.Minute
```

`MaxConns` is now configurable via `RURU_DB_MAX_CONNS` environment variable with a safe default of 25.

PostgreSQL `max_connections` must be at least `2 * MaxConns * server_instances`.
For 2 server instances with MaxConns=25: `2 * 25 * 2 = 100` connections minimum.
For 2 server instances with MaxConns=50: `2 * 50 * 2 = 200` connections minimum.

This ensures each server instance has enough connections for its pool plus headroom for other consumers (migrations, backups, etc.).