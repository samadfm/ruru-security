# Ruru Agent Performance Design

Owner: Claude. Version 0.1, 2026-12-01. Decision: ADR-026. Sam's requirement: the agent must be very light and never slow the user's computer.

## 1. Budget

Measured on the lab VM `ruru-win11-hard` (4 vCPU, 8 GB RAM) with all Community modules on. CI fails a release that exceeds any limit.

| Measure | Idle target | Busy limit (hard) |
|---|---|---|
| Memory (all Ruru processes) | under 60 MB | 150 MB, enforced by a Job Object |
| CPU average over 5 minutes | under 1 percent of 1 core | 5 percent average; any single burst over 25 percent for more than 10 seconds is throttled |
| Disk writes | under 5 MB per hour | queue capped at 500 MB total |
| Network | under 20 MB per day with typical office use | uploads shaped and batched |
| Start time | ready in under 3 seconds | |
| Installer size | under 40 MB | |

## 2. Lessons from existing agents

* osquery runs a separate watchdog process that kills the worker when it passes CPU or memory limits, with a restrictive level of about 100 MB and 18 percent CPU. Even so, users report short spikes above the configured CPU limit, because a watchdog reacts after the fact. Ruru therefore uses both: the operating system enforces hard limits up front (Job Objects on Windows, cgroups v2 on Linux), and the updater acts as a watchdog that restarts or rolls back.
* Microsoft's guidance on ETW: filtering at the provider by keyword and level, or by process name, has almost no performance cost, while events from kernel providers must be filtered after collection. Ruru turns on only the keywords each enabled rule needs, and drops unneeded events at the first stage.
* Microsoft's own security team handles very high ETW volumes by filtering in the native layer and running simple detection rules on the device instead of forwarding everything. Ruru detects on the device and sends alerts plus small summaries, not raw streams.
* Wazuh's agent stays light because it mostly forwards events and leaves analysis to the manager. Ruru takes the opposite trade for detection (on device, so it works offline), and keeps it cheap with the rule limits in `docs/RDL.md` (no regex, bounded state).
* Staging every event to an on disk database costs CPU and IO; Ruru keeps events in memory ring buffers and writes only alerts and batches to the offline queue.

## 3. Techniques

1. **Modules off means zero cost** (`docs/ONBOARDING_AND_MODULES.md` section 5).
2. **Go runtime:** `GOMEMLIMIT` set to 80 percent of the Job Object limit so the garbage collector works harder before the hard limit is reached; `GOGC` tuned in the lab; `GOMAXPROCS` capped at 2.
3. **Process priority:** below normal CPU priority, low IO priority, efficiency mode on Windows 11 for background work.
4. **Idle awareness:** full scans, inventory refresh and posture runs wait until the user is idle or the device is on AC power; on battery they slow down; nothing heavy runs during full screen apps or presentations.
5. **Caching:** file verdicts cached by file id plus size plus last write time; hashes computed once and reused; Authenticode results cached.
6. **Event pipeline:** fixed size ring buffers; under pressure, repeated events are aggregated into counts (for example 400 file writes by the same process in 1 second become 1 summary event); alerts are never dropped.
7. **Network:** delta inventory (only changes), compressed batches, policy sent as full effective document only when its version changes, HTTP/2 keepalive instead of polling.
8. **Scanning:** delegate file scanning to Microsoft Defender; YARA X scanning only on demand or for new executables, with file size limits and a time budget per file.
9. **VDI and servers:** a server profile that turns off user experience features; a VDI profile that avoids work duplicated across many virtual desktops.

## 4. Measuring it

* `ruru-agent --selftest-perf` replays a recorded event storm (software install, backup job, compile) and reports memory, CPU and dropped event counts.
* The lab runs a 30 minute idle test and a 30 minute busy test for every release candidate and stores the results in `docs/perf/`.
* The agent reports its own memory and CPU in every heartbeat; the console shows any device where Ruru exceeds its budget, so problems are visible immediately in real fleets.
