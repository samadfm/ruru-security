# B-094 Version visibility and safe upgrade

Status: APPROVED 2026-12-16 07:25 by Claude (small, low risk, Sam asked for it on 2026-12-15)

## 1. Problem
Sam upgrades his live PC and cannot see which build runs. The server and agent report 0.1.0-dev always. On 2026-12-15 an upgrade also failed half way and left services stopped with no rollback. Both hurt trust.

## 2. Measured baseline (2026-12-16)
- ruru-server --version and ruru-agent --version print 0.1.0-dev for every build (observed after the 15 Dec upgrade).
- upgrade-local.ps1 overwrites binaries and console files without a copy, starts the tray before migrate, and leaves services stopped when migrate fails (Antigravity upgrade review, findings file findings-UPGRADE-ed5b7f2.md).
- No console page shows the server version, agent versions or commit.

## 3. Goal
After every upgrade Sam can read the exact commit and build date of the server and of each agent in the console and from the command line, and a failed upgrade restores the previous binaries by itself.

## 4. Components
a. Version stamp. scripts/build-release.ps1 passes ldflags that set version, commit (short and full) and build date into the Go binaries. The version string is like 0.1.0-dev+d61a31e. No timestamp that makes builds non reproducible except the commit date.
b. Server endpoint. GET /api/v1/system/version returns server version, commit, build date and migration count. Any signed in admin may read it. No secrets.
c. Agent reports its version and commit in the existing heartbeat field if one exists, otherwise a new optional field. Server stores it on devices (additive column agent_version, agent_commit).
d. Console. Settings About page shows server version, commit, build date and the last 10 changes (text file CHANGELOG built from commit subjects, shipped in staging). Devices list and device page show agent version and a badge when the agent is older than the server.
e. Upgrade script safety in packaging/windows/upgrade-local.ps1:
   1. pg_dump backup to C:\ProgramData\Ruru\Backups and to G:\My Drive\Ruru-Backups when that folder exists. Abort when the dump fails or is under 10 KB.
   2. Copy current binaries and console folder to a dated .bak folder before overwriting.
   3. Run migrate BEFORE starting the tray.
   4. When migrate or the service start fails: stop, restore the .bak binaries and console, restart the old services, print the dump path and the exact restore command, and exit non zero. The database is not rolled back automatically (migrations may be applied); the message says so.
   5. After success print a table: component, old version, new version.
   6. Switch -DryRun prints every step without changing anything.

## 5. Threat model
- The version endpoint must not leak anything useful to an attacker: no host paths, no build machine names. Authenticated only.
- The backup file holds all data: it stays under ProgramData with the same ACL as the data folder, and Sam is told that the Drive copy leaves the PC.
- The restore path must never run an unsigned binary: .bak copies are the previous signed release files, hash verified against SHA256SUMS before restore.

## 6. Invariants
I1 Every build binary reports the commit it was built from. I2 A failed upgrade leaves the previous version running or leaves a clear message, never silent stopped services. I3 The upgrade script still refuses to run without a PASSED CI manifest for HEAD. I4 No schema change except 2 additive nullable columns.

## 7. Failure modes
pg_dump missing: abort before touching anything. Drive folder missing: continue with the local backup and say so. Old services fail to start after restore: print the Windows service error and stop.

## 8. Options considered
a. Only print the version in the script output: rejected, Sam wants to see it in the console.
b. Auto rollback the database: rejected, unsafe after partial migrations.
c. Chosen: stamp versions, show them, restore binaries only, backup database first.

## 9. Calibration
No numeric target beyond: upgrade time on Sam PC measured and written in the script output. Pester style test of the script with -DryRun for every branch (backup fails, migrate fails, service fails).

## 10. Test plan
Go tests for the endpoint and for the stamp (build with a fake ldflag and assert output). Console check for About page. PowerShell 5.1 run of upgrade-local.ps1 -DryRun in CI. Manual: Sam upgrades once and reads the table.

## 11. Rollout and rollback
Ship in the next green build. Rollback is the script restoring .bak.

## 12. Acceptance
After the next upgrade Sam sees the new commit in Settings About and in the Devices page for both agents, and the script prints the old and new version table.
