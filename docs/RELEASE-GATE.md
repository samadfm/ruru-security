 SPDX-License-Identifier: AGPL-3.0-only

# First public release gate

Release target: `v0.1.0`. Do not publish until every required item below is marked done by its named owner. Record evidence in the release PR or release record.

## Repository hygiene

1. **Check the full repository history for secrets and personal or employer data.** How: run `gitleaks detect --source . --redact` and `trufflehog git file://. --no-verification`; inspect findings and the full history. Who: Claude, then Sam. Done when: both scans are clean, or every finding is removed from history and both scans pass again.
2. **Check repository ownership and public hosting controls.** How: verify the legal owner and copyright assignment, then configure the GitHub organisation with security key two factor authentication, protected release branches, required reviews and CI, secret scanning, push protection, Dependabot, CodeQL, OpenSSF Scorecard, and full commit SHA pinned actions. Who: Sam. Done when: ownership evidence is recorded and a test pull request demonstrates the required protections.
3. **Check generated and temporary files.** How: inspect `.gitignore`, `git status --short`, and the public repository file list. Who: Antigravity, reviewed by Claude. Done when: no build output, local data, private keys, certificates, customer data, or machine specific files are included.

## Code quality

4. **Run the complete local quality and security pipeline.** How: `powershell -ExecutionPolicy Bypass -File scripts/ci.ps1`. Who: Antigravity runs it; Claude reviews the report. Done when: every gate and release cross build passes on the release candidate, with no skipped required scanner.
5. **Check Go quality and supported builds.** How: inspect the CI report for `gofmt`, `go build ./...`, `go vet ./...`, unit tests, Windows amd64, Linux amd64, and Linux arm64 builds. Who: Antigravity, reviewed by Claude. Done when: every target passes from a clean checkout and test failures are fixed rather than suppressed.
6. **Check console quality and dependencies.** How: inspect the CI report for `npm.cmd run check`, `npm.cmd run lint`, `npm.cmd run build`, `npm audit`, and `osv-scanner`; review `console/package-lock.json`. Who: Antigravity, reviewed by Claude. Done when: all checks pass and every dependency is pinned, licensed, and explained in `THIRD_PARTY.md`.
7. **Check security controls and tests.** How: review `docs/SECURITY_TRACK.md`; inspect gosec, govulncheck, gitleaks, Semgrep, isolation and auth/API results in CI; run the applicable fuzz and regression suites from a clean checkout. Who: Claude, with Antigravity fixing implementation findings. Done when: no unresolved critical or high finding remains and every release-blocking regression test passes.

## Security review

8. **Review privileged and trust boundary code line by line.** How: review IPC, authentication and authorization, tenant isolation and RLS, crypto, agent command handling, update verification, installer code, and server TLS/enrolment against `docs/SECURITY.md` and `docs/SECURITY_TRACK.md`. Who: Claude reviews Antigravity changes; Antigravity reviews Claude changes; Sam accepts the final review. Done when: every changed line has an independent reviewer and findings are fixed or explicitly accepted by Sam.
9. **Run hostile review and penetration tests.** How: ask Gemini for the standing-chat hostile review; test a clean Windows VM and supported Linux install in an isolated lab, including unauthorised tenant access, malformed input, update tampering, rollback, and recovery. Who: Claude coordinates; Antigravity supplies fixes; Sam approves. Done when: the review report and test evidence are recorded and no release-blocking finding remains.
10. **Check disclosure readiness.** How: verify `SECURITY.md`, the security contact placeholder, response process, and repository security reporting settings. Who: Sam. Done when: the contact is real and monitored, scope and safe harbour are published, and a report can be submitted privately.

## Licence and CLA

11. **Check licence files and attribution.** How: inspect root `LICENSE`, `THIRD_PARTY.md`, dependency licence reports, and SPDX headers. Who: Claude, then Sam. Done when: the AGPL-3.0-only project licence and Apache-2.0 posture catalogue terms are present and all shipped dependencies and assets have compatible documented licences.
12. **Complete ownership and contributor terms.** How: obtain legal review of the CLA and ownership documents; publish the final CLA text and `CLA_LINK` destination; enable and test the CLA bot. Who: Sam. Done when: the organisation is the established rights holder and a test contribution is blocked until its contributor signs the applicable CLA.
13. **Check contribution and conduct documents.** How: review `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and the CLA instructions against ADR-022 and ADR-044. Who: Sam, with Claude. Done when: documents are published, consistent, and their links work.

## Build and signing

14. **Build from a clean, isolated checkout.** How: use `C:\RURU-build` with its own dependencies and no junctions; run `powershell -ExecutionPolicy Bypass -File scripts/ci.ps1`. Who: Claude. Done when: the clean build passes and its commit, tool versions, build report, and SHA-256 checksums are recorded.
15. **Verify reproducibility and software bill of materials.** How: run `scripts/build-release.ps1` twice from clean inputs, compare output checksums, and generate and inspect an SBOM for each release package. Who: Antigravity prepares; Claude verifies. Done when: documented reproducibility requirements pass and each published package has its matching SBOM and checksums.
16. **Provision and verify offline update signing keys.** How: follow `docs/RELEASE-SIGNING.md` on the offline signing machine; verify public keys in `internal/release/pinned_keys.json`, ensure encrypted private keys stay off the repository and CI, sign the exact release bundle, and verify its signature and contents. Who: Sam controls the private keys; Claude independently verifies. Done when: production keys replace empty or prelaunch pins, the release signature verifies, and no private key or passphrase entered the repository or CI.
17. **Verify platform release signatures.** How: inspect the Authenticode signature and publisher identity of `RuruSetup.exe` and every platform package; verify release provenance and checksums. Who: Sam and Claude. Done when: all platform artifacts have the expected valid signature and provenance, or the release notes clearly state any unsigned artifact and Sam accepts that release decision.

## Docs and website

18. **Check public documentation against shipped behaviour.** How: verify `README.md`, `docs/SECURITY.md`, `CONTRIBUTING.md`, `docs/deploy/`, `LICENSE-FAQ.md`, and `docs/RELEASE-SIGNING.md` against the release candidate and installer parameters. Who: Codex drafts; Antigravity checks technical details; Claude reviews; Sam approves. Done when: every claim is true for v0.1.0, placeholders are resolved, and no planned feature is presented as available.
19. **Check public website and release links.** How: open every link from the release page and website, including documentation, source, issue reporting, privacy, licence, and security contact. Who: Sam. Done when: pages are public, accessible, current, and do not claim unsupported capabilities.
20. **Check release notes and support limits.** How: compare release notes with implemented features and known issues; verify supported version policy and response times in `SECURITY.md`. Who: Sam, with Claude. Done when: known limits are stated plainly and the support commitments are ones Sam can meet.

## Launch day

21. **Approve the exact release candidate.** How: freeze the reviewed commit, record its full commit ID, CI report, SBOM, checksums, signature verification, and review approvals. Who: Sam. Done when: all sections above are complete for that exact commit and no unreviewed change is added afterward.
22. **Publish and verify the release.** How: publish the signed source tag and artifacts, then download each public artifact from the release page and recheck its checksum, signature, SBOM, and install instructions. Who: Sam publishes; Antigravity verifies; Claude checks evidence. Done when: public downloads match the approved release record and a clean-machine install succeeds.
23. **Monitor the launch.** How: watch the private security reporting channel, issue tracker, dependency alerts, and installation reports; follow the response process in `SECURITY.md`. Who: Sam. Done when: monitoring ownership and first review time are recorded before publication and urgent reports can be handled.

## Delta audit since MSG-0180

This inventory is based on post-sweep handovers recorded in `comms/COMMS.md`, including MSG-0181 through MSG-0196. The requested `git log eced8f5..HEAD --stat` audit was not run because this task session was instructed not to run git. Therefore this is a handover-derived inventory, not proof that it covers every changed path or commit. **REVIEW:** Claude must run `git log eced8f5..HEAD --stat`, group all changed paths by package, reconcile this inventory, and add any missing paths before release. The risk ordering follows the release gate request.

### Installers

- **REVIEW:** `cmd/ruru-setup/`, `packaging/windows/`, `internal/server/agentapi/install.go`, `internal/server/agentapi/download.go`, and installer tests. Handover claims cover UAC elevation, safe cleanup, restrictive file modes, updater installation and removal, Windows and Linux install bundles, and upgrade verification. Review privilege boundaries, quoting, temporary file cleanup, ACLs, service lifecycle, signature checks, and rollback paths line by line.
- **REVIEW:** `docs/deploy/` changed in the B-052 work. Handover reports overlapping office and VPS guide variants. Confirm the final public guide set is consolidated and every networking statement matches current configuration.

### Updater

- **REVIEW:** `internal/updater/`, `cmd/ruru-agent-updater/`, `cmd/ruru-agent/` watchdog files, `packaging/linux/ruru-agent-updater.service`, and updater tests. Handover claims cover staging, signature and hash verification, atomic swap, crash recovery, health checks, rollback, quarantine, updater self-update, and heartbeat watchdogs. Review state transitions, permissions, path handling, failure recovery, and Windows/Linux parity line by line.
- **REVIEW:** `internal/server/api/rollout_offer.go`, `internal/server/api/releases.go`, `internal/server/agentapi/updates.go`, `cmd/ruru-server/b047_e2e_test.go`, and related tests. Review canary selection, pause and rollback thresholds, rate limits, mTLS checks, release file allowlisting, and the signed update end-to-end test.

### Release signing

- **REVIEW:** `internal/release/`, `internal/release/pinned_keys.json`, `tools/release-signer/`, `docs/RELEASE-SIGNING.md`, and release tests. Handover reports strict manifest verification, key rotation restrictions, an initially empty pinned key set, key generation and signing, and tests for tampering and rotation. Verify production key pins and signature policy before any public automatic update is enabled.
- **REVIEW:** `internal/server/api/releases.go` and multipart upload tests. Review size limits, integer bounds, step-up binding, archive parsing, storage permissions, and audit records.

### TLS and enrolment

- **REVIEW:** `internal/agent/enroll/`, `internal/server/enroll/`, `internal/agent/state/`, `internal/server/agentapi/agentapi.go`, `cmd/ruru-server/config.go`, `cmd/ruru-server/tls_reload.go`, `cmd/ruru-server/server.go`, and their tests. Handover reports staggered address dialing, pinned CA and installation URI SAN validation, certificate hot reload, interface change handling, bounded trusted proxies, and signed server address propagation. Review fallback ordering, name and address validation, CA pin binding, certificate replacement, and proxy trust boundaries.
- **REVIEW:** `internal/server/api/server_addresses.go`, related API and console files, and tests. Review owner authorization, step-up, reachability probes, auditing, and whether probes can reach only validated saved destinations.

### Install codes

- **REVIEW:** migration `server/migrations/0011_b045_install_short_codes.sql`, `internal/server/api/install_codes.go`, store changes, redemption handlers, `cmd/ruru-setup/`, Linux install script generation, and tests. Handover reports hashed short codes, expiry and one-use redemption, per-IP throttling, failure spike alerting, step-up creation, and bundle integrity checks. Review entropy, atomic redemption, tenant binding, token use limits, rate limits, shell script safety, and migration/RLS behaviour.

### API and database

- **REVIEW:** migration `server/migrations/0012_b047_releases_and_rollout.sql`, `internal/server/api/`, `internal/server/agentapi/`, `internal/server/isolation/`, and API tests. Handover reports release upload/listing, Client rollout settings, agent policy offers, rollback reporting, audit events, update file serving, and address configuration. Review every route's authentication, role checks, tenant scope, RLS, input caps, response data, and migration upgrade path. Confirm disposable live migration tests have been run where required.
- **REVIEW:** `internal/server/api/detections_store.go`, `internal/server/agentapi/agentapi.go`, and detection tests changed for G3 follow-up. Validate timestamp bounds and per-device retention against the real PostgreSQL implementation.

### Console

- **REVIEW:** `console/src/lib/api.ts`, `console/src/components/AgentUpdatesSection.svelte`, `console/src/components/ServerAddressesSection.svelte`, `console/src/pages/SettingsPage.svelte`, console scripts, and `console/package.json`. Handover reports release upload and passkey step-up, rollout controls, version and rollback display, and server address settings. Review role-based visibility, step-up action matching, error states, accessible labels, plain language, and ensure no secrets are rendered.
- **REVIEW:** `internal/webguard/` and tray status UI (`cmd/ruru-tray/`, `internal/ipc/status.go`, `cmd/ruru-agent/status_pipe.go`) include post-sweep G1, G2, and G5 fixes. Verify malformed path handling, scan initiation boundaries, Defender state messaging, and fail-closed blocked-name matching.

