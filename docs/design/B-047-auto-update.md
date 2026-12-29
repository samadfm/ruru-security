# B-047 Automatic agent updates, design draft 1

Status: draft for Gemini hostile review, 2026-12-07. Owner requirement: agents update from the server with no SSH, no USB and no per device work, and a compromised server must never be able to push its own code to agents.

## 1. Trust model

1. Release key. One Ed25519 key pair owned by the Ruru project. The private key lives offline (encrypted file on a removable drive, used on a machine that is not the Ruru server and not CI). The agent and the updater have the public keys compiled in: the current key and the next key, so a key rotation does not need a manual reinstall.
2. Before launch Sam's builds use a separate pre launch test key. At launch a fresh production key is made in a written key ceremony and the test key is never trusted by release builds.
3. The server never holds a signing key and cannot make a release valid. It only stores signed release bundles and decides which devices are offered which version (rollout). Agents verify every byte themselves.
4. CI never holds the key either. The signer builds the release with the reproducible build (trimpath, SOURCE_DATE_EPOCH) and compares the SHA-256 values with the CI artefacts before signing, so a compromised CI alone cannot get a binary signed.
5. Release signing is a different trust root from B-017 command signing (owner passkeys). Only the ed25519 verify code from the Go standard library is shared.

## 2. Release bundle

A zip uploaded by the admin in the console (Settings, Agent updates). It holds manifest.json, manifest.sig (Ed25519 over the exact manifest bytes) and the binaries.
manifest.json fields: format (1), release_counter (integer, strictly increasing for every release ever signed), version (semver for display), created_at, expires_at (created plus 180 days), key_id, artefacts: one entry per os and arch with file name, size and SHA-256 for ruru-agent, ruru-agent-updater and ruru-tray.
The server verifies the signature on upload too, only to give the admin a clear error early; agents do not rely on that check.

## 3. Agent side flow

1. On check in the server answers with offered_release (counter and download path) or nothing.
2. The agent hands the offer to ruru-agent-updater over the existing local IPC (Windows service as SYSTEM, Linux systemd service as root). The agent never replaces itself.
3. The updater downloads manifest and files over the existing pinned CA connection into a staging folder only SYSTEM and Administrators (Windows) or root 0700 (Linux) can write. Size caps from the manifest, hard cap 100 MB per file.
4. It verifies, in order: signature with a pinned key, format, release_counter greater than the highest counter it has accepted (stored in its protected state), expires_at not passed using the monotonic window from B-017 against the server time, os and arch match, size and SHA-256 of every file.
5. Swap: stop ruru-agent, rename the current binaries to .prev, move the new ones in, start the service.
6. Health check: the new agent must start, pass its self test and check in within 5 minutes. If not, the updater stops it, restores .prev, starts it again and reports rollback with the reason. That counter is then quarantined on that device and only a higher counter is tried.
7. The updater updates itself the same way, but the agent performs the swap for the updater (each watches the other), and only one of the two changes per update cycle.
8. Expired manifests mean no update, never a broken agent.

## 4. Rollout (server)

Per Client setting: Automatic (default), Pinned to a version, Paused. Each release goes first to canary devices (devices the admin marks, or 10 percent with at least 1), then after 24 hours to everyone if no canary rolled back. Any rollback anywhere pauses that release for the whole installation and raises an alert. The console shows the agent version per device, the rollout stage and every rollback with its reason. Every rollout change is in the audit trail.

## 5. First switch to automatic updates

Agents installed today have no working updater. They need one last manual upgrade (Windows upgrade-local, Linux install command) to a build that contains the updater. After that every update is automatic. This is said plainly in the release notes.

## 6. Threats and answers

1. Server compromised: can offer only releases that carry the offline signature; can delay updates (freeze), which expires_at and the console version view make visible.
2. Network attacker: pinned CA plus signature plus SHA-256.
3. Rollback to an old vulnerable build: release_counter check.
4. Release key stolen: sign a rotation manifest with the next key that retires the old key id; agents then refuse the old key.
5. CI compromised: reproducible build comparison before signing.
6. Bad but genuine release: canary, soak, automatic rollback and installation wide pause.
7. Local administrator on the device: out of scope, they own the machine.

## 7. Open questions for review

1. Full TUF (go-tuf dependency, root, targets, snapshot and timestamp roles) against this single signed manifest. Draft choice: single manifest, standard library only, because one offline key and a counter cover our threats and keep the code small.
2. Is 180 days the right expiry for self hosted servers that are rarely updated?
3. How should a solo maintainer protect the offline key: passphrase encrypted file (needs scrypt or argon2 from golang.org/x/crypto) or a hardware key (YubiKey PIV Ed25519)?
4. Updater self update order and the risk that a bad updater blocks all future updates.

## Revision 2 after Gemini hostile review (2026-12-07, docs/research/b047-review-gemini.md)

R2.1 Counter per key. The anti rollback floor is stored per key_id. A rotation manifest signed by the next key carries retire_key_id: the agent then refuses that key for ever and starts a fresh floor for the next key, so a thief who signed counter 999999999 with the old key cannot block real releases.
R2.2 Clock floor. effective_now = max(server time within the B-017 window, the agent binary build time from SOURCE_DATE_EPOCH, created_at of the newest manifest ever accepted). A manifest that expired before effective_now is refused. The console warns when a device clock differs from the server by more than 24 hours. No trust in the device wall clock alone.
R2.3 Bundle parsing. The zip is read in memory from its central directory. Only the exact file names listed in the manifest are accepted; any entry with .., a leading slash, a backslash, a drive letter or a non regular file mode is refused. Nothing is ever extracted by path.
R2.4 Windows swap. Wait for the service to reach SERVICE_STOPPED (30 s, then terminate), ask ruru-tray to exit over IPC, rename the running files to .prev (rename works on running files, delete does not), move the new files in, start the service. .prev files are deleted only after the health check passed and the next boot.
R2.5 Power loss. Staging lives in a .staging folder inside the install folder (same volume, no cross device rename). Every file and the folder are fsynced. A swap_state.json journal (write temp, fsync, rename) is written before the service stops; at start both the agent and the updater read it and either finish the swap or roll back.
R2.6 Pause rule. Download and preflight failures (disk full, network) never pause a release. A post swap failure (agent did not start, self test failed, no check in within 5 minutes) quarantines that counter on that device, and pauses the release for the installation when 2 devices fail or when every canary device failed (so a 1 canary SMB still pauses on a real failure). Alert in both cases.
R2.7 The manifest binds each file to the tuple os, arch, component and SHA-256; the updater only takes the entry for its own runtime.GOOS and runtime.GOARCH.
Open questions decided: single signed manifest with the Go standard library (no TUF); 180 days expiry with a console warning at 150 days; updater updates first in its own cycle, keeps updater.prev, and the agent restores updater.prev when the new updater does not answer IPC within 10 minutes.
Key protection (Sam decision needed): Gemini recommends 2 YubiKey 5 keys (Ed25519 signing on the key, firmware 5.7 or later, one stored off site) with a sealed paper backup. The signing tool would live in a separate tools module so agents and server stay standard library only. Until the keys arrive, the pre launch test key stays a passphrase encrypted file on an offline drive and is never used for public releases.

Decision (Sam, 2026-12-07): no hardware keys. The Ruru release key is one project key, held by the maintainer as a passphrase encrypted file on an offline USB drive (tools/release-signer). Nobody who installs Ruru ever needs a key or paid hardware. People who build from source make their own key with the same free tool and pin it in their build. A hardware key may be revisited only for the maintainer's own Cloud operation, at Sam's choice.
Edition rule for every design (Sam, 2026-12-07): stage 1 open source on GitHub, AGPL, self hosted on premise, free, also used by schools, charities and trusts (we may set it up for them); stage 2 commercial is Cloud only, hosted and managed by Sam for Business and Home; stage 3 Enterprise commercial on premise, later. Nothing in the open source release may require paid hardware, a paid service or a licence fee from the installer.
