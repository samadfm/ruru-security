# Ruru Offline Release Signing

Ruru agents verify every automatic update against pinned Ed25519 public keys embedded in `internal/release/pinned_keys.json`. The Ruru server and CI never hold the private signing key.

## Where the private key lives

1. Store the encrypted private key files (`ruru-release-key-current.json` and `ruru-release-key-next.json`) only on an offline removable USB drive (with an off-site backup).
2. Never commit any encrypted key file or passphrase into Git, and never paste the passphrase into chat or CI.
3. `.gitignore` ignores `*release-key*.json` and `*.ruru-key.json`, and `TestNoEncryptedReleaseKeyCommittedInRepo` fails CI if an encrypted release key header is ever committed.
4. Before public launch, generate a fresh production key pair (or YubiKey 5 PIV Ed25519 keys) and replace the pre-launch keys in `internal/release/pinned_keys.json`.

## 1. Generate the current and next keys

Run `tools/release-signer` from an offline machine (it prompts for the passphrase on stdin; minimum 12 characters):

```powershell
cd tools\release-signer
go run . keygen --key-id ruru-prelaunch-2026-current --out E:\ruru-release-key-current.json --pub-out ..\..\internal\release\pinned_keys.json
go run . keygen --key-id ruru-prelaunch-2026-next --is-next --out E:\ruru-release-key-next.json --pub-out ..\..\internal\release\pinned_keys.json
```

Only `internal/release/pinned_keys.json` (which contains public keys only) is committed to the repository.

## 2. Sign a release bundle

After verifying the reproducible build SHA-256 checksums against CI:

```powershell
cd tools\release-signer
go run . sign --key E:\ruru-release-key-current.json --release-dir ..\..\dist\release --counter 1 --version 0.2.0 --out ..\..\dist\ruru-release-0.2.0.zip
```

Upload the resulting `.zip` bundle in the Ruru Console (`POST /api/v1/releases`, owner account + passkey confirmation).
