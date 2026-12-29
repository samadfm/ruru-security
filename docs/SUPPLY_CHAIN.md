# Ruru Supply Chain and Build Security

Owner: Claude. Requested by Sam on 2026-12-01 after the 2026 SAP npm supply chain attack and the GitHub signing key rotation.

## 1. What went wrong elsewhere, and our rule for each

| What happened in 2026 | Our rule |
|---|---|
| Attackers pushed commits to a non release branch and still got a valid publish token, because the package trusted any workflow in the repository instead of only the release workflow on main | Releases can only come from 1 named workflow file, on the `main` branch, from a signed tag, after 2 approvals. Publishing trust is bound to that exact workflow and branch |
| A publish token was exposed to pull request builds through a CI misconfiguration | Pull request builds never receive any secret. No long lived tokens anywhere; CI uses short lived OIDC credentials only in the release job |
| A malicious install script ran on developer machines and CI runners and stole tokens, SSH keys and cloud keys | npm runs with `ignore-scripts=true`. Go modules never run code at download. Dev PCs and CI hold no publishing or signing secrets |
| Malware triggered when a repository was opened in VS Code or when an AI coding session started, and it targeted AI coding tool config files | Any change to `.vscode/`, `.claude/`, `.gemini/`, `.github/`, agent instruction files or editor tasks needs Sam's explicit approval. Editors use Workspace Trust; no automatic tasks on folder open |
| Poisoned versions were live for about 2 hours, long enough for automated builds to pull them | Dependency cooldown: we do not adopt any new dependency version until it is at least 7 days old, unless it is a security fix we have reviewed |
| A platform rotated its binary signing key after a breach | Our signing keys are offline hardware keys, never in CI (docs/UPDATES.md). We keep a tested key rotation runbook |

## 2. Repository controls (GitHub, before going public)

1. Organisation requires hardware security key 2FA for every member.
2. Branch protection on `main`: pull request required, 2 approvals (1 agent review plus Sam), all checks green, signed commits, linear history, no force push, admins included.
3. `CODEOWNERS`: Sam owns `.github/`, `installer/`, `docs/UPDATES.md`, `docs/SUPPLY_CHAIN.md`, update keys metadata and all agent instruction files.
4. GitHub Actions: every action pinned to a full commit SHA, default token permission read only, no `pull_request_target`, third party actions only from an allow list.
5. Secret scanning with push protection, Dependabot alerts, CodeQL.
6. Release environment with required reviewer Sam and a wait timer.

## 3. Build and release

1. Builds are reproducible: 2 independent builds (CI and Sam's clean build VM) must produce identical hashes before signing.
2. Signing happens on the offline build VM with hardware keys, never in CI.
3. Every release ships an SBOM and build provenance.
4. `GOTOOLCHAIN=local` in every build script and CI job, so Go never downloads an unvetted toolchain during a build.
5. CI always runs `npm ci --ignore-scripts` explicitly, in addition to `console/.npmrc`.
6. Kill switch: Sam can mark any release as revoked in TUF metadata, which stops it installing anywhere, and can pause all updates within minutes.

## 4. Developer machine hygiene

1. Ruru development happens in a separate Windows user account with standard rights.
2. No production secrets, signing keys or publishing tokens on the development PC.
3. Defender on, Ruru itself on (dogfooding), Windows updates current.
4. AI agents work only inside `C:\RURU` and never get credentials.
5. Any dependency added by an agent is reviewed by the other agent and approved in `docs/DECISIONS.md` before merge.

## 5. Incident response runbook (summary)

1. Pause updates through the TUF kill switch.
2. Revoke and rotate affected keys and tokens.
3. Lock the repository to read only, preserve logs.
4. Rebuild from a known good commit on a clean machine.
5. Tell users clearly what happened and what to do, within 72 hours.
