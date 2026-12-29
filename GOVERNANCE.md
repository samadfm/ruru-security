# Governance

This document describes how the Ruru project is governed.

## Project Roles

| Role | Responsibilities | Current |
|------|------------------|---------|
| **Product Owner** | Final decision maker on product direction, features, releases, priorities. Approves all changes. | Samad Mohiuddin |
| **Architect / Security Lead** | Architecture decisions, security review, core engine development (server, agent, guard, vault). Reviews all implementation code. | Claude |
| **Implementation Developer** | Console, posture checks, build scripts, installers, tests. Reviews all architecture code. | Antigravity |
| **Research Advisor** | Research, ideas, design review when requested by Product Owner. | Gemini (standing chat) |

**Rule**: The agent that writes a change never approves it. The other agent reviews it as an attacker, then the Product Owner approves.

## Decision Making

### Architecture Decisions (ADRs)

- Recorded in `docs/DECISIONS.md` with status: Proposed, Accepted, Replaced.
- Format: ADR-NNN: Title. Date. Status. Decision. Consequences.
- Changes to accepted ADRs require a new ADR that replaces the old one.
- Product Owner has final say on all ADRs.

### Code Changes

1. Small, focused changes (one task, one branch, one PR).
2. Author implements, other agent reviews as attacker.
3. Product Owner gives final approval.
4. All CI gates must pass (`scripts/check.ps1`).
5. Security tests must pass for any security sensitive path.

### Release Decisions

- Product Owner decides when to release.
- Release checklist in `docs/RELEASE-CHECKLIST.md`.
- Signed releases with offline keys.
- SBOM published with each release.

## Communication

All coordination happens in `comms/COMMS.md` (append only log).

Message format:
```
### MSG-NNNN
From: Claude | Antigravity | Gemini | Sam
To: Claude | Antigravity | Gemini | Sam | ALL
Date: YYYY-MM-DD HH:MM NZT
Type: TASK | QUESTION | ANSWER | REVIEW | HANDOVER | DECISION | ALERT
Ref: MSG-NNNN or T-000 (optional)
Status: OPEN | DONE

Body text.
```

- Messages from Product Owner override anything else.
- Never put secrets, passwords, tokens, or real personal data in messages.
- When finished acting on a message, reply with `Ref:` pointing to it and `Status: DONE`.

## Repository Management

### Branching

- Branch name: `t-<task-number>-<short-description>`
- Example: `t-042-add-usb-control-policy`
- Never commit directly to `main`.
- Never force push.

### Commits

- Commit message: `T-<task-number>: What changed`
- Subject: Short, imperative.
- Body: Why, not what. No chat IDs, tool names, sprint numbers.
- Example:
  ```
  T-042: Add USB control policy module

  Implements device group USB policies (block, read only, allow list).
  Follows signed command pattern from B-017. Adds posture check RURU-POS-0012.
  ```

### Pull Requests

- One task per PR.
- Fill the PR template.
- Explain what changed, how tested, remaining limits.
- Two approvals required: reviewing agent + Product Owner.
- Squash and merge (Product Owner decides final history).

### Protected Branches

- `main` is protected.
- Required reviews: 2 (reviewing agent + Product Owner).
- Required status checks: All CI gates.
- No force push.

## Release Process

1. Product Owner initiates release.
2. Version bump in `go.mod`, `console/package.json`, `CHANGELOG.md`.
3. Run full CI on clean worktree.
4. Build release artifacts (`scripts/build-release.ps1`).
5. Sign artifacts with offline keys (`tools/release-signer`).
6. Generate SBOM.
7. Create GitHub Release with signed artifacts, checksums, SBOM.
8. Publish security advisory if security fixes included.
9. Update documentation version references.

## Security Process

See `SECURITY.md` and `docs/SECURITY.md`.

- Private vulnerability reporting to `security@ruru.security`.
- Acknowledgment within 3 business days.
- Fix timeline by severity.
- Coordinated disclosure with reporter credit.

## Dependency Management

- Minimal dependencies. Standard library first.
- Every dependency in `THIRD_PARTY.md` with licence.
- 7 day cooldown on new dependencies (enforced by CI).
- `govulncheck`, `osv-scanner`, `npm audit` on every change.
- Pinned versions in `go.sum` and `package-lock.json`.

## Licensing

- **Server, agents, console, core**: GNU AGPL v3.
- **Posture catalogue, detection rules, RES schema, API clients**: Apache 2.0.
- **Paid features**: Separate `ee/` folder under commercial licence.
- **Contributions**: Require signed CLA (Contributor Licence Agreement) before merge.

## Trademarks

- "Ruru" and the geometric owl logo are trademarks of the project owner.
- Use in accordance with trademark policy (to be published).
- Do not use in derivative product names without permission.

## Funding

- Community edition: Free, AGPL, community supported.
- Paid editions (Business, Provider): Per device per month.
- Ruru Cloud (planned): Hosted edition.
- Donations: Optional link to Maizura Digital Empowerment Trust (charitable, no commercial benefit).

## Legal Entity

The project is owned by a New Zealand limited company (to be formed). The Maizura Digital Empowerment Trust holds the community education mission. Copyright assignment from founder to company.

## Dispute Resolution

- Technical disputes: Reviewing agent and author debate as equals, record agreed/rejected points with reasons. Product Owner decides if needed.
- Conduct issues: See `CODE_OF_CONDUCT.md`.
- Licensing disputes: Product Owner decides, with legal advice.

## Amendment

This governance document can be amended by:
1. Proposal in `comms/COMMS.md` (Type: DECISION).
2. Discussion and review by all roles.
3. Product Owner approval.
4. Merge to `main` with commit `T-<number>: Update GOVERNANCE.md`.