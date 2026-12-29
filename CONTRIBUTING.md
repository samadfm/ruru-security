<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Contributing

Thank you for considering a contribution to Ruru. Keep each change small and focused so it can be reviewed on its own.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By participating, you agree to uphold this code.

## Security reports

Do not open a public issue for a security problem. Follow the private reporting instructions in [SECURITY.md](SECURITY.md).

## Prerequisites

- Go (version in `go.mod`)
- Node.js LTS and npm
- PostgreSQL 16 (for integration tests)
- Windows 10/11 or Linux for development

## Build and test

From the repository root:

```powershell
# Run all quality gates (Go + Console)
powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1
```

This runs:
- Go formatting (`gofmt`)
- Go build (all targets: windows/amd64, linux/amd64, linux/arm64, darwin/amd64, darwin/arm64)
- Go vet
- Go tests (with `-race` when GCC available)
- Static analysis: `staticcheck`, `gosec`, `govulncheck`, `osv-scanner`
- Custom checker (`rurulint`) for security anti-patterns
- Secret scanning (`gitleaks`)
- Semgrep (when `.semgrep` rules exist)
- SPDX license headers
- Dependency age check (7 day cooldown)
- Console: `npm ci --ignore-scripts`, `svelte-check`, ESLint, tests, build, `npm audit`

For console only:

```powershell
cd console
npm.cmd run check
npm.cmd run lint
npm.cmd run test
npm.cmd run build
```

Full CI pipeline (used in GitHub Actions):

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\ci.ps1
```

This also runs cross tenant isolation tests and builds release artifacts.

## Code standards

### Go (server, agent, tools)

1. **Standard library first**. Few dependencies. Each dependency recorded in `THIRD_PARTY.md` with licence.
2. **Doc comment** for every exported function, type, and constant. Explain *why*, not *what*.
3. **Tests** for every package. Security sensitive paths must have tests that prove the attack fails (tenant isolation, step up, replay, rate limit).
4. **No shell commands from input**. Never `exec.Command` with strings built from data. Binary paths are constants; arguments from fixed lists.
5. **Validate all input** — from users, network, local files, OS APIs.
6. **No outbound network calls** unless the user enabled the feature.
7. **Names**: full words, Go conventions, no clever abbreviations.
8. **One way to do each thing**. Search for existing helpers before adding new ones.
9. **Comments explain why**. Never mention chat IDs, tool names, sprint numbers. No em dashes in user text.

### Console (TypeScript, Svelte 5)

1. **Use existing components** only from `console/src/lib/ui`.
2. **API calls only** through `console/src/lib/api.ts`.
3. **Plain English, sentence case**. No jargon without a tooltip.
4. **InfoTip on every setting**. Light and dark mode. AA contrast.
5. **Keyboard usable**, screen reader compatible.
6. **No `exec.Command` or shell** in console code (it runs unprivileged).
7. **Tests** for components and API integration.

### Database migrations

- Every new table: `tenant_id`, `FORCE ROW LEVEL SECURITY` with `ruru_tenant_isolation` policy, grants to `ruru_app`, strict `CHECK` limits.
- Migration files continue numbering in `server/migrations/`.
- Migrations are **one way** (no down migrations). Test on a copy of production data.

### Security rules (non negotiable)

See `docs/SECURITY.md` and `docs/design/B-059-engineering-quality.md` for full details. Summary:

- Never run shell commands built from user input or event data.
- Least privilege: only `ruru-core` runs elevated; console and AI module never do.
- No secrets in code, config samples, or logs.
- Every dependency in `THIRD_PARTY.md` with licence.
- Agent code must be safe on failure: if a setting cannot be applied, report the reason; never leave a device unreachable. Isolation must always keep Ruru server addresses reachable.

### Originality rules

See `docs/CLEAN_ROOM.md`. We learn from public documentation and standards, but we **never paste or translate code, rules, or text** from other security products. We write our own.

## Contribution workflow

### 1. Find or create an issue

- Check existing issues first.
- For bugs: include steps to reproduce, expected vs actual, logs (sanitized), OS/version.
- For features: describe the problem, not just the solution.

### 2. Fork and branch

```bash
git checkout -b t-<issue-number>-<short-description>
```

Branch naming: `t-000-short-description` (matches backlog ID if applicable).

### 3. Make changes

- One task, one branch, one pull request.
- Small, focused commits.
- Commit message format:

  ```
  T-000: Short imperative subject

  Body explains why, not what. References to ADRs or design docs welcome.
  ```

- **Never** mention chat IDs, tool names, or sprint numbers in commits or comments.

### 4. Test locally

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1
```

Fix all failures. If you added code, add tests.

### 5. Push and open PR

- Push to your fork.
- Open PR against `main`.
- Fill the PR template.
- Explain what changed, how it was checked, and any remaining limits.

### 6. Review

- The agent that writes a change never approves it.
- The other agent reviews as an attacker.
- Samad Mohiuddin (product owner) gives final approval.

### 7. Merge

- Squash and merge (the product owner decides final history strategy).
- Delete branch.

## Contributor Licence Agreement

Outside code contributions need a signed **Contributor Licence Agreement (CLA)** before merge. The CLA ensures the project can offer both AGPL and commercial licences (for paid editions).

The CLA text is being finalised. Until it is published we cannot merge outside code, but issues, reviews, testing and documentation feedback are welcome. Signing instructions will be available there.

## What we look for in reviews

- **Security first**: Does this weaken any protection? Does it follow signed command patterns? Is tenant isolation preserved?
- **Correctness**: Does it do what it says? Are edge cases handled?
- **Style**: Matches existing code? Doc comments? Tests?
- **Simplicity**: Is there a simpler way? Can we remove code instead of adding?
- **Originality**: No copied code or text from other products.

## Areas where help is especially welcome

- **Posture checks** (YAML in `posture/checks/`) — new checks for Windows, Linux, macOS hardening
- **Detection rules** (RDL in `rules/`) — new RES event rules
- **Translations** — console text (plain English first, translation files later)
- **Documentation** — fixing gaps, clarifying steps, screenshots
- **Tests** — especially security tests (isolation, replay, step up)
- **Packaging** — DEB, RPM, WiX, Docker, Homebrew
- **Platform support** — macOS agent, ARM64 Linux, FreeBSD

## Questions

- **GitHub Discussions** for general questions
- **GitHub Issues** for bugs and feature requests
- **Security**: See [SECURITY.md](SECURITY.md)

## Licence

By contributing, you agree that your contributions will be licensed under:
- **AGPL v3** for server, agent, console, core code
- **Apache 2.0** for posture catalogue, detection rules, RES schema, API client libraries

See `LICENSE` and `posture/LICENSE`.