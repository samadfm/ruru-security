<!-- SPDX-License-Identifier: AGPL-3.0-only -->

## Summary

What does this PR change? One or two sentences.

## Related Issue

Closes #<issue-number> (or "N/A" if no issue)

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security improvement
- [ ] Performance improvement
- [ ] Refactoring (no behavior change)
- [ ] Documentation update
- [ ] Test addition
- [ ] Build/CI change
- [ ] Other: _____

## Testing

How was this tested? Check all that apply.

- [ ] Unit tests added/updated (`go test ./...` / `npm run test`)
- [ ] Integration tests pass
- [ ] Security tests pass (tenant isolation, step up, replay, rate limit)
- [ ] Manual testing steps:
  1.
  2.
  3.
- [ ] Cross tenant isolation verified (if applicable)
- [ ] Signed command verification tested (if applicable)

## Security Checklist

For any change that touches security sensitive paths:

- [ ] No shell commands built from input
- [ ] All input validated (user, network, file, OS APIs)
- [ ] No outbound network calls unless feature enabled
- [ ] Tenant isolation preserved (RLS, `ruru_tenant_isolation` policy)
- [ ] Signed command pattern followed (if device action)
- [ ] Passkey step up required for weakening actions
- [ ] Audit entry for changes
- [ ] Secrets not in code, config samples, or logs

## Code Quality

- [ ] `gofmt` / Prettier formatting passes
- [ ] `go vet` / `staticcheck` / `gosec` / `govulncheck` pass
- [ ] `svelte-check` / ESLint pass (console changes)
- [ ] Doc comments on exported functions
- [ ] No TODO without backlog ID
- [ ] No chat IDs, tool names, sprint numbers in comments or commits
- [ ] No em dashes in user facing text

## Screenshots (if UI change)

| Before | After |
|--------|-------|
|        |       |

## Breaking Changes

Does this introduce any breaking changes?

- [ ] No
- [ ] Yes (describe below)

If yes:
- API version bump needed?
- Migration needed?
- Config changes needed?
- Documented in CHANGELOG.md?

## Deployment Notes

Any special deployment considerations?

- [ ] Database migration required (migration file added)
- [ ] Config file changes required
- [ ] Environment variable changes
- [ ] Manual steps required after upgrade
- [ ] None

## Checklist Before Merge

- [ ] All CI gates pass (`scripts/check.ps1`)
- [ ] Reviewing agent has approved (as attacker review)
- [ ] Product Owner has approved
- [ ] CHANGELOG.md updated (if user facing change)
- [ ] Documentation updated (if needed)
- [ ] No merge conflicts with `main`