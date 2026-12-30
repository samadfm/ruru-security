# Third Party Dependencies and Licences

Every external Go module, npm package, library or bundled tool used by Ruru must be listed in this file before a change is merged, as required by `AGENTS.md` and `docs/CLEAN_ROOM.md`.

## Allowed licences

Allowed without extra approval: MIT, BSD 2 Clause, BSD 3 Clause, Apache 2.0, ISC, MPL 2.0.
Any dependency with another licence requires a recorded decision from the product owner in `docs/DECISIONS.md`.

## Go dependencies

| Package | Version | Licence | Source | Purpose |
|---|---|---|---|---|
| `go.yaml.in/yaml/v3` | v3.0.6 (published 2026-10-13) | MIT / Apache-2.0 | https://github.com/yaml/go-yaml | Strict YAML v3 decoder (`KnownFields`) for declarative posture checks and rules (ADR-018) |
| `golang.org/x/sys` | v0.50.0 (published 2026-11-06) | BSD-3-Clause | https://pkg.go.dev/golang.org/x/sys | Windows Service Control Manager (`windows/svc`, `windows/svc/mgr`), Job Object memory limits, and DACL hardening for `cmd/ruru-agent` (ADR-018, ADR-024) |
| `github.com/jackc/pgx/v5` | v5.13.0 (published 2026-11-11) | MIT | https://github.com/jackc/pgx | PostgreSQL driver and connection pool for `internal/serverdb` with RLS tenant scoping (T-032) |
| `github.com/jackc/puddle/v2` | v2.2.3 | MIT | https://github.com/jackc/puddle | Connection pool library (transitive dependency of `pgx/v5`) |
| `github.com/jackc/pgpassfile` | v1.0.0 | MIT | https://github.com/jackc/pgpassfile | `.pgpass` parser (transitive dependency of `pgx/v5`) |
| `github.com/jackc/pgservicefile` | v0.0.0-20240606120523-5a60cdf6a761 | MIT | https://github.com/jackc/pgservicefile | `.pg_service.conf` parser (transitive dependency of `pgx/v5`) |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/sync | Synchronisation primitives (transitive dependency of `pgx/v5`) |
| `golang.org/x/text` | v0.44.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/text | Text encoding utilities (transitive dependency of `pgx/v5`) |
| `golang.org/x/crypto` | v0.59.0 (published 2026-11-11) | BSD-3-Clause | https://pkg.go.dev/golang.org/x/crypto | Argon2id password hashing (`argon2`) for optional admin passwords in `internal/server/auth` (ADR-018, ADR-032 A, T-063) |

## Console (npm) dependencies

Runtime dependencies (`console/package.json`, pinned exact versions):

| Package | Version | Licence | Source | Purpose |
|---|---|---|---|---|
| `qrcode` | 1.5.4 | MIT | https://github.com/soldair/node-qrcode | Client-side QR code rendering for TOTP enrollment and recovery keys |
| `@fontsource/inter` | 5.1.0 | OFL-1.1 | https://github.com/fontsource/font-files | Self-hosted Inter font files for the console UI |
| `@noble/hashes` | 2.5.1 (published 2026-12-18) | MIT | https://github.com/paulmillr/noble-hashes | Audited client-side Argon2id, HKDF, and SHA-256 for the password vault |
| `@noble/ciphers` | 2.5.0 (published 2026-12-08) | MIT | https://github.com/paulmillr/noble-ciphers | Audited client-side XChaCha20-Poly1305 AEAD encryption for the password vault |

Dev and build dependencies (`console/package.json`, pinned exact versions):

| Package | Version | Licence | Source | Purpose |
|---|---|---|---|---|
| `svelte` | 5.59.1 | MIT | https://svelte.dev | UI compiler and component framework |
| `vite` | 8.3.8 | MIT | https://vite.dev | Static frontend build tool and local dev server |
| `@sveltejs/vite-plugin-svelte` | 7.3.2 | MIT | https://github.com/sveltejs/vite-plugin-svelte | Vite integration for Svelte |
| `typescript` | 6.0.3 | Apache-2.0 | https://www.typescriptlang.org | Strict TypeScript type checker |
| `svelte-check` | 4.7.8 | MIT | https://github.com/sveltejs/language-tools | Svelte template and TypeScript diagnostics |
| `eslint` | 10.15.0 | MIT | https://eslint.org | JavaScript and TypeScript linter |
| `@eslint/js` | 10.0.1 | MIT | https://eslint.org | Core ESLint recommended rule set |
| `eslint-plugin-svelte` | 3.24.1 | MIT | https://sveltejs.github.io/eslint-plugin-svelte | Svelte linting rules |
| `typescript-eslint` | 8.74.0 | MIT | https://typescript-eslint.io | TypeScript ESLint parser and rules |
| `globals` | 17.14.0 | MIT | https://github.com/sindresorhus/globals | Standard browser global definitions for ESLint |

Note: A transitive dev only package used by build tooling carries `BlueOak-1.0.0` (permissive model licence, not bundled into static output). Flagged in `comms/COMMS.md` MSG-0012 for transparency.

## External tools and engines

Developer quality and security scanners (installed locally at pinned versions >= 7 days old, not bundled in release binaries):

| Name | Version | Licence | Source | Purpose |
|---|---|---|---|---|
| `staticcheck` | v0.8.2 (published 2026-10-12) | MIT | https://honnef.co/go/tools | Go static analysis linter |
| `gosec` | v2.30.0 (published 2026-10-23) | Apache-2.0 | https://github.com/securego/gosec | Go security static analyser |
| `govulncheck` | v1.10.0 (published 2026-11-17) | BSD-3-Clause | https://pkg.go.dev/golang.org/x/vuln | Go vulnerability database checker |
| `gitleaks` | v8.30.1 (published 2026-03-21) | MIT | https://github.com/gitleaks/gitleaks | Git secret scanner (windows_x64 zip SHA-256 `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e`) |
