# How Ruru is built: backlog, sprints, quality and security gates

Owner: Claude (lead, product owner, reviewer). Builder: Antigravity. Hostile reviewer: Gemini (1 standing chat). Decision maker: Sam.

## 1. Product backlog
Single source: docs/BACKLOG.md, ordered by value and risk. Every item has an id (B-nnn), a user outcome, acceptance criteria, security notes and size (S = under 1 hour of Antigravity work, M = about 2 hours, L = split it). Sources: docs/PLAN_GAP_REVIEW.md, Sam's feedback, reviews, the real problems research (ADR-038 point 5). Nothing is deleted silently; dropped items say why.

## 2. Sprints sized to quota
1. A sprint = 1 Antigravity quota window (the window resets about every 5 hours; the exact reset time is read from Antigravity each time).
2. Inside a sprint: work sessions of at most 2 items, then 1 hour rest (Sam's rule, 2026-12-02), so neither Claude nor Antigravity runs dry before the week ends. Paid overages are never enabled.
3. Velocity: count of S and M items done and accepted per sprint. Start value: 4 items per sprint. Adjust after every sprint from the real number, never plan more than last velocity plus 1.
4. Sprint plan written in docs/SPRINTS.md before the sprint starts (goal, items, risks); sprint review at the end (done, not done, velocity, lessons, demo notes for Sam).

## 3. Definition of Done (every item)
1. Design note in COMMS for anything touching auth, data, agents, commands, crypto or network; Gemini review for security heavy items.
2. Code plus tests: unit tests, negative and abuse tests from the review, and for data changes a migrate test on a copy of a real database.
3. Full pipeline green (scripts/ci.ps1): go test with race, go vet, staticcheck, gosec, govulncheck, gitleaks, SPDX, svelte-check, ESLint (no @html), vite build, npm audit, cross tenant isolation suite, release build for Windows and Linux.
4. Claude review: the diff line by line plus the whole touched subsystem; Claude runs the tests and a clean worktree build himself.
5. Real path test: anything that installs, upgrades or migrates is run for real (worktree build, copy of Sam's database, fresh database) before Sam sees it.
6. Handover with what changed, tests, risks, and Sam's 1 line upgrade command.

## 4. Security standards we build to
OWASP ASVS 4.0 level 3 for the Server and console, OWASP Top 10 and API Security Top 10, NIST SSDF (SP 800-218) for the development process, NIST SP 800-63B for authentication, CIS Controls v8 and Microsoft security baselines for what the agent enforces on devices, SLSA level 3 target and signed releases for supply chain, NZISM and Essential Eight mappings for customer reports.

## 5. Secrets and passwords (answer to: hashes can be cracked)
1. Passkeys (FIDO2) are the primary sign in: nothing secret is stored on the Server, only a public key. A database theft gives an attacker nothing to crack.
2. Passwords are optional and never stored readable. They are stored with Argon2id (memory hard, the OWASP recommended choice), plus a server side pepper: an HMAC key kept in the master key file outside the database, so a stolen database alone cannot be cracked at all. Minimum length and a breached password list check apply, and a password alone never signs in (TOTP or passkey always required).
3. Recovery codes: 128 bit random, stored as HMAC with the pepper.
4. TOTP and connector secrets: AES-256-GCM sealed with the master key, bound to the account.
5. BitLocker and local admin passwords: zero knowledge escrow (ADR-029), the Server only holds ciphertext it cannot open.

## 6. Reverse engineering and tampering
Ruru is open source, so its safety never depends on hiding code (Kerckhoffs). What protects users: no secrets inside binaries, every release and update signed and verified before it runs, agent self protection and tamper alerts, server side checks for everything the console shows, and agents that verify approvals themselves so even a hacked Server cannot command devices.

## 7. Honest limit
No software is 100 percent secure. Our promise is a measured process: standards above, a test for every attack we know, continuous scanning, fast fixes, and a public disclosure process.
