<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# B-059 Engineering quality: the code must read like a senior team wrote it

Status: draft 1, 2026-12-08, Sam: the product must look built by a few expert, security minded engineers, never like random generated code. Part of the B-041 release gate.

## Findings today
1. 315 internal references in 124 source files: 290 chat message ids (MSG-NNNN), 18 Gemini, 4 Claude, 3 sprint numbers. Public code must never mention our chat, tools or sprints.
2. Duplicate components (HelpDrawer and PageHelpButton) from 2 coders working in parallel.
3. Commit messages mention chat ids and tools.

## Rules from now on (all coders, written into CLAUDE.md and CONTRIBUTING.md)
1. Comments say why, in plain English, and may point to docs/design or docs/DECISIONS.md (ADR numbers). Never chat ids, tool names, sprint numbers or review rounds.
2. One way to do each thing: one component per job, one error style, one logging style, one validation helper. Before adding a helper, search for an existing one.
3. Names: full words, Go and TypeScript conventions, no clever abbreviations.
4. Every security sensitive path has a test that proves the attack fails (tenant isolation, step up, replay, rate limit).
5. Commit messages: short imperative subject (Add Client sites API), body says why. No chat ids.
6. No dead code, no commented out code, no TODO without a backlog id.

## Automatic checks (CI fails on these)
1. Forbidden words in source: MSG-NNNN, Claude, Antigravity, Codex, Gemini, Nemotron, Sprint N, as an AI.
2. golangci-lint with a strict set (errcheck, gosec, staticcheck, revive, gocritic, misspell, unparam, dupl).
3. ESLint and svelte-check strict, Prettier and gofmt formatting.
4. Go fuzz tests for every parser that reads network or file input.

## Public repository (B-041)
1. comms/, NOTEBOOKLM files and agent notes are internal and never published.
2. Public history: Sam decides between publishing the cleaned history or 1 clean initial commit plus normal commits after it.
3. Public extras that signal a serious team: ARCHITECTURE.md, THREAT_MODEL.md, SECURITY.md with disclosure policy, signed releases (done), SBOM per release, reproducible build notes, OpenSSF Scorecard.

## Work order
1. Claude: add the forbidden words check to scripts/check.ps1 (report only first, then failing).
2. Nemotron: comment only cleanup in batches of about 15 files; Claude verifies with a script that every changed line is a comment.
3. Antigravity: merge HelpDrawer and PageHelpButton into 1 component; golangci-lint config and fixes.
4. Claude: ARCHITECTURE.md and THREAT_MODEL.md before launch.