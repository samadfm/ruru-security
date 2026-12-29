# Pre public release checklist

Complete each step before making the repository or a release public. Record
evidence and have Sam approve the release.

1. Confirm legal ownership and name clearance are complete. Prepare the CLA
   only for public release; have counsel review it and verify the CLA process.
   REVIEW: confirm the final legal and name check evidence with Sam.
2. Read the README, docs, source comments, commit messages, and release notes.
   Remove hype, filler, emoji, repeated summaries, unexplained tracking IDs,
   and comments that only restate code.
3. Run `gofmt` and the repository quality gates. Confirm Go and Svelte code
   follow project conventions and remove dead code.
4. Complete the OWASP ASVS level 2 review for server and console. Complete a
   line by line review of authentication, cryptography, IPC, installers, and
   agent command handling. Record the hostile review and clean VM penetration
   test results.
5. Scan the full Git history with gitleaks and trufflehog. If a secret is
   found, remove it from history and repeat both scans. Confirm no personal or
   employer data remains.
6. Confirm `SECURITY.md`, `security.txt`, `LICENSE`, and `CONTRIBUTING.md` are
   present and correct. Confirm release artifacts are signed and reproducible
   and include an SBOM.
7. Run `scripts/ci.ps1` from a clean worktree. Confirm the quality and security
   gates, cross tenant isolation and auth/API suite, and release cross builds
   all pass. Preserve the CI report and artifact checksums.
8. Review every failed, skipped, or unresolved check. Mark unknown release
   requirements REVIEW and resolve them before publishing.
9. Sam reviews the evidence and explicitly approves the public release.

The CI script also writes under `dist`; run it in the clean release worktree
and retain the generated report with the release evidence.
