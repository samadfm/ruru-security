# Originality Policy

Version 0.2, 2026-12-01. Sam's rule: **we study the best open source projects to learn how they build things, but we never copy their code. Ruru's code is written by us.**

## 1. Allowed

* Reading the source code, design documents and issues of open source projects (for example Wazuh, Velociraptor, osquery, Falco, Rspamd, AdGuard Home, OpenEDR) to understand how they solve a problem.
* Reading public documentation and standards: Microsoft Learn, MITRE ATT&CK, NIST, CIS guidance, RFCs, academic papers.
* Writing down what we learned, in our own words, in `docs/research/<project>.md`: what the problem is, how they approached it, what we will do differently and why.
* Using a small number of vetted libraries as dependencies for things that are dangerous to write ourselves (cryptography, the TUF update client, database drivers). These are imported unchanged through Go modules or npm, never pasted into our folders, and each one is approved in `docs/DECISIONS.md` and listed in `THIRD_PARTY.md` (ADR-018).
* Referencing MITRE ATT&CK technique IDs in rules.

## 2. Not allowed

* Copying, pasting, translating to another language or closely paraphrasing code from any other project, open source or commercial.
* Copying detection rules, posture checks, UI text, documentation or test data from other projects.
* Writing code with another project's file open side by side and mirroring its structure. Study first, close it, then design and write our own.
* Decompiling or reverse engineering commercial security products.
* Using another vendor's names, logos or trademarks in Ruru.
* Asking an AI agent to reproduce code from a named project.

## 3. How agents work

1. Research: read the other project, write `docs/research/<project>.md` in our own words.
2. Design: write our own design note or ADR from the requirement.
3. Build: write fresh code from our design, not from their code.
4. Review: the reviewing agent checks that the change does not look like a copy of any project named in the research notes. When unsure, stop and ask in `comms/COMMS.md`.

## 4. Dependency licences

Allowed for dependencies: MIT, BSD 2 and 3 clause, Apache 2.0, ISC, MPL 2.0, and BlueOak 1.0.0 for build tools only. Anything else needs a decision from Sam in `docs/DECISIONS.md`.
