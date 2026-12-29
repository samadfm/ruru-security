# Design first template (every feature and every large fix, written and approved BEFORE any code)

Status: DRAFT, APPROVED or SUPERSEDED. A code task may start only when this file says APPROVED and names who approved it (Claude, Gemini round, Antigravity review, Sam).

1. Problem and goal. One paragraph. What breaks or is missing today, with evidence (finding ids, test output, counts).
2. Measured baseline (the physics). Real numbers taken from the code or a run, with units: call site counts, query counts per request, bytes, milliseconds at p50, p95 and p99, memory, CPU, rows. No guessed numbers. If a number is a target and not measured, write TARGET.
3. Components and contracts (the chemistry). Every module that touches this feature, what it promises to the others, what it assumes, and how a failure in 1 spreads to the others. Include the data flow and trust boundaries (who is trusted, who is not).
4. Threat model. Assets, attackers (outsider, malicious Client user, rogue technician, compromised server, compromised agent, supply chain), abuse cases, for each: the control and the test that proves it. Name what is out of scope and why.
5. Invariants. Short statements that must always be true and can be tested, for example no exported function takes a raw scope flag. Each invariant has a named test or lint rule.
6. Failure modes and safe behaviour. What happens on error, timeout, partial write, restart, clock skew, offline agent, replay. Default is fail closed for security and fail open only for availability of protection already in place.
7. Options considered. At least 2 alternatives with the reason each was rejected. Include the do nothing option and the cost of the winning option.
8. Calibration and statistics. What is measured before and after, how many runs, which percentiles, the accepted change (for example p95 not more than 5 percent slower over 30 runs), and how the test machine is described. Fuzz time, mutation kill rate, route and role coverage as percentages with the denominator stated.
9. Test plan. Unit, property, fuzz, real PostgreSQL, 2 tenant, negative and abuse tests, upgrade test from the live schema, and a manual Sam test script. Each test maps to an invariant or threat.
10. Rollout and rollback. Migration steps tested on a disposable copy of the live database, feature flag if needed, how to undo.
11. Acceptance criteria. A numbered list a reviewer can tick, all measurable.
12. Review log. Gemini hostile review (date, points, closed or open), Antigravity review, Claude verify, Sam.
