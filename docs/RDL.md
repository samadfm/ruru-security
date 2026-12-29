# Ruru Detection Language (RDL) v0.1

Owner: Claude. Status: version 0.2 after Antigravity review MSG-0023. Used by ruru-mind from Phase 2.

RDL is Ruru's own rule format. Rules are YAML files in `rules/`, 1 rule per file, named after the rule ID. Like posture checks, rules are declarative: they match RES events and can never run code.

## 1. Rule fields

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | `RURU-<AREA>-0000`, areas: `PROC`, `FILE`, `NET`, `DNS`, `AUTH`, `PERS`, `DEF`, `RURU` |
| `version` | int | yes | Bump on any logic change |
| `title` | string, max 128 | yes | Plain language |
| `severity` | enum | yes | `info`, `low`, `medium`, `high`, `critical` |
| `status` | enum | yes | `experimental`, `stable`, `deprecated` |
| `type` | enum | yes | `match`, `sequence`, `threshold`, `first_seen` |
| `select` | object | yes for `match`, `threshold`, `first_seen` | Which events the rule looks at (section 2). For `sequence`, `condition.steps` replaces it |
| `condition` | object | type dependent | Section 3 |
| `exclude` | list | no | Conditions that cancel a match, for known good activity |
| `explanation` | string, max 2048 | yes | What happened and why it matters, for a non technical reader. May use `{field}` placeholders. Interpolated values are untrusted: control characters are stripped, each value is capped at 256 bytes, the 2048 byte limit applies after interpolation, and the console renders it as plain text only, never as HTML |
| `attack` | list | no | MITRE ATT&CK technique IDs, reference only |
| `response` | list | no | IPC commands Ruru may suggest, for example `guard.process_kill` |
| `auto_response_allowed` | bool | yes | Whether a user may opt this rule into automatic response |
| `tests` | list | yes | Section 5 |

## 2. Field matching

`select` and conditions use the same matcher syntax:

```yaml
select:
  category: process
  action: start
  where:
    process.parent.name: { in_ci: [winword.exe, excel.exe, powerpnt.exe, outlook.exe] }
    process.name: { in_ci: [powershell.exe, pwsh.exe, cmd.exe, wscript.exe, cscript.exe, mshta.exe] }
```

Operators (all string operators are case insensitive when they end in `_ci`):

| Operator | Meaning |
|---|---|
| `eq`, `eq_ci` | Equals |
| `in`, `in_ci` | One of a list (max 256 items) |
| `prefix_ci`, `suffix_ci`, `contains_ci` | Substring tests |
| `glob_ci` | Simple wildcard with `*` and `?` only, max 8 `*` per pattern, evaluated with a linear time iterative algorithm (never recursive backtracking) |
| `gt`, `gte`, `lt`, `lte` | Numbers |
| `exists` | `true` or `false` |
| `cidr` | IP is inside 1 of the listed networks |
| `not` | Wraps any operator |

There are no regular expressions in v0.1. This prevents slow rules and makes every rule cheap to evaluate. Fields in 1 `where` block are combined with AND. Use `any_of: [ {where...}, {where...} ]` for OR.

## 3. Rule types

### match
Fires on a single event that passes `select` and no `exclude`.

### sequence
Ordered steps that must happen within `within` on the same key.

```yaml
type: sequence
condition:
  key: process.guid
  within: 5m
  steps:
    - { category: file, action: create, where: { file.zone_id: { eq: 3 }, file.extension: { in_ci: [exe, scr, js, vbs, hta] } } }
    - { category: process, action: start, where: { process.image_norm: { eq_field: step1.file.path_norm } } }
```

`eq_field` compares to a value captured from an earlier step.

### threshold
Counts events per `key` within a window.

```yaml
type: threshold
condition:
  key: logon.source_ip
  within: 10m
  count: { gte: 10 }
```

### first_seen
Fires the first time a value is seen on this device after a learning period (default 7 days).

```yaml
type: first_seen
condition:
  value: process.image_norm
  learning_days: 7
```

## 4. Limits enforced by the loader

* Max 64 conditions per rule, max 8 steps per sequence, max window 24 hours.
* State per sequence or threshold rule is capped (default 10000 keys), oldest dropped first, with a `ruru` health event when it happens.
* `first_seen` baselines are capped (default 50000 distinct values per rule, oldest dropped), so random temp file names cannot bloat the database.
* A rule that fails validation is not loaded, and the failure is shown in the console.
* Rules that look for PowerShell content should match `process.command_decoded` as well as `process.command_line`.
* Only signed rule bundles are loaded in release builds (see `docs/SECURITY.md`).

## 5. Tests

Every rule ships with at least 1 event list that must fire and 1 that must not. Tests use RES JSON.

```yaml
tests:
  - name: office spawns powershell
    events: [ tests/rdl/RURU-PROC-0001/positive.json ]
    want: fire
  - name: explorer spawns powershell
    events: [ tests/rdl/RURU-PROC-0001/negative.json ]
    want: quiet
```

## 6. Example rule

```yaml
id: RURU-PROC-0001
version: 1
title: An Office app started a command shell or script host
severity: high
status: experimental
type: match
select:
  category: process
  action: start
  where:
    process.parent.name: { in_ci: [winword.exe, excel.exe, powerpnt.exe, outlook.exe, onenote.exe] }
    process.name: { in_ci: [powershell.exe, pwsh.exe, cmd.exe, wscript.exe, cscript.exe, mshta.exe, rundll32.exe, regsvr32.exe] }
explanation: >
  {process.parent.name} started {process.name}. Documents and emails should not
  launch command tools. This is a common sign of a malicious attachment or macro.
attack: [T1204.002, T1059]
response: [guard.process_kill]
auto_response_allowed: false   # becomes true only when status is stable
tests:
  - { name: word starts powershell, events: [tests/rdl/RURU-PROC-0001/positive.json], want: fire }
  - { name: explorer starts powershell, events: [tests/rdl/RURU-PROC-0001/negative.json], want: quiet }
```

## 7. Third party rules

An optional importer for community rule formats may be added later, in its own package, keeping each rule's original licence and attribution in a separate folder (`rules/third_party/`). Ruru's own rules in `rules/` are always original.
