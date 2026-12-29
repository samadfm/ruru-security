// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '..');
const CONSOLE_DIR = join(REPO_ROOT, 'console');
const ALLOW_FILE = join(SCRIPT_DIR, 'npm-audit-allow.txt');
const FAIL_SEVERITIES = new Set(['moderate', 'high', 'critical']);
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const GHSA_RE = /GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/i;

function todayUTC() {
  return new Date().toISOString().slice(0, 10);
}

function loadAllowList() {
  const allowed = new Map();
  if (!existsSync(ALLOW_FILE)) {
    return allowed;
  }

  const today = todayUTC();
  const expired = [];
  const raw = readFileSync(ALLOW_FILE, 'utf8');
  const lines = raw.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const parts = line.split(/\s+/);
    if (parts.length < 3 || !DATE_RE.test(parts[1])) {
      throw new Error(
        `Invalid allow-list entry at ${ALLOW_FILE}:${i + 1}: expected "<advisory-id> <YYYY-MM-DD> <reason>"`
      );
    }
    const id = parts[0].toUpperCase();
    const expires = parts[1];
    const reason = parts.slice(2).join(' ');
    if (today >= expires) {
      expired.push({ id, expires, reason });
    }
    allowed.set(id, { id, expires, reason });
  }

  if (expired.length > 0) {
    console.error('FAILED: Expired npm audit exception(s) in scripts/npm-audit-allow.txt:');
    for (const item of expired) {
      console.error(`  - ${item.id} expired on ${item.expires} (${item.reason})`);
    }
    console.error('Upgrade the dependency and remove the expired exception.');
    process.exit(1);
  }

  return allowed;
}

function runNpmAuditJSON() {
  const candidates = [
    join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    resolve(dirname(process.execPath), '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'),
  ];

  let res;
  const npmCli = candidates.find((p) => existsSync(p));
  if (npmCli) {
    res = spawnSync(process.execPath, [npmCli, 'audit', '--json'], {
      cwd: CONSOLE_DIR,
      encoding: 'utf8',
      shell: false,
      maxBuffer: 16 * 1024 * 1024,
    });
  } else {
    res = spawnSync('npm', ['audit', '--json'], {
      cwd: CONSOLE_DIR,
      encoding: 'utf8',
      shell: false,
      maxBuffer: 16 * 1024 * 1024,
    });
  }

  if (res.error) {
    throw new Error(`Failed to execute npm audit: ${res.error.message}`);
  }
  const stdout = (res.stdout || '').trim();
  if (!stdout) {
    throw new Error(`npm audit returned empty output (exit=${res.status}): ${(res.stderr || '').trim()}`);
  }

  let report;
  try {
    report = JSON.parse(stdout);
  } catch (err) {
    throw new Error(`npm audit returned invalid JSON: ${err.message}`);
  }

  if (report.error) {
    throw new Error(
      `npm audit error (${report.error.code || 'UNKNOWN'}): ${report.error.summary || 'audit failed'}`
    );
  }
  return report;
}

function extractAdvisoryId(viaEntry) {
  if (typeof viaEntry.url === 'string') {
    const match = viaEntry.url.match(GHSA_RE);
    if (match) {
      return match[0].toUpperCase();
    }
  }
  if (viaEntry.source !== undefined && viaEntry.source !== null) {
    return String(viaEntry.source).toUpperCase();
  }
  return 'UNKNOWN';
}

function main() {
  const allowList = loadAllowList();
  const report = runNpmAuditJSON();
  const vulns = report.vulnerabilities || {};

  const advisories = new Map();
  const unexplainedPackages = [];

  for (const [pkgName, entry] of Object.entries(vulns)) {
    const severity = String(entry.severity || '').toLowerCase();
    if (!FAIL_SEVERITIES.has(severity)) {
      continue;
    }
    const viaList = Array.isArray(entry.via) ? entry.via : [];
    let linkedToKnown = false;
    for (const v of viaList) {
      if (v && typeof v === 'object') {
        linkedToKnown = true;
        const id = extractAdvisoryId(v);
        if (!advisories.has(id)) {
          advisories.set(id, {
            id,
            pkg: v.name || pkgName,
            severity: String(v.severity || severity).toLowerCase(),
            title: v.title || 'unknown advisory',
            url: v.url || '',
          });
        }
      } else if (typeof v === 'string' && Object.prototype.hasOwnProperty.call(vulns, v)) {
        linkedToKnown = true;
      }
    }
    if (!linkedToKnown) {
      unexplainedPackages.push(`${pkgName} (${severity})`);
    }
  }

  const unapproved = [];
  const activeExceptions = [];
  for (const adv of advisories.values()) {
    if (!FAIL_SEVERITIES.has(adv.severity)) {
      continue;
    }
    const allowed = allowList.get(adv.id);
    if (allowed) {
      activeExceptions.push({ adv, allowed });
    } else {
      unapproved.push(adv);
    }
  }

  if (unexplainedPackages.length > 0 || unapproved.length > 0) {
    console.error('FAILED: Unapproved console npm audit vulnerabilities (>= moderate):');
    for (const adv of unapproved) {
      console.error(`  - [${adv.severity}] ${adv.id} (${adv.pkg}): ${adv.title} ${adv.url}`);
    }
    for (const pkg of unexplainedPackages) {
      console.error(`  - Unexplained vulnerable package: ${pkg}`);
    }
    process.exit(1);
  }

  if (activeExceptions.length > 0) {
    console.log(`Console npm audit passed with ${activeExceptions.length} dated exception(s):`);
    for (const { adv, allowed } of activeExceptions) {
      console.log(`  - ${adv.id} (${adv.pkg}, expires ${allowed.expires}): ${allowed.reason}`);
    }
  } else {
    console.log('Console npm audit passed with 0 vulnerabilities (>= moderate).');
  }
}

main();
