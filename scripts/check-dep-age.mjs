#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Checks that every dependency version in go.sum and console/package-lock.json
// was published at least 7 days ago per docs/SUPPLY_CHAIN.md, unless explicitly
// listed in scripts/dep-age-allow.txt (reviewed by Sam).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const COOLDOWN_DAYS = 7;
const COOLDOWN_MS = COOLDOWN_DAYS * 24 * 60 * 60 * 1000;
const CONCURRENCY = 8;

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '..');
const allowFile = path.join(scriptDir, 'dep-age-allow.txt');

/**
 * Loads allow-listed entries of the form "npm:pkg@ver" or "go:mod@ver".
 */
function loadAllowList(filePath) {
  const allowed = new Set();
  if (!fs.existsSync(filePath)) {
    return allowed;
  }
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.replace(/#.*$/, '').trim();
    if (line.length > 0) {
      allowed.add(line);
    }
  }
  return allowed;
}

/**
 * Encodes a Go module path for proxy.golang.org (!x for uppercase X).
 */
function escapeGoModulePath(mod) {
  return mod.replace(/[A-Z]/g, (ch) => '!' + ch.toLowerCase());
}

/**
 * Parses unique module@version pairs from go.sum.
 */
function parseGoSum(filePath) {
  if (!fs.existsSync(filePath)) {
    return [];
  }
  const seen = new Set();
  const items = [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) continue;
    const mod = parts[0];
    const ver = parts[1].replace(/\/go\.mod$/, '');
    const key = `${mod}@${ver}`;
    if (!seen.has(key)) {
      seen.add(key);
      items.push({ ecosystem: 'go', name: mod, version: ver });
    }
  }
  return items;
}

/**
 * Parses unique package@version pairs from console/package-lock.json.
 */
function parsePackageLock(filePath) {
  if (!fs.existsSync(filePath)) {
    return [];
  }
  const lock = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  const packages = lock.packages || {};
  const seen = new Set();
  const items = [];
  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (!pkgPath || !meta || typeof meta.version !== 'string') continue;
    const marker = 'node_modules/';
    const idx = pkgPath.lastIndexOf(marker);
    if (idx < 0) continue;
    const name = pkgPath.slice(idx + marker.length);
    const version = meta.version;
    const key = `${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      items.push({ ecosystem: 'npm', name, version });
    }
  }
  return items;
}

async function fetchNpmPublishTime(name, version) {
  const encoded = encodeURIComponent(name).replace(/^%40/, '@');
  const url = `https://registry.npmjs.org/${encoded}`;
  const resp = await fetch(url, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(15000),
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} from npm registry for ${name}`);
  }
  const data = await resp.json();
  const iso = data?.time?.[version];
  if (!iso) {
    throw new Error(`Missing publish time for npm:${name}@${version}`);
  }
  return new Date(iso);
}

async function fetchGoPublishTime(mod, version) {
  const escaped = escapeGoModulePath(mod);
  const url = `https://proxy.golang.org/${escaped}/@v/${encodeURIComponent(version)}.info`;
  const resp = await fetch(url, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(15000),
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status} from proxy.golang.org for ${mod}@${version}`);
  }
  const data = await resp.json();
  if (!data?.Time) {
    throw new Error(`Missing Time field for go:${mod}@${version}`);
  }
  return new Date(data.Time);
}

async function runPool(items, worker) {
  const results = [];
  let index = 0;
  async function next() {
    while (index < items.length) {
      const current = items[index++];
      results.push(await worker(current));
    }
  }
  const workers = Array.from({ length: Math.min(CONCURRENCY, items.length) }, () => next());
  await Promise.all(workers);
  return results;
}

async function main() {
  const allowList = loadAllowList(allowFile);
  const goItems = parseGoSum(path.join(repoRoot, 'go.sum'));
  const npmItems = parsePackageLock(path.join(repoRoot, 'console', 'package-lock.json'));
  const allItems = [...goItems, ...npmItems];

  if (allItems.length === 0) {
    console.log('No external dependencies found in go.sum or console/package-lock.json.');
    process.exit(0);
  }

  const nowMs = Date.now();
  const tooNew = [];
  const errors = [];
  let checked = 0;
  let skippedAllowed = 0;

  await runPool(allItems, async (item) => {
    const id = `${item.ecosystem}:${item.name}@${item.version}`;
    if (allowList.has(id)) {
      skippedAllowed++;
      return;
    }
    try {
      const pubDate =
        item.ecosystem === 'npm'
          ? await fetchNpmPublishTime(item.name, item.version)
          : await fetchGoPublishTime(item.name, item.version);
      checked++;
      const ageMs = nowMs - pubDate.getTime();
      if (ageMs < COOLDOWN_MS) {
        const ageDays = (ageMs / (24 * 60 * 60 * 1000)).toFixed(2);
        tooNew.push({ id, published: pubDate.toISOString(), ageDays });
      }
    } catch (err) {
      errors.push({ id, error: err instanceof Error ? err.message : String(err) });
    }
  });

  console.log(
    `Checked ${checked} dependency version(s) (${skippedAllowed} allow-listed, cooldown ${COOLDOWN_DAYS} days).`
  );

  if (tooNew.length > 0) {
    console.error(`FAILED: ${tooNew.length} dependency version(s) are newer than ${COOLDOWN_DAYS} days:`);
    for (const item of tooNew) {
      console.error(`  - ${item.id} (published ${item.published}, age ${item.ageDays} days)`);
    }
    console.error('Review and add approved exceptions to scripts/dep-age-allow.txt.');
    process.exit(1);
  }

  if (errors.length > 0) {
    console.error(`FAILED: could not verify publish age for ${errors.length} dependency version(s):`);
    for (const e of errors.slice(0, 10)) {
      console.error(`  - ${e.id}: ${e.error}`);
    }
    process.exit(1);
  }

  console.log('All dependency versions satisfy the 7 day cooldown rule.');
}

main();
