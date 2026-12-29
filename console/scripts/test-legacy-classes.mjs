// SPDX-License-Identifier: AGPL-3.0-only
// Strict legacy class test.
// Fails when a class used in a .svelte class attribute is defined in neither
// glass.css, nor legacy-bridge.css, nor the component's own <style> block,
// unless it is in the explicit utility allowlist below.
// This keeps the legacy bridge (legacy-bridge.css) honest: every class still
// referenced by a .svelte file must have a definition somewhere.
import { readFileSync, readdirSync, statSync } from 'fs';
import { join, extname, relative } from 'path';

const ROOT = join('src');
const GLASS_CSS = join('src', 'styles', 'glass.css');
const BRIDGE_CSS = join('src', 'styles', 'legacy-bridge.css');

// Short explicit list of utility names that are intentionally generic and have
// no definition in any stylesheet. Add to this list only for genuine utilities
// and only after confirming the class cannot be defined in glass.css or the
// component's own style block.
const UTILITY_ALLOWLIST = new Set([]);

function findSvelteFiles(dir) {
  const files = [];
  function walk(d) {
    for (const file of readdirSync(d)) {
      const full = join(d, file);
      const stat = statSync(full);
      if (stat.isDirectory()) walk(full);
      else if (extname(file) === '.svelte') files.push(full);
    }
  }
  walk(dir);
  return files;
}

function classesInCss(css) {
  const classes = new Set();
  for (const m of css.matchAll(/\.([a-zA-Z][\w-]*)(?=[[,#>:() \n{])/g)) {
    classes.add(m[1]);
  }
  return classes;
}

function classesInStyleBlock(block) {
  const classes = new Set();
  // Class selectors anywhere in the style block, including inside @media blocks
  // and descendant selectors (.glass-breadcrumbs .separator). A class selector
  // is followed by declarations, so look ahead past anything up to the next
  // ';' or '}' which ends the selector or rule.
  for (const m of block.matchAll(/\.([a-zA-Z][\w-]*)(?=[\s\S]*?[;}])/g)) {
    classes.add(m[1]);
  }
  return classes;
}

function extractUsedClasses(content) {
  const classes = new Set();
  // class="..." / class='...' / class=`...` — skip dynamic expressions
  for (const m of content.matchAll(/class\s*=\s*["'`]([^"'`]+)["'`]/g)) {
    const classContent = m[1];
    if (new RegExp('[{}=&|<>!+*/%?:()]').test(classContent)) continue;
    for (const cls of classContent.split(/\s+/)) {
      if (cls.trim()) classes.add(cls.trim());
    }
  }
  // class:name shorthand with a static name
  for (const m of content.matchAll(/class:([\w-]+)/g)) classes.add(m[1]);
  return classes;
}

function main() {
  let hasErrors = false;
  const glassCss = readFileSync(GLASS_CSS, 'utf-8');
  const bridgeCss = readFileSync(BRIDGE_CSS, 'utf-8');
  const definedClasses = new Set([...classesInCss(glassCss), ...classesInCss(bridgeCss)]);

  const files = findSvelteFiles(ROOT);
  let checkedClasses = 0;

  for (const file of files) {
    const content = readFileSync(file, 'utf-8');
    const usedClasses = extractUsedClasses(content);
    const localClasses = classesInStyleBlock(
      [...content.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map(m => m[1]).join('\n')
    );

    for (const cls of [...usedClasses].sort()) {
      checkedClasses++;
      if (definedClasses.has(cls)) continue;
      if (localClasses.has(cls)) continue;
      if (UTILITY_ALLOWLIST.has(cls)) continue;
      console.error(`FAIL: ${relative(process.cwd(), file)} uses class "${cls}" which is defined in neither glass.css, legacy-bridge.css, nor the component's own <style> block, and is not in the utility allowlist`);
      hasErrors = true;
    }
  }

  console.log(`Checked ${checkedClasses} class usages across ${files.length} .svelte files against ${definedClasses.size} defined legacy/glass classes`);
  if (hasErrors) {
    console.error('FAIL: undefined legacy class usage found');
    process.exit(1);
  }
  console.log("PASS: Every class used in a .svelte class attribute is defined in glass.css, legacy-bridge.css, the component's own <style> block, or the utility allowlist");
  process.exit(0);
}

main();
