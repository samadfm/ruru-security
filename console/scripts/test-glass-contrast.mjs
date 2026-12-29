// SPDX-License-Identifier: AGPL-3.0-only
// Ruru Glass contrast and CSS validation test
// Parses glass.css and validates:
// 1. Text colour on any surface token has contrast >= 4.5:1 against darkest/lightest aurora blend
// 2. All classes used in glass components exist in glass.css
// 3. No http/https URLs in console/src CSS

import { readFileSync, readdirSync, statSync } from 'fs';
import { join, extname, relative } from 'path';

const GLASS_CSS_PATH = join('src', 'styles', 'glass.css');
const BRIDGE_CSS_PATH = join('src', 'styles', 'legacy-bridge.css');
const UI_COMPONENTS_DIR = join('src', 'lib', 'ui');
const CONSOLE_SRC_DIR = join('src');

// The 15 glass components that should be checked
const GLASS_COMPONENTS = [
  'Card.svelte',
  'Button.svelte',
  'Input.svelte',
  'Select.svelte',
  'Textarea.svelte',
  'Toggle.svelte',
  'Tabs.svelte',
  'Table.svelte',
  'Badge.svelte',
  'StatusPill.svelte',
  'Modal.svelte',
  'Toast.svelte',
  'EmptyState.svelte',
  'Spinner.svelte',
  'Skeleton.svelte',
  'Sidebar.svelte',
  'Topbar.svelte',
];

function parseCSS(css) {
  const tokens = {};
  const classes = new Set();
  const urls = [];

  // Parse custom properties from :root (dark theme) variable block only
  // Match :root followed by whitespace and { (not :root[attr] which is light theme)
  const rootBlocks = css.match(/:root\s*\{([^}]+)\}/g) || [];
  for (const block of rootBlocks) {
    const propMatches = block.matchAll(/--([\w-]+):\s*([^;]+);/g);
    for (const prop of propMatches) {
      tokens[`--${prop[1]}`] = prop[2].trim();
    }
  }

  // Parse class selectors
  const classMatches = css.matchAll(/\.([a-zA-Z][\w-]*)/g);
  for (const match of classMatches) {
    classes.add(match[1]);
  }

  // Find URLs
  const urlMatches = css.matchAll(/url\(['"]?(https?:\/\/[^'")]+)['"]?\)/g);
  for (const match of urlMatches) {
    urls.push(match[1]);
  }

  return { tokens, classes, urls };
}

// Parse a CSS file into rules: { selector, classes, declarations: Map<prop, value> }
function parseRules(css) {
  const rules = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < css.length; i++) {
    if (css[i] === '{') depth++;
    else if (css[i] === '}') {
      depth--;
      if (depth === 0) {
        rules.push(css.slice(start, i + 1));
        start = i + 1;
      }
    }
  }
  const parsed = [];
  for (const rule of rules) {
    const brace = rule.indexOf('{');
    if (brace === -1) continue;
    const selector = rule.slice(0, brace);
    // Declarations apply to the subject: the last simple selector of the last
    // comma-separated segment (e.g. ".mod-on .mod-dot" applies to .mod-dot).
    const segments = selector.split(',');
    const lastSegment = segments[segments.length - 1];
    const lastPart = lastSegment.replace(/[\s>+~].*$/, '').trim();
    const classes = [];
    for (const m of lastPart.matchAll(/\.([a-zA-Z][\w-]*)/g)) classes.push(m[1]);
    const declBlock = rule.slice(brace + 1, rule.length - 1);
    const declarations = new Map();
    for (const decl of declBlock.split(';')) {
      const colon = decl.indexOf(':');
      if (colon === -1) continue;
      const prop = decl.slice(0, colon).trim().toLowerCase();
      const value = decl.slice(colon + 1).trim();
      if (prop && value) declarations.set(prop, value);
    }
    parsed.push({ selector, classes, declarations });
  }
  return parsed;
}

// Resolve a colour value, replacing var(--glass-*) tokens from the token map
function resolveColor(value, tokens) {
  value = value.trim();
  const varMatch = value.match(/^var\(--[\w-]+\)$/);
  if (varMatch) {
    const token = varMatch[0].slice(4, -1);
    return tokens[token] ? parseColor(tokens[token]) : null;
  }
  return parseColor(value);
}

// Foreground (text) colour declarations and background declarations per class
function classColours(rules, tokens) {
  const result = new Map();
  for (const rule of rules) {
    for (const cls of rule.classes) {
      let entry = result.get(cls);
      if (!entry) { entry = { fg: [], bg: [] }; result.set(cls, entry); }
      for (const [prop, value] of rule.declarations) {
        if (prop === 'color' || prop === 'fill') {
          const c = resolveColor(value, tokens);
          if (c) entry.fg.push({ prop, value, color: c });
        }
        if (prop === 'background' || prop === 'background-color') {
          const c = resolveColor(value, tokens);
          if (c) entry.bg.push({ prop, value, color: c });
        }
      }
    }
  }
  return result;
}

function hexToRgb(hex) {
  const clean = hex.replace('#', '');
  if (clean.length === 3) {
    return {
      r: parseInt(clean[0] + clean[0], 16),
      g: parseInt(clean[1] + clean[1], 16),
      b: parseInt(clean[2] + clean[2], 16),
    };
  }
  if (clean.length === 6) {
    return {
      r: parseInt(clean.slice(0, 2), 16),
      g: parseInt(clean.slice(2, 4), 16),
      b: parseInt(clean.slice(4, 6), 16),
    };
  }
  if (clean.length === 8) {
    return {
      r: parseInt(clean.slice(0, 2), 16),
      g: parseInt(clean.slice(2, 4), 16),
      b: parseInt(clean.slice(4, 6), 16),
      a: parseInt(clean.slice(6, 8), 16) / 255,
    };
  }
  return null;
}

function parseColor(color) {
  color = color.trim();

  // rgb/rgba
  const rgbMatch = color.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
  if (rgbMatch) {
    return {
      r: parseInt(rgbMatch[1]),
      g: parseInt(rgbMatch[2]),
      b: parseInt(rgbMatch[3]),
      a: rgbMatch[4] ? parseFloat(rgbMatch[4]) : 1,
    };
  }

  // hex
  const hexMatch = color.match(/^#([0-9a-fA-F]{3,8})$/);
  if (hexMatch) {
    const rgb = hexToRgb(hexMatch[1]);
    if (rgb) return { ...rgb, a: rgb.a ?? 1 };
  }

  // named colors (basic)
  const named = {
    white: { r: 255, g: 255, b: 255, a: 1 },
    black: { r: 0, g: 0, b: 0, a: 1 },
    transparent: { r: 0, g: 0, b: 0, a: 0 },
  };
  if (named[color.toLowerCase()]) return named[color.toLowerCase()];

  return null;
}

function blendColors(fg, bg) {
  const a = fg.a ?? 1;
  return {
    r: Math.round(fg.r * a + bg.r * (1 - a)),
    g: Math.round(fg.g * a + bg.g * (1 - a)),
    b: Math.round(fg.b * a + bg.b * (1 - a)),
  };
}

function luminance(r, g, b) {
  const srgb = [r, g, b].map(c => {
    c = c / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * srgb[0] + 0.7152 * srgb[1] + 0.0722 * srgb[2];
}

function contrastRatio(color1, color2) {
  const l1 = luminance(color1.r, color1.g, color1.b);
  const l2 = luminance(color2.r, color2.g, color2.b);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function getAuroraColors(tokens) {
  const darkest = parseColor(tokens['--glass-aurora-darkest'] || '#061a1f');
  const lightest = parseColor(tokens['--glass-aurora-lightest'] || '#1a3a4a');
  return { darkest, lightest };
}

function getSurfaceColors(tokens) {
  const surfaces = {};
  for (const [key, value] of Object.entries(tokens)) {
    if (key.includes('surface') && (key.includes('fill') || key.includes('solid'))) {
      const parsed = parseColor(value);
      if (parsed) surfaces[key] = parsed;
    }
  }
  return surfaces;
}

function getTextColors(tokens) {
  const texts = {};
  for (const [key, value] of Object.entries(tokens)) {
    if (key.includes('text') && !key.includes('inverse')) {
      const parsed = parseColor(value);
      if (parsed) texts[key] = parsed;
    }
  }
  return texts;
}

function getStatusColors(tokens) {
  const statuses = {};
  for (const [key, value] of Object.entries(tokens)) {
    if (key.includes('status') && (key.includes('protected') || key.includes('warning') || key.includes('danger') || key.includes('info')) && !key.includes('glow') && !key.includes('bg') && !key.includes('border')) {
      const parsed = parseColor(value);
      if (parsed) statuses[key] = parsed;
    }
  }
  return statuses;
}

function getButtonColors(tokens) {
  const buttons = {};
  for (const [key, value] of Object.entries(tokens)) {
    if (key.includes('btn') && (key.includes('primary') || key.includes('danger') || key.includes('from') || key.includes('to'))) {
      const parsed = parseColor(value);
      if (parsed) buttons[key] = parsed;
    }
  }
  return buttons;
}

function findAllSvelteFiles(dir) {
  const files = [];
  function walk(d) {
    for (const file of readdirSync(d)) {
      const full = join(d, file);
      const stat = statSync(full);
      if (stat.isDirectory()) {
        walk(full);
      } else if (extname(file) === '.svelte') {
        files.push(full);
      }
    }
  }
  walk(dir);
  return files;
}

function extractClassesFromSvelte(content) {
  const classes = new Set();
  // Match class="..." or class='...' or class=`...`
  const classAttrMatches = content.matchAll(/class\s*=\s*["'`]([^"'`]+)["'`]/g);
  for (const match of classAttrMatches) {
    const classContent = match[1];
    // Skip dynamic class expressions (contain JS operators)
    if (/[{}=&|<>!+\-*/%?:()]/.test(classContent)) continue;
    for (const cls of classContent.split(/\s+/)) {
      if (cls.trim()) classes.add(cls.trim());
    }
  }
  // Match class:xxx shorthand
  const classShorthandMatches = content.matchAll(/class:([\w-]+)/g);
  for (const match of classShorthandMatches) {
    classes.add(match[1]);
  }
  return classes;
}

function main() {
  let hasErrors = false;

  console.log('Reading glass.css...');
  const glassCss = readFileSync(GLASS_CSS_PATH, 'utf-8');
  const { tokens, classes: glassClasses, urls: glassUrls } = parseCSS(glassCss);

  console.log('Reading legacy-bridge.css...');
  const bridgeCss = readFileSync(BRIDGE_CSS_PATH, 'utf-8');
  const { classes: bridgeClasses, urls: bridgeUrls } = parseCSS(bridgeCss);
  const bridgeRules = parseRules(bridgeCss);

  // Test 1: No external URLs in glass.css
  console.log('\n=== Test 1: No external URLs in glass.css ===');
  if (glassUrls.length > 0) {
    console.error('FAIL: Found external URLs in glass.css:');
    for (const url of glassUrls) {
      console.error(`  ${url}`);
    }
    hasErrors = true;
  } else {
    console.log('PASS: No external URLs found in glass.css');
  }

  // Test 1b: No external URLs in legacy-bridge.css
  console.log('\n=== Test 1b: No external URLs in legacy-bridge.css ===');
  if (bridgeUrls.length > 0) {
    console.error('FAIL: Found external URLs in legacy-bridge.css:');
    for (const url of bridgeUrls) {
      console.error(`  ${url}`);
    }
    hasErrors = true;
  } else {
    console.log('PASS: No external URLs found in legacy-bridge.css');
  }

  // Test 2: No external URLs in any console/src CSS
  console.log('\n=== Test 2: No external URLs in console/src CSS ===');
  function findCssFiles(dir) {
    const files = [];
    function walk(d) {
      for (const file of readdirSync(d)) {
        const full = join(d, file);
        const stat = statSync(full);
        if (stat.isDirectory()) {
          walk(full);
        } else if (extname(file) === '.css') {
          files.push(full);
        }
      }
    }
    walk(dir);
    return files;
  }

  const allCssFiles = findCssFiles(CONSOLE_SRC_DIR);
  let urlErrors = 0;
  for (const file of allCssFiles) {
    const content = readFileSync(file, 'utf-8');
    const urlMatches = content.matchAll(/url\(['"]?(https?:\/\/[^'")]+)['"]?\)/g);
    for (const match of urlMatches) {
      console.error(`FAIL: ${relative(process.cwd(), file)} contains external URL: ${match[1]}`);
      urlErrors++;
      hasErrors = true;
    }
  }
  if (urlErrors === 0) {
    console.log(`PASS: No external URLs in ${allCssFiles.length} CSS files`);
  }

  // Test 3: Contrast validation
  console.log('\n=== Test 3: Contrast validation (WCAG AA >= 4.5:1) ===');
  const { darkest, lightest } = getAuroraColors(tokens);
  const surfaces = getSurfaceColors(tokens);
  const texts = getTextColors(tokens);
  const statuses = getStatusColors(tokens);
  const buttons = getButtonColors(tokens);

  // Also test status colours on their backgrounds
  const statusBackgrounds = {};
  for (const [key, value] of Object.entries(tokens)) {
    if (key.includes('status') && key.includes('bg')) {
      const parsed = parseColor(value);
      if (parsed) statusBackgrounds[key] = parsed;
    }
  }

  let contrastErrors = 0;

  // Test text on surfaces against darkest/lightest aurora
  for (const [surfaceName, surfaceColor] of Object.entries(surfaces)) {
    // Blend surface over darkest aurora
    const onDarkest = blendColors(surfaceColor, darkest);
    // Blend surface over lightest aurora
    const onLightest = blendColors(surfaceColor, lightest);

    for (const [textName, textColor] of Object.entries(texts)) {
      const ratioDarkest = contrastRatio(textColor, onDarkest);
      const ratioLightest = contrastRatio(textColor, onLightest);
      const minRatio = Math.min(ratioDarkest, ratioLightest);

      if (minRatio < 4.5) {
        console.error(`FAIL: ${textName} on ${surfaceName} contrast ${minRatio.toFixed(2)}:1 (darkest: ${ratioDarkest.toFixed(2)}:1, lightest: ${ratioLightest.toFixed(2)}:1)`);
        contrastErrors++;
        hasErrors = true;
      }
    }
  }

  // Test status colours on their backgrounds
  for (const [statusName, statusColor] of Object.entries(statuses)) {
    const bgKey = statusName + '-bg';
    const bgColor = statusBackgrounds[bgKey];
    if (bgColor) {
      const ratio = contrastRatio(statusColor, bgColor);
      if (ratio < 4.5) {
        console.error(`FAIL: ${statusName} on ${bgKey} contrast ${ratio.toFixed(2)}:1`);
        contrastErrors++;
        hasErrors = true;
      }
    }
  }

  // Test button text (inverse) on button backgrounds
  const inverseColor = parseColor(tokens['--glass-text-inverse']);
  if (inverseColor) {
    for (const [btnName, btnColor] of Object.entries(buttons)) {
      if (btnName.includes('from') || btnName.includes('to')) {
        const ratio = contrastRatio(inverseColor, btnColor);
        if (ratio < 4.5) {
          console.error(`FAIL: Button text on ${btnName} contrast ${ratio.toFixed(2)}:1`);
          contrastErrors++;
          hasErrors = true;
        }
      }
    }
  }

  if (contrastErrors === 0) {
    console.log('PASS: All contrast ratios >= 4.5:1');
  }

  // Test 3b: Contrast of colours declared in legacy-bridge.css (text on glass)
  console.log('\n=== Test 3b: Legacy bridge colour contrast (WCAG AA >= 4.5:1) ===');
  const bridgeColours = classColours(bridgeRules, tokens);
  const pageBackground = parseColor(tokens['--glass-bg-deep'] || '#060a12');
  // chart-track is a deliberately translucent decorative track, not text
  const graphicFills = new Set(['chart-track']);
  let bridgeContrastErrors = 0;
  for (const [cls, colours] of bridgeColours) {
    for (const fg of colours.fg) {
      if (fg.prop === 'fill' && graphicFills.has(cls)) continue;
      const backgrounds = colours.bg.length > 0 ? colours.bg : [{ color: pageBackground, prop: 'background', value: 'page background' }];
      for (const bg of backgrounds) {
        // Resolve translucent layers to their apparent colour on the page
        const apparentBg = bg.color.a !== undefined && bg.color.a < 1 ? blendColors(bg.color, pageBackground) : bg.color;
        const apparentFg = fg.color.a !== undefined && fg.color.a < 1 ? blendColors(fg.color, apparentBg) : fg.color;
        const ratio = contrastRatio(apparentFg, apparentBg);
        if (ratio < 4.5) {
          console.error(`FAIL: legacy-bridge.css .${cls} ${fg.prop} ${fg.value} on ${bg.prop} ${bg.value} contrast ${ratio.toFixed(2)}:1`);
          bridgeContrastErrors++;
          hasErrors = true;
        }
      }
    }
  }
  if (bridgeContrastErrors === 0) {
    console.log('PASS: All legacy bridge text colours >= 4.5:1');
  }

  // Test 4: All classes used in glass components exist in glass.css or the legacy bridge
  console.log('\n=== Test 4: Component classes exist in glass.css ===');
  const allSvelteFiles = findAllSvelteFiles(UI_COMPONENTS_DIR);
  // Filter to only the 15 glass components
  const componentFiles = allSvelteFiles.filter(f => GLASS_COMPONENTS.some(c => f.endsWith(c)));

  // mt-16 and glass-visually-hidden are now defined in legacy-bridge.css and
  // glass.css respectively, so nothing is allowed to be missing here.
  const allowedMissing = new Set();

  let missingClasses = 0;

  for (const file of componentFiles) {
    const content = readFileSync(file, 'utf-8');
    const usedClasses = extractClassesFromSvelte(content);

    for (const cls of usedClasses) {
      if (allowedMissing.has(cls)) continue;
      if (glassClasses.has(cls) || bridgeClasses.has(cls)) continue;
      // Check if it's a dynamic class like glass-button--{variant}
      if (cls.includes('{') || cls.includes('}')) continue;
      // Check if it's a standard HTML class or from old ui.css
      if (cls.startsWith('ui-')) continue; // old classes, will be migrated

      console.error(`FAIL: ${relative(process.cwd(), file)} uses class "${cls}" not found in glass.css`);
      missingClasses++;
      hasErrors = true;
    }
  }

  if (missingClasses === 0) {
    console.log('PASS: All glass component classes found in glass.css');
  }

  // Summary
  console.log('\n=== SUMMARY ===');
  if (hasErrors) {
    console.error('FAIL: One or more tests failed');
    process.exit(1);
  } else {
    console.log('PASS: All tests passed');
    process.exit(0);
  }
}

main();