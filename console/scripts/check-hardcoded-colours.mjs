// SPDX-License-Identifier: AGPL-3.0-only
// Source test: checks that shell components use only CSS custom properties (tokens) for colours
// No hardcoded hex, rgb, hsl, or named colours allowed in shell component styles

import { readFileSync } from 'fs';
import { join } from 'path';

const SHELL_COMPONENTS = [
  'src/App.svelte',
  'src/components/SignInView.svelte',
  'src/lib/ui/Sidebar.svelte',
  'src/lib/ui/Topbar.svelte',
  'src/lib/ui/Modal.svelte',
  'src/lib/ui/Toast.svelte',
  'src/lib/ui/Drawer.svelte',
  'src/pages/DashboardPage.svelte',
];

// Colour patterns to detect (hex, rgb, hsl, named colours)
// Excludes CSS custom properties (var(--glass-*))
const COLOUR_PATTERNS = [
  // Hex colours: #fff, #ffffff, #ff0000, etc.
  /#[0-9a-fA-F]{3,8}\b/g,
  // RGB/RGBA: rgb(255, 0, 0), rgba(255, 0, 0, 0.5)
  /rgba?\([^)]+\)/g,
  // HSL/HSLA: hsl(0, 100%, 50%), hsla(0, 100%, 50%, 0.5)
  /hsla?\([^)]+\)/g,
  // Named CSS colours (common ones that might be used)
  /\b(red|green|blue|yellow|orange|purple|pink|cyan|magenta|lime|teal|indigo|violet|white|black|gray|grey|silver|maroon|olive|navy|aqua|fuchsia)\b/g,
];

// Allowed patterns (CSS custom properties, transparent, currentColor, inherit)
const ALLOWED_PATTERNS = [
  /var\(--glass-[^)]+\)/g,
  /var\(--ui-[^)]+\)/g, // Legacy UI tokens (transitional)
  /\btransparent\b/g,
  /\bcurrentColor\b/g,
  /\binherit\b/g,
  /\binitial\b/g,
  /\bunset\b/g,
];

function extractStyleBlocks(content) {
  const styleBlocks = [];
  const styleRegex = /<style[^>]*>([\s\S]*?)<\/style>/g;
  let match;
  while ((match = styleRegex.exec(content)) !== null) {
    styleBlocks.push(match[1]);
  }
  return styleBlocks;
}

function checkForHardcodedColours(css) {
  const violations = [];

  for (const pattern of COLOUR_PATTERNS) {
    const matches = css.matchAll(pattern);
    for (const match of matches) {
      const matchedText = match[0];
      const index = match.index || 0;

      // Check if this match is inside an allowed pattern
      let isAllowed = false;
      for (const allowed of ALLOWED_PATTERNS) {
        // Check if the matched text is part of an allowed pattern
        const beforeContext = css.substring(Math.max(0, index - 20), index);
        const afterContext = css.substring(index, index + matchedText.length + 20);
        const context = beforeContext + matchedText + afterContext;

        if (allowed.test(context)) {
          isAllowed = true;
          break;
        }
      }

      if (!isAllowed) {
        // Find line number
        const linesBefore = css.substring(0, index).split('\n');
        const lineNumber = linesBefore.length;
        const lineContent = linesBefore[linesBefore.length - 1].trim();

        violations.push({
          colour: matchedText,
          line: lineNumber,
          context: lineContent,
        });
      }
    }
  }

  return violations;
}

function main() {
  console.log('Checking shell components for hardcoded colours...\n');

  let totalViolations = 0;
  let hasErrors = false;

  for (const component of SHELL_COMPONENTS) {
    const filePath = join(process.cwd(), component);
    let content;

    try {
      content = readFileSync(filePath, 'utf-8');
    } catch {
      console.error(`  ✗ ${component}: File not found`);
      hasErrors = true;
      continue;
    }

    const styleBlocks = extractStyleBlocks(content);
    let componentViolations = 0;

    for (const styleBlock of styleBlocks) {
      const violations = checkForHardcodedColours(styleBlock);
      componentViolations += violations.length;

      for (const v of violations) {
        console.log(`  ✗ ${component}:${v.line}`);
        console.log(`    Hardcoded colour: ${v.colour}`);
        console.log(`    Context: ${v.context}`);
        console.log();
      }
    }

    if (componentViolations === 0) {
      console.log(`  ✓ ${component}: No hardcoded colours found`);
    } else {
      totalViolations += componentViolations;
      hasErrors = true;
    }
  }

  console.log(`\n${'='.repeat(50)}`);
  if (hasErrors) {
    console.log(`FAIL: Found ${totalViolations} hardcoded colour(s) in shell components`);
    console.log('All colours must use CSS custom properties (var(--glass-*) or var(--ui-*))');
    process.exit(1);
  } else {
    console.log('PASS: All shell components use only CSS custom properties for colours');
    process.exit(0);
  }
}

main();