// SPDX-License-Identifier: AGPL-3.0-only
// Ruru Glass hardcoded color validation test
// Checks that shell components don't use hardcoded colors (hex, rgb, named colors)
// Only CSS custom properties (tokens) should be used.

import { readFileSync } from 'fs';
import { join } from 'path';

const SHELL_COMPONENTS = [
  'src/App.svelte',
  'src/pages/DashboardPage.svelte',
  'src/components/SignInView.svelte',
  'src/lib/ui/Sidebar.svelte',
  'src/lib/ui/Topbar.svelte',
  'src/lib/ui/Toast.svelte',
  'src/lib/ui/Modal.svelte',
  'src/lib/ui/Drawer.svelte',
];

// Regex to find hardcoded colors in style attributes, inline styles, or class definitions
// Matches: #rgb, #rgba, #rrggbb, #rrggbbaa, rgb(), rgba(), hsl(), hsla(), named colors
const HARDCODED_COLOR_REGEX = /(?:^|[^a-zA-Z0-9_-])(?:#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\b|rgba?\([^)]+\)|hsla?\([^)]+\)|\b(?:red|blue|green|yellow|orange|purple|pink|brown|gray|grey|black|white|cyan|magenta|lime|olive|maroon|navy|teal|silver|gold|indigo|violet|coral|salmon|tomato|orchid|plum|khaki|azure|ivory|beige|mint|lavender|peru|tan|wheat|thistle|snow|linen|honeydew|aliceblue|ghostwhite|mintcream|seashell|oldlace|floralwhite|lavenderblush|papayawhip|blanchedalmond|bisque|peachpuff|navajowhite|moccasin|cornsilk|lemonchiffon|lightgoldenrodyellow|lightyellow|ivory|lightcyan|lightblue|lightgreen|lightgray|lightgrey|lightpink|lightsalmon|lightseagreen|lightskyblue|lightslategray|lightslategrey|lightsteelblue|lightcyan|palegoldenrod|palegreen|paleturquoise|palevioletred|wheat|whitesmoke)\b)/gi;

// Allowed exceptions - these are CSS custom property references or valid usage
const ALLOWED_PATTERNS = [
  /var\(--[\w-]+\)/,  // CSS custom properties
  /currentColor/,      // currentColor keyword
  /transparent/,       // transparent keyword
  /inherit/,           // inherit keyword
  /initial/,           // initial keyword
  /unset/,             // unset keyword
];

function isAllowedColor(match, context) {
  // Check if the match is part of a var() or other allowed pattern
  const beforeContext = context.slice(Math.max(0, context.indexOf(match) - 10), context.indexOf(match));
  const afterContext = context.slice(context.indexOf(match) + match.length, context.indexOf(match) + match.length + 10);
  const fullContext = beforeContext + match + afterContext;
  
  for (const pattern of ALLOWED_PATTERNS) {
    if (pattern.test(fullContext)) {
      return true;
    }
  }
  
  // Check if it's inside a comment
  const lineStart = context.lastIndexOf('\n', context.indexOf(match)) + 1;
  const line = context.slice(lineStart, context.indexOf('\n', context.indexOf(match)));
  if (line.trimStart().startsWith('//') || line.includes('/*')) {
    return true;
  }
  
  return false;
}

function extractStyleContent(svelteContent) {
  const styleBlocks = [];
  const styleRegex = /<style[^>]*>([\s\S]*?)<\/style>/gi;
  let match;
  while ((match = styleRegex.exec(svelteContent)) !== null) {
    styleBlocks.push(match[1]);
  }
  return styleBlocks.join('\n');
}

function extractInlineStyles(svelteContent) {
  const inlineStyles = [];
  // Match style="..." or style='...' or style={`...`}
  const styleAttrRegex = /style\s*=\s*(["'`])([\s\S]*?)\1/g;
  let match;
  while ((match = styleAttrRegex.exec(svelteContent)) !== null) {
    inlineStyles.push(match[2]);
  }
  return inlineStyles.join('\n');
}

function checkFile(filePath) {
  const content = readFileSync(filePath, 'utf-8');
  const styleContent = extractStyleContent(content);
  const inlineStyleContent = extractInlineStyles(content);
  const fullContent = styleContent + '\n' + inlineStyleContent + '\n' + content; // Also check template for hardcoded colors in class names
  
  const errors = [];
  const matches = fullContent.matchAll(HARDCODED_COLOR_REGEX);
  
  for (const match of matches) {
    const matchedColor = match[0];
    const index = match.index ?? 0;
    
    if (!isAllowedColor(matchedColor, fullContent)) {
      // Find line number
      const beforeText = fullContent.slice(0, index);
      const lineNumber = beforeText.split('\n').length;
      
      // Get context line
      const lineStart = fullContent.lastIndexOf('\n', index) + 1;
      const lineEnd = fullContent.indexOf('\n', index);
      const contextLine = fullContent.slice(lineStart, lineEnd === -1 ? undefined : lineEnd).trim();
      
      errors.push({
        color: matchedColor,
        line: lineNumber,
        context: contextLine,
      });
    }
  }
  
  return errors;
}

function main() {
  let hasErrors = false;
  let totalErrors = 0;
  
  console.log('=== Ruru Glass Hardcoded Color Test ===\n');
  
  for (const componentPath of SHELL_COMPONENTS) {
    const fullPath = join(process.cwd(), componentPath);
    
    try {
      const errors = checkFile(fullPath);
      
      if (errors.length > 0) {
        console.error(`FAIL: ${componentPath} has ${errors.length} hardcoded color(s):`);
        for (const err of errors) {
          console.error(`  Line ${err.line}: ${err.color}`);
          console.error(`    Context: ${err.context}`);
        }
        hasErrors = true;
        totalErrors += errors.length;
      } else {
        console.log(`PASS: ${componentPath} - no hardcoded colors`);
      }
    } catch (err) {
      if (err.code === 'ENOENT') {
        console.log(`SKIP: ${componentPath} - file not found`);
      } else {
        throw err;
      }
    }
  }
  
  console.log('\n=== SUMMARY ===');
  if (hasErrors) {
    console.error(`FAIL: Found ${totalErrors} hardcoded color(s) in shell components`);
    console.error('All colors must use CSS custom properties (tokens) from glass.css');
    process.exit(1);
  } else {
    console.log('PASS: All shell components use only CSS tokens for colors');
    process.exit(0);
  }
}

main();