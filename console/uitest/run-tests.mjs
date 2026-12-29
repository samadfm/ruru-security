// SPDX-License-Identifier: AGPL-3.0-only
import { chromium } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const BASE_URL = process.env.UITEST_BASE_URL || 'http://127.0.0.1:34567';
const REPORT_DIR = path.resolve(__dirname, '../../dist/uitest');

const VIEWPORTS = [
  { name: 'mobile', width: 360, height: 740 },
  { name: 'tablet', width: 768, height: 1024 },
  { name: 'laptop', width: 1280, height: 800 },
  { name: 'desktop', width: 1920, height: 1080 },
];

export const HOME_FORBIDDEN_WORDING_RE = /microsoft|entra|office 365|google/i;

export function isHomeUiRoute(routePath) {
  return routePath === '/home' || routePath === '/signup' || /^\/h(\/|$)/.test(routePath);
}

export function findHomeForbiddenWording(routePath, bodyText) {
  if (!isHomeUiRoute(routePath)) return null;
  const text = typeof bodyText === 'string' ? bodyText : '';
  const match = text.match(HOME_FORBIDDEN_WORDING_RE);
  return match ? match[0] : null;
}

const DEVICE_SCALE_FACTOR = 1.5;

let allRoutes = [];
let sessionCookie = null;
const failures = [];

// Ensure report directory exists
if (!fs.existsSync(REPORT_DIR)) {
  fs.mkdirSync(REPORT_DIR, { recursive: true });
}

async function fetchRoutes() {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  
  const response = await page.goto(`${BASE_URL}/uitest/routes`);
  if (!response || !response.ok()) {
    throw new Error(`Failed to fetch routes from ${BASE_URL}/uitest/routes: ${response?.status()}`);
  }
  allRoutes = await response.json();
  console.log(`Fetched ${allRoutes.length} routes`);

  const cookieResponse = await page.goto(`${BASE_URL}/uitest/session-cookie`);
  if (!cookieResponse || !cookieResponse.ok()) {
    throw new Error(`Failed to fetch session cookie: ${cookieResponse?.status()}`);
  }
  const cookieData = await cookieResponse.json();
  sessionCookie = { name: cookieData.cookieName, value: cookieData.cookieValue };
  console.log(`Session cookie: ${sessionCookie.name}`);

  await browser.close();
}

async function testRoute(browser, route, viewport) {
  const page = await browser.newPage({
    viewport: { width: viewport.width, height: viewport.height },
    deviceScaleFactor: DEVICE_SCALE_FACTOR,
  });

  console.log(`  Testing ${route.path} at ${viewport.name} (${viewport.width}x${viewport.height})`);

  // Collect console errors/warnings
  const consoleMessages = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error' || msg.type() === 'warning') {
      consoleMessages.push({ type: msg.type(), text: msg.text() });
    }
  });

  // Collect uncaught exceptions
  const exceptions = [];
  page.on('pageerror', (err) => {
    exceptions.push(err.message);
  });

  // Collect CSP violations
  const cspViolations = [];
  page.on('securitypolicyviolation', (event) => {
    cspViolations.push(`CSP violation: ${event.violatedDirective} blocked ${event.blockedURI}`);
  });

  // Track failed same-origin requests
  const failedRequests = [];
  page.on('response', (response) => {
    const url = response.url();
    if (url.startsWith(BASE_URL) && response.status() >= 400) {
      const isAuthEndpoint = url.includes('/api/v1/auth/');
      const isFeatureFlagged404 = response.status() === 404 && url.includes('/api/v1/settings/');
      if (!isAuthEndpoint && !isFeatureFlagged404) {
        failedRequests.push({ url, status: response.status() });
      }
    }
  });

  // Inject session cookie before visiting authenticated routes. The uitest server
  // issues a ruru_uitest_session cookie and copies it to __Host-ruru_session (the
  // name the auth middleware expects) via copyUITestSessionCookie middleware.
  if (route.requiresAuth !== false) {
    await page.context().addCookies([{
      name: sessionCookie.name,
      value: sessionCookie.value,
      domain: '127.0.0.1',
      path: '/',
      httpOnly: true,
      secure: false,
      sameSite: 'Lax',
    }]);
  }

  const routeUrl = `${BASE_URL}${route.path}`;
  await page.goto(routeUrl, { waitUntil: 'load', timeout: 30000 });

  // Wait for any spinners to disappear (max 10 seconds)
  await page.waitForTimeout(1000);
  try {
    await page.waitForFunction(() => {
      const spinners = document.querySelectorAll('[role="progressbar"]:not(.progress-bar), .spinner, [class*="spinner"]');
      return Array.from(spinners).every(el => {
        const style = window.getComputedStyle(el);
        return style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0';
      });
    }, { timeout: 10000 });
  } catch {
    const spinner = await page.$('[role="progressbar"], .spinner, [class*="spinner"]');
    if (spinner) {
      const box = await spinner.boundingBox();
      failures.push({
        route: route.path,
        viewport: viewport.name,
        type: 'stuck_spinner',
        selector: '[role="progressbar"], .spinner, [class*="spinner"]',
        coordinates: box ? { x: box.x, y: box.y, width: box.width, height: box.height } : undefined,
        message: 'Spinner/progressbar still visible after 10 seconds',
      });
    }
  }

  // Fail if the sign-in shell appears on any route. Every route requires an
  // authenticated session; the uitest session must make the real auth
  // middleware accept the session so the dashboard shell renders.
  const signinShellVisible = await page.evaluate(() => {
    return document.querySelector('.signin-shell') !== null;
  });
  if (signinShellVisible) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'signin_shell_shown',
      message: 'Sign in shell shown on a route that requires an authenticated session.',
    });
  }

  // Fail if the setup wizard heading appears on any route. The harness runs
  // against a setup-complete server, so the wizard must never be shown.
  const setupWizardVisible = await page.evaluate(() => {
    const title = document.title || '';
    const h1 = document.querySelector('h1');
    const headingText = h1 ? h1.textContent || '' : '';
    return title.includes('First start setup') || headingText.includes('First start setup');
  });
  if (setupWizardVisible) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'setup_wizard_shown',
      message: 'Setup wizard heading appeared on a route that should show the dashboard shell.',
    });
  }

  // The dashboard shell (sidebar navigation element and the page heading of
  // the route) must be present on every authenticated route. Public standalone
  // routes (requiresAuth === false, e.g. /signup) must still render a non-empty h1.
  if (route.requiresAuth !== false) {
    const dashboardShellPresent = await page.evaluate(() => {
      const sidebar = document.querySelector('.glass-sidebar');
      const heading = document.querySelector('h1');
      return sidebar !== null && heading !== null && heading.textContent.trim().length > 0;
    });
    if (!dashboardShellPresent) {
      failures.push({
        route: route.path,
        viewport: viewport.name,
        type: 'dashboard_shell_missing',
        message: 'Dashboard shell (sidebar navigation and page heading) is not present; the session was not accepted.',
      });
    }
  } else {
    const headingPresent = await page.evaluate(() => {
      const heading = document.querySelector('h1');
      return heading !== null && heading.textContent.trim().length > 0;
    });
    if (!headingPresent) {
      failures.push({
        route: route.path,
        viewport: viewport.name,
        type: 'page_heading_missing',
        message: 'Public route is missing a non-empty h1 heading.',
      });
    }
  }

  // Check for horizontal scrollbar at the document level. Only flag when the
  // root element actually overflows and is not clipped by overflow-x: hidden.
  // Lists the 5 widest elements whose layout boxes extend beyond the viewport.
  const documentOverflowInfo = await page.evaluate(() => {
    const htmlStyle = window.getComputedStyle(document.documentElement);
    const documentOverflows =
      document.documentElement.scrollWidth > document.documentElement.clientWidth &&
      htmlStyle.overflowX !== 'hidden';
    if (!documentOverflows) return null;
    function getSelector(el) {
      if (el.id) return '#' + el.id;
      if (el.className && typeof el.className === 'string') {
        const classes = el.className.trim().split(/\s+/).filter(c => c.length > 0);
        if (classes.length > 0) return '.' + classes.join('.');
      }
      return el.tagName.toLowerCase();
    }
    const items = Array.from(document.querySelectorAll('*'))
      .filter(el => {
        const style = window.getComputedStyle(el);
        return style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0';
      })
      .map(el => {
        const rect = el.getBoundingClientRect();
        return {
          selector: getSelector(el),
          rectRight: rect.right,
        };
      })
      .filter(item => item.rectRight > window.innerWidth + 1)
      .sort((a, b) => b.rectRight - a.rectRight)
      .slice(0, 5);
    if (items.length === 0) return null;
    return items;
  });
  if (documentOverflowInfo) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'horizontal_scroll',
      message: `Document has horizontal scrollbar. Elements extending beyond viewport: ${documentOverflowInfo.map(e => `${e.selector}(right:${e.rectRight.toFixed(0)})`).join(', ')}`,
    });
  }

  // Check for overlapping elements (ignoring ancestors/descendants and svg children)
  const overlappingElements = await page.evaluate(() => {
    function getSelector(el) {
      if (el.id) return '#' + el.id;
      if (el.className && typeof el.className === 'string') {
        const classes = el.className.trim().split(/\s+/).filter(c => c.length > 0);
        if (classes.length > 0) return '.' + classes.join('.');
      }
      return el.tagName.toLowerCase();
    }
    function isInsideSvg(el) {
      return el.closest('svg') !== null;
    }
    function isAncestorOrDescendant(a, b) {
      return a.contains(b) || b.contains(a);
    }
    const results = [];
    const items = Array.from(document.querySelectorAll('*')).filter(el => {
      if (isInsideSvg(el)) return false;
      const style = window.getComputedStyle(el);
      return style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0';
    }).map(el => {
      const rect = el.getBoundingClientRect();
      return { el, selector: getSelector(el), rect };
    }).filter(item => item.rect.width > 0 && item.rect.height > 0);

    for (let i = 0; i < items.length; i++) {
      const a = items[i];
      if (a.rect.width === 0 || a.rect.height === 0) continue;
      for (let j = i + 1; j < items.length; j++) {
        const b = items[j];
        if (isAncestorOrDescendant(a.el, b.el)) continue;
        if (b.rect.width === 0 || b.rect.height === 0) continue;
        const overlapX = Math.max(0, Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left));
        const overlapY = Math.max(0, Math.min(a.rect.bottom, b.rect.bottom) - Math.max(a.rect.top, b.rect.top));
        const overlapArea = overlapX * overlapY;
        const area1 = a.rect.width * a.rect.height;
        const area2 = b.rect.width * b.rect.height;

        if (overlapArea > area1 * 0.1 || overlapArea > area2 * 0.1) {
          results.push({
            selector: a.selector,
            box: a.rect,
            overlaps: b.selector,
          });
        }
      }
    }
    return results;
  });

  for (const overlap of overlappingElements) {
    if (!overlap.box) continue;
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'overlapping_elements',
      selector: overlap.selector,
      coordinates: { x: overlap.box.x, y: overlap.box.y, width: overlap.box.width, height: overlap.box.height },
      message: `Element overlaps with sibling: ${overlap.overlaps}`,
    });
  }

  // Check for sidebar/content overlap at every viewport. The main content
  // area must not overlap the sidebar navigation rectangle while the sidebar
  // is visible. Fail when the two rectangles intersect by more than 2 pixels
  // in both axes. At laptop and desktop widths the content must also be at
  // least 480px wide so it is never squeezed under a fixed sidebar.
  const sidebarContentOverlap = await page.evaluate(() => {
    const sidebar = document.querySelector('.glass-sidebar');
    const content = document.querySelector('main.glass-content');
    if (!sidebar || !content) return null;
    const sidebarStyle = window.getComputedStyle(sidebar);
    if (
      sidebarStyle.display === 'none' ||
      sidebarStyle.visibility === 'hidden' ||
      sidebarStyle.opacity === '0'
    ) {
      return null;
    }
    const sr = sidebar.getBoundingClientRect();
    const cr = content.getBoundingClientRect();
    const overlapX = Math.max(0, Math.min(sr.right, cr.right) - Math.max(sr.left, cr.left));
    const overlapY = Math.max(0, Math.min(sr.bottom, cr.bottom) - Math.max(sr.top, cr.top));
    const problems = [];
    if (overlapX > 2 && overlapY > 2) {
      problems.push('sidebar and content rectangles overlap');
    }
    const viewportWidth = window.innerWidth;
    const isLaptopOrDesktop = viewportWidth >= 1024;
    if (isLaptopOrDesktop && cr.width < 480) {
      problems.push('main content narrower than 480px');
    }
    if (problems.length === 0) return null;
    return { sidebarBox: sr, contentBox: cr, problems };
  });
  if (sidebarContentOverlap) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'sidebar_content_overlap',
      coordinates: {
        x: sidebarContentOverlap.contentBox.x,
        y: sidebarContentOverlap.contentBox.y,
        width: sidebarContentOverlap.contentBox.width,
        height: sidebarContentOverlap.contentBox.height,
      },
      message: `Sidebar/content layout problem: ${sidebarContentOverlap.problems.join(', ')}.`,
    });
  }

  // Fail when any Protection page shows "Could not load" or "Try again".
  // Protection pages must degrade gracefully (empty states) instead of
  // surfacing a failed load to the owner.
  const isProtectionPage = route.path === '/vulnerabilities' || /^\/protection(\/|$)/.test(route.path);
  if (isProtectionPage) {
    const loadFailure = await page.evaluate(() => {
      const body = document.body ? document.body.textContent || '' : '';
      return /Could not load|Try again/i.test(body) ? true : false;
    });
    if (loadFailure) {
      failures.push({
        route: route.path,
        viewport: viewport.name,
        type: 'protection_load_failure',
        message: 'Protection page shows "Could not load" or "Try again"; Protection pages must degrade gracefully with empty states.',
      });
    }
  }

  // Home pages must not mention Microsoft or Google identity providers. B-063: no
  // Microsoft, Entra, Office 365 or Google dependency or wording on the Home
  // path. Fail the run if any of those appear on a Home page so the wording
  // cannot creep back in unnoticed.
  if (isHomeUiRoute(route.path)) {
    const bodyText = await page.evaluate(() => (document.body ? document.body.textContent || '' : ''));
    const matched = findHomeForbiddenWording(route.path, bodyText);
    if (matched) {
      failures.push({
        route: route.path,
        viewport: viewport.name,
        type: 'home_page_mentions_microsoft',
        message: `Home page mentions forbidden identity provider "${matched}"; the Home path must not mention Microsoft, Entra, Office 365 or Google.`,
      });
    }
  }

  // Check for clipped text
  const clippedTexts = await page.evaluate(() => {
    function getSelector(el) {
      if (el.id) return '#' + el.id;
      if (el.className && typeof el.className === 'string') {
        const classes = el.className.trim().split(/\s+/).filter(c => c.length > 0);
        if (classes.length > 0) return '.' + classes.join('.');
      }
      return el.tagName.toLowerCase();
    }
    const results = [];
    const textElements = Array.from(document.querySelectorAll('p, span, h1, h2, h3, h4, h5, h6, label, button, a, li, td, th, div')).filter(el => {
      const style = window.getComputedStyle(el);
      return style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0' && el.textContent && el.textContent.trim().length > 0;
    });

    for (const el of textElements) {
      const style = window.getComputedStyle(el);
      const overflowX = style.overflowX;
      const overflowY = style.overflowY;
      const overflow = style.overflow;

      if (overflow === 'hidden' || overflowX === 'hidden' || overflowY === 'hidden') {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0 && el.scrollWidth > el.clientWidth) {
          const selector = getSelector(el);
          results.push({
            selector,
            box: rect,
            text: el.textContent?.trim().substring(0, 100) || '',
          });
        }
      }
    }
    return results;
  });

  for (const clipped of clippedTexts) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'clipped_text',
      selector: clipped.selector,
      coordinates: { x: clipped.box.x, y: clipped.box.y, width: clipped.box.width, height: clipped.box.height },
      message: `Text clipped by overflow:hidden: "${clipped.text}"`,
    });
  }

  // Check console messages
  for (const msg of consoleMessages) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'console_error',
      message: `${msg.type.toUpperCase()}: ${msg.text}`,
    });
  }

  // Check exceptions
  for (const exc of exceptions) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'uncaught_exception',
      message: exc,
    });
  }

  // Check CSP violations
  for (const csp of cspViolations) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'csp_violation',
      message: csp,
    });
  }

  // Check failed requests
  for (const req of failedRequests) {
    failures.push({
      route: route.path,
      viewport: viewport.name,
      type: 'failed_request',
      message: `Same-origin request failed: ${req.url} (${req.status})`,
    });
  }

  // Take screenshot
  const screenshotName = `${route.path.replace(/\//g, '_') || 'root'}-${viewport.width}.png`;
  await page.screenshot({ path: path.join(REPORT_DIR, screenshotName), fullPage: true });

  await page.close();
}

async function main() {
  console.log('Starting UI smoke tests...');
  console.log(`Base URL: ${BASE_URL}`);

  await fetchRoutes();

  const browser = await chromium.launch({ headless: true });

  try {
    for (const route of allRoutes) {
      for (const viewport of VIEWPORTS) {
        await testRoute(browser, route, viewport);
      }
    }
  } finally {
    await browser.close();
  }

  // Write report
  const reportPath = path.join(REPORT_DIR, 'report.md');
  let report = '# UI Smoke Test Report\n\n';
  report += `**Base URL:** ${BASE_URL}\n`;
  report += `**Date:** ${new Date().toISOString()}\n`;
  report += `**Total routes tested:** ${allRoutes.length}\n`;
  report += `**Viewports:** ${VIEWPORTS.map(v => `${v.name} (${v.width}x${v.height})`).join(', ')}\n`;
  report += `**Device scale factor:** ${DEVICE_SCALE_FACTOR}\n\n`;

  if (failures.length === 0) {
    report += '## All tests passed! ✅\n';
  } else {
    report += `## Failures found: ${failures.length} ❌\n\n`;

    const byRoute = new Map();
    for (const f of failures) {
      if (!byRoute.has(f.route)) byRoute.set(f.route, []);
      byRoute.get(f.route).push(f);
    }

    for (const [route, routeFailures] of byRoute) {
      const topFailures = routeFailures.slice(0, 20);
      report += `### Route: ${route}\n\n`;
      for (const f of topFailures) {
        report += `- **${f.type}** [${f.viewport}]: ${f.message}`;
        if (f.selector) report += ` (selector: \`${f.selector}\`)`;
        if (f.coordinates) report += ` at (${f.coordinates.x}, ${f.coordinates.y}) ${f.coordinates.width}x${f.coordinates.height}`;
        report += '\n';
      }
      const remaining = routeFailures.length - 20;
      if (remaining > 0) {
        report += `... and ${remaining} more findings on this route (top 20 shown).\n`;
      }
      report += '\n';
    }
  }

  fs.writeFileSync(reportPath, report);
  console.log(`Report written to ${reportPath}`);
  console.log(`Total failures: ${failures.length}`);

  if (failures.length > 0) {
    process.exitCode = 1;
  }
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isDirectRun) {
  main().catch(err => {
    console.error('Test failed:', err);
    process.exit(1);
  });
}