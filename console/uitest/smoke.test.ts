// SPDX-License-Identifier: AGPL-3.0-only
import { test } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';

const BASE_URL = process.env.UITEST_BASE_URL || 'http://127.0.0.1:34567';
const REPORT_DIR = path.resolve(__dirname, '../dist/uitest');

const VIEWPORTS = [
  { name: 'mobile', width: 360, height: 740 },
  { name: 'tablet', width: 768, height: 1024 },
  { name: 'laptop', width: 1280, height: 800 },
  { name: 'desktop', width: 1920, height: 1080 },
];

const DEVICE_SCALE_FACTOR = 1.5;

interface RouteInfo {
  path: string;
  title: string;
  requiresAuth: boolean;
}

interface Failure {
  route: string;
  viewport: string;
  type: string;
  selector?: string;
  coordinates?: { x: number; y: number; width: number; height: number };
  message: string;
}

let allRoutes: RouteInfo[] = [];
let sessionCookie: { name: string; value: string } | null = null;
const failures: Failure[] = [];

// Ensure report directory exists
if (!fs.existsSync(REPORT_DIR)) {
  fs.mkdirSync(REPORT_DIR, { recursive: true });
}

test.describe.configure({ retries: 0, timeout: 60000 });

test.beforeAll(async ({ browser }) => {
  console.log('Fetching routes from', `${BASE_URL}/uitest/routes`);
  // Fetch routes from uitest endpoint
  const page = await browser.newPage();
  const response = await page.goto(`${BASE_URL}/uitest/routes`);
  if (!response || !response.ok()) {
    throw new Error(`Failed to fetch routes from ${BASE_URL}/uitest/routes: ${response?.status()}`);
  }
  allRoutes = await response.json();
  console.log('Routes fetched:', allRoutes.length);

  // Fetch session cookie
  console.log('Fetching session cookie from', `${BASE_URL}/uitest/session-cookie`);
  const cookieResponse = await page.goto(`${BASE_URL}/uitest/session-cookie`);
  if (!cookieResponse || !cookieResponse.ok()) {
    throw new Error(`Failed to fetch session cookie from ${BASE_URL}/uitest/session-cookie: ${cookieResponse?.status()}`);
  }
  const cookieData = await cookieResponse.json();
  sessionCookie = { name: cookieData.cookieName, value: cookieData.cookieValue };
  console.log('Session cookie fetched:', sessionCookie.name);

  await page.close();
});

test.describe('UI Smoke Tests', () => {
  for (const route of allRoutes) {
    for (const viewport of VIEWPORTS) {
      test(`[${viewport.name}] ${route.path}`, async ({ browser }) => {
        console.log(`Testing ${route.path} at ${viewport.name} (${viewport.width}x${viewport.height})`);
        const page = await browser.newPage({
          viewport: { width: viewport.width, height: viewport.height },
          deviceScaleFactor: DEVICE_SCALE_FACTOR,
        });

        // Collect console errors/warnings
        const consoleMessages: { type: string; text: string }[] = [];
        page.on('console', (msg) => {
          if (msg.type() === 'error' || msg.type() === 'warning') {
            consoleMessages.push({ type: msg.type(), text: msg.text() });
          }
        });

        // Collect uncaught exceptions
        const exceptions: string[] = [];
        page.on('pageerror', (err) => {
          exceptions.push(err.message);
        });

        // Collect CSP violations
        const cspViolations: string[] = [];
        page.on('securitypolicyviolation', (event) => {
          cspViolations.push(`CSP violation: ${event.violatedDirective} blocked ${event.blockedURI}`);
        });

        // Track failed same-origin requests
        const failedRequests: { url: string; status: number }[] = [];
        page.on('response', (response) => {
          const url = response.url();
          if (url.startsWith(BASE_URL) && response.status() >= 400) {
            // Allow 401 on auth endpoints, 404 on feature-flagged routes
            const isAuthEndpoint = url.includes('/api/v1/auth/');
            const isFeatureFlagged404 = response.status() === 404 && url.includes('/api/v1/settings/');
            if (!isAuthEndpoint && !isFeatureFlagged404) {
              failedRequests.push({ url, status: response.status() });
            }
          }
        });

        // Inject session cookie
        console.log(`  Injecting session cookie for ${route.path}`);
        await page.context().addCookies([{
          name: sessionCookie!.name,
          value: sessionCookie!.value,
          domain: '127.0.0.1',
          path: '/',
          httpOnly: true,
          secure: false, // localhost is not HTTPS
          sameSite: 'Strict',
        }]);

        // Navigate to route
        const routeUrl = `${BASE_URL}${route.path}`;
        console.log(`  Navigating to ${routeUrl}`);
        await page.goto(routeUrl, { waitUntil: 'networkidle', timeout: 30000 });
        console.log(`  Navigation complete for ${route.path}`);

        // Wait for any spinners to disappear (max 10 seconds)
        await page.waitForTimeout(1000); // Initial render
        try {
          await page.waitForFunction(() => {
            const spinners = document.querySelectorAll('[role="progressbar"], .spinner, [class*="spinner"]');
            return Array.from(spinners).every(el => {
              const style = window.getComputedStyle(el);
              return style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0';
            });
          }, { timeout: 10000 });
        } catch {
          // Spinner still visible after 10 seconds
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

        // Check for horizontal scrollbar
        const hasHorizontalScroll = await page.evaluate(() => {
          return document.documentElement.scrollWidth > document.documentElement.clientWidth;
        });
        if (hasHorizontalScroll) {
          failures.push({
            route: route.path,
            viewport: viewport.name,
            type: 'horizontal_scroll',
            message: 'Document has horizontal scrollbar (scrollWidth > clientWidth)',
          });
        }

        // Check for overlapping elements
        const overlappingElements = await page.evaluate(() => {
          const results: { selector: string; box: DOMRect; overlaps: string }[] = [];
          const visibleElements = Array.from(document.querySelectorAll('*')).filter(el => {
            const style = window.getComputedStyle(el);
            return style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0' && el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0;
          });

          for (let i = 0; i < visibleElements.length; i++) {
            const el1 = visibleElements[i];
            const rect1 = el1.getBoundingClientRect();
            if (rect1.width === 0 || rect1.height === 0) continue;

            for (let j = i + 1; j < visibleElements.length; j++) {
              const el2 = visibleElements[j];
              const rect2 = el2.getBoundingClientRect();
              if (rect2.width === 0 || rect2.height === 0) continue;

              // Check if they overlap significantly (not just touching)
              const overlapX = Math.max(0, Math.min(rect1.right, rect2.right) - Math.max(rect1.left, rect2.left));
              const overlapY = Math.max(0, Math.min(rect1.bottom, rect2.bottom) - Math.max(rect1.top, rect2.top));
              const overlapArea = overlapX * overlapY;
              const area1 = rect1.width * rect1.height;
              const area2 = rect2.width * rect2.height;

              // Report if overlap is more than 10% of either element
              if (overlapArea > area1 * 0.1 || overlapArea > area2 * 0.1) {
                const selector1 = getSelector(el1);
                const selector2 = getSelector(el2);
                results.push({
                  selector: selector1,
                  box: rect1,
                  overlaps: selector2,
                });
              }
            }
          }
          return results;
        });

        for (const overlap of overlappingElements) {
          failures.push({
            route: route.path,
            viewport: viewport.name,
            type: 'overlapping_elements',
            selector: overlap.selector,
            coordinates: { x: overlap.box.x, y: overlap.box.y, width: overlap.box.width, height: overlap.box.height },
            message: `Element overlaps with sibling: ${overlap.overlaps}`,
          });
        }

        // Check for clipped text
        const clippedTexts = await page.evaluate(() => {
          const results: { selector: string; box: DOMRect; text: string }[] = [];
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
      });
    }
  }
});

test.afterAll(async () => {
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

    // Group by route
    const byRoute = new Map<string, Failure[]>();
    for (const f of failures) {
      if (!byRoute.has(f.route)) byRoute.set(f.route, []);
      byRoute.get(f.route)!.push(f);
    }

    for (const [route, routeFailures] of byRoute) {
      report += `### Route: ${route}\n\n`;
      for (const f of routeFailures) {
        report += `- **${f.type}** [${f.viewport}]: ${f.message}`;
        if (f.selector) report += ` (selector: \`${f.selector}\`)`;
        if (f.coordinates) report += ` at (${f.coordinates.x}, ${f.coordinates.y}) ${f.coordinates.width}x${f.coordinates.height}`;
        report += '\n';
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
});

function getSelector(el: Element): string {
  if (el.id) return `#${el.id}`;
  if (el.className && typeof el.className === 'string') {
    const classes = el.className.trim().split(/\s+/).filter(c => c.length > 0);
    if (classes.length > 0) return `.${classes.join('.')}`;
  }
  return el.tagName.toLowerCase();
}