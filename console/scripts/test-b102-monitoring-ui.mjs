// SPDX-License-Identifier: AGPL-3.0-only
// Contract test for B-102 Monitoring tab and Device Overview performance charts.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const read = (rel) => readFileSync(join(root, rel), 'utf8');

const monitoringPage = read('src/pages/MonitoringPage.svelte');
const perfPanel = read('src/components/DevicePerformancePanel.svelte');
const metricsChart = read('src/components/MetricsChart.svelte');
const appSvelte = read('src/App.svelte');
const deviceDetail = read('src/pages/DeviceDetailPage.svelte');

// 1. SPDX header on line 1 for all new Svelte components.
for (const [name, src] of [
  ['MonitoringPage.svelte', monitoringPage],
  ['DevicePerformancePanel.svelte', perfPanel],
  ['MetricsChart.svelte', metricsChart],
]) {
  assert.ok(
    src.startsWith('<!-- SPDX-License-Identifier: AGPL-3.0-only -->'),
    `${name} must start with SPDX AGPL-3.0-only header`
  );
  assert.ok(!src.includes('{@html'), `${name} must not use {@html}`);
  assert.ok(!/\bMSP\b/.test(src), `${name} must not contain MSP wording`);

  // Check <style> blocks for hardcoded hex/rgb/hsl colours.
  const styleMatch = src.match(/<style[^>]*>([\s\S]*?)<\/style>/);
  if (styleMatch) {
    const css = styleMatch[1];
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(css), `${name} must not use hardcoded hex colours`);
    assert.ok(!/rgba?\(/.test(css), `${name} must not use hardcoded rgb/rgba colours`);
    assert.ok(!/hsla?\(/.test(css), `${name} must not use hardcoded hsl/hsla colours`);
  }
}

// 2. Top-level Monitoring navigation item in App.svelte.
assert.ok(appSvelte.includes("key: 'monitoring'"), 'App.svelte must include monitoring nav item');
assert.ok(appSvelte.includes("activePage === 'monitoring'"), 'App.svelte must render MonitoringPage');

// 3. Fleet Monitoring page controls: Site/Group filters, Most loaded sort, SVG gauges, empty/error states.
assert.ok(monitoringPage.includes('All Sites'), 'MonitoringPage must include Site filter');
assert.ok(monitoringPage.includes('All Groups'), 'MonitoringPage must include Group filter');
assert.ok(monitoringPage.includes('Most loaded'), 'MonitoringPage must include Most loaded sort');
assert.ok(monitoringPage.includes('<svg'), 'MonitoringPage must render inline SVG gauges');
assert.ok(monitoringPage.includes('EmptyState'), 'MonitoringPage must handle empty state');
assert.ok(monitoringPage.includes('LoadError'), 'MonitoringPage must handle error state');

// 4. Device Overview integrates DevicePerformancePanel with 1h/24h/7d charts and Live button.
assert.ok(
  deviceDetail.includes('<DevicePerformancePanel'),
  'DeviceDetailPage must render DevicePerformancePanel'
);
assert.ok(perfPanel.includes('1 hour'), 'DevicePerformancePanel must support 1 hour range');
assert.ok(perfPanel.includes('24 hours'), 'DevicePerformancePanel must support 24 hours range');
assert.ok(perfPanel.includes('7 days'), 'DevicePerformancePanel must support 7 days range');
assert.ok(perfPanel.includes('startDeviceMetricsLive'), 'DevicePerformancePanel must call live mode API');
assert.ok(perfPanel.includes('5000'), 'DevicePerformancePanel must poll every 5 seconds in live mode');
assert.ok(metricsChart.includes('<svg'), 'MetricsChart must render inline SVG');

console.log('PASS: B-102 Monitoring UI contract checks passed.');
