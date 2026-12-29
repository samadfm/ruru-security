// SPDX-License-Identifier: AGPL-3.0-only
import { test, expect } from '@playwright/test';

test('debug test', async ({ page }) => {
  console.log('Starting debug test');
  await page.goto('http://127.0.0.1:34567/', { waitUntil: 'networkidle', timeout: 30000 });
  console.log('Navigation complete');
  const title = await page.title();
  console.log('Title:', title);
  expect(title).toBe('Ruru');
});