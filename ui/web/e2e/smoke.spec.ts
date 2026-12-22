// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { expect, test, type Page } from '@playwright/test';

// Read-only smoke test: sign in through the dev identity server, open every top-level page,
// check its heading and that nothing logged a console error, sign out. It never clicks a
// create, rotate, restore or delete control.

const username = process.env.HAVEN_E2E_USER;
const password = process.env.HAVEN_E2E_PASSWORD;

const pages: { path: string; heading: string }[] = [
  { path: '/deck', heading: 'Platform at a glance' },
  { path: '/realms', heading: 'Realm Studio' },
  { path: '/clients', heading: 'Clients' },
  { path: '/federation', heading: 'Federation Hub' },
  { path: '/credentials', heading: 'Credential Center' },
  { path: '/security', heading: 'Identity posture' }, // Security: Guard
  { path: '/access-review', heading: 'Access Review' },
  { path: '/time-machine', heading: 'Time Machine' },
  { path: '/atlas', heading: 'Atlas' },
  { path: '/settings', heading: 'Settings' },
];

function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console: ${m.text()} (${m.location().url})`);
  });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  return errors;
}

test('sign in, visit every page, sign out', async ({ page }) => {
  test.skip(!username || !password, 'HAVEN_E2E_USER and HAVEN_E2E_PASSWORD come from hack/e2e-smoke.sh');
  const errors = watchErrors(page);

  await page.goto('/login');
  await page.getByRole('link', { name: 'Sign in with Haven' }).click();

  // The identity server's own sign-in form.
  await page.locator('input[name="username"]').fill(username!);
  await page.locator('input[name="password"]').fill(password!);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page).toHaveURL(/\/deck$/);

  for (const { path, heading } of pages) {
    errors.length = 0;
    await page.goto(path);
    await expect(page.getByRole('heading', { level: 1, name: heading }), path).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(errors, `console errors on ${path}`).toEqual([]);
  }

  await page.getByRole('button', { name: 'Sign out' }).first().click();
  await page.goto('/realms');
  await expect(page).toHaveURL(/\/login/);
});
