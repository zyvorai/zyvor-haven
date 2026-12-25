// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { expect, test, type Page } from '@playwright/test';

// Smoke test against the throwaway `haven-idp dev` server started by hack/e2e-smoke.sh: login
// page hints, sign in, every nav page (no console errors, no 5xx), sign out and back in, and one
// create-then-delete flow (a realm) that cleans up after itself. Never run it against a real IdP.

const username = process.env.HAVEN_E2E_USER;
const password = process.env.HAVEN_E2E_PASSWORD;

const pages: { path: string; heading: string }[] = [
  { path: '/deck', heading: 'Platform at a glance' },
  { path: '/backups', heading: 'Backups' },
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

test.skip(!username || !password, 'HAVEN_E2E_USER and HAVEN_E2E_PASSWORD come from hack/e2e-smoke.sh');

// Collects uncaught page errors, console errors and 5xx responses; call .length = 0 to reset.
function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`console: ${m.text()} (${m.location().url})`);
  });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('response', (r) => {
    if (r.status() >= 500) errors.push(`5xx: ${r.status()} ${r.request().method()} ${r.url()}`);
  });
  return errors;
}

// Clicks "Sign in with Haven" and completes the identity server's form when it asks for one (an
// IdP session that outlived the console sign-out may skip it).
async function signIn(page: Page) {
  await page.goto('/login');
  await page.getByRole('link', { name: 'Sign in with Haven' }).click();
  const form = page.locator('input[name="username"]');
  await Promise.race([form.waitFor(), page.waitForURL(/\/deck$/)]);
  if (await form.isVisible()) {
    await form.fill(username!);
    await page.locator('input[name="password"]').fill(password!);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  }
  await expect(page).toHaveURL(/\/deck$/);
}

async function signOut(page: Page) {
  await page.getByRole('button', { name: 'Sign out' }).first().click();
  await page.goto('/realms');
  await expect(page).toHaveURL(/\/login/);
}

test('login pages explain the dev credentials', async ({ page }) => {
  await page.goto('/login');
  await expect(page.getByTestId('lg-credentials-hint')).toContainText('haven-idp dev');
  await page.getByRole('link', { name: 'Sign in with Haven' }).click();
  await expect(page.locator('input[name="username"]')).toBeVisible();
  await expect(page.locator('p.hint')).toContainText('Development server: sign in as');
  await expect(page.locator('p.hint')).toContainText('The password is printed in the terminal');
});

test('sign in, visit every page, sign out, sign in again', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);

  for (const { path, heading } of pages) {
    errors.length = 0;
    await page.goto(path);
    await expect(page.getByRole('heading', { level: 1, name: heading }), path).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect(errors, `console errors or 5xx on ${path}`).toEqual([]);
  }

  await signOut(page);
  await signIn(page);
  await expect(page.getByRole('heading', { level: 1, name: 'Platform at a glance' })).toBeVisible();
  await signOut(page);
});

test('create a realm, see it listed, delete it, see it gone', async ({ page }) => {
  const errors = watchErrors(page);
  const realm = `e2e-smoke-${Date.now().toString(36)}`;
  await signIn(page);
  await page.goto('/realms');
  await expect(page.getByRole('heading', { level: 1, name: 'Realm Studio' })).toBeVisible();

  let created = false;
  try {
    await page.getByRole('button', { name: '+ Create realm' }).first().click();
    await page.getByLabel('Realm name').fill(realm);
    await page.getByRole('button', { name: 'Create realm', exact: true }).click();
    created = true;
    await expect(page).toHaveURL(new RegExp(`/realms/${realm}$`));

    await page.goto('/realms');
    await expect(page.getByRole('link', { name: realm })).toBeVisible();

    await page.getByRole('button', { name: `Delete realm ${realm}` }).click();
    await page.locator('#confirm-typed').fill(realm);
    await page.getByRole('button', { name: 'Delete realm', exact: true }).click();
    await expect(page.getByRole('link', { name: realm })).toHaveCount(0);
    created = false;

    // Still gone after a reload: it was deleted on the server, not just hidden.
    await page.reload();
    await expect(page.getByRole('heading', { level: 1, name: 'Realm Studio' })).toBeVisible();
    await expect(page.getByRole('link', { name: realm })).toHaveCount(0);
    expect(errors, 'console errors or 5xx during the realm flow').toEqual([]);
  } finally {
    if (created) {
      // Best-effort cleanup through the UI if an assertion failed after the realm was created.
      await page.goto('/realms');
      const del = page.getByRole('button', { name: `Delete realm ${realm}` });
      if (await del.count()) {
        await del.click();
        await page.locator('#confirm-typed').fill(realm);
        await page.getByRole('button', { name: 'Delete realm', exact: true }).click();
      }
    }
  }
});
