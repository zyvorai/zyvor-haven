// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { FirstRunChecklist, FIRST_RUN_DISMISS_KEY } from '../components/FirstRunChecklist';
import { api } from '../api/client';

const card = { label: 'x', value: 'x', meta: 'nightly to s3', ok: true, live: true };

function mockAll(over: { access?: unknown; snaps?: unknown; plane?: unknown; server?: unknown } = {}) {
  const val = (v: unknown, d: unknown) => (v === undefined ? d : v);
  const res = (v: unknown) => (v instanceof Error ? Promise.reject(v) : Promise.resolve(v));
  vi.spyOn(api, 'consoleAccess').mockImplementation(() =>
    res(val(over.access, { adminGroups: 1, adminRoles: 0, allowAnyUser: false, ssoEnabled: true })) as never);
  vi.spyOn(api, 'listSnapshots').mockImplementation(() => res(val(over.snaps, [{ id: 's1' }])) as never);
  vi.spyOn(api, 'planeStatus').mockImplementation(() =>
    res(val(over.plane, { available: true, backup: { ...card, configured: true } })) as never);
  vi.spyOn(api, 'identityServerStatus').mockImplementation(() =>
    res(val(over.server, { connected: true, realmCount: 1, identityServerUrl: 'https://idp.example.com' })) as never);
}

function mount() {
  render(<MemoryRouter><FirstRunChecklist /></MemoryRouter>);
}

const row = (id: string) => screen.findByTestId(`firstrun-${id}`);

beforeEach(() => window.localStorage.clear());
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('FirstRunChecklist', () => {
  it('marks every row done when nothing is missing', async () => {
    mockAll();
    mount();
    for (const id of ['admin', 'recovery', 'backups', 'tls']) {
      expect(within(await row(id)).getByText('Done')).toBeTruthy();
    }
    expect(screen.getByText('Nothing left to close that Haven can see.')).toBeTruthy();
  });

  it('flags the real gaps as to do', async () => {
    mockAll({
      access: { adminGroups: 0, adminRoles: 0, allowAnyUser: false, ssoEnabled: true },
      snaps: [],
      plane: { available: true, backup: { ...card, configured: false } },
      server: { connected: true, realmCount: 1, identityServerUrl: 'http://127.0.0.1:8081' },
    });
    mount();
    for (const id of ['admin', 'recovery', 'backups', 'tls']) {
      expect(within(await row(id)).getByText('To do')).toBeTruthy();
    }
    expect(screen.getByText('4 things to close before you rely on this install.')).toBeTruthy();
  });

  it('calls the any-user dev opt-in a gap, not done', async () => {
    mockAll({ access: { adminGroups: 0, adminRoles: 0, allowAnyUser: true, ssoEnabled: true } });
    mount();
    const r = await row('admin');
    expect(within(r).getByText('To do')).toBeTruthy();
    expect(within(r).getByText(/Every realm user can sign in/)).toBeTruthy();
  });

  it('says unknown when the data is not available', async () => {
    mockAll({
      access: new Error('boom'),
      snaps: new Error('boom'),
      plane: { available: false },
      server: { connected: false, realmCount: 0, identityServerUrl: '' },
    });
    mount();
    for (const id of ['admin', 'recovery', 'backups', 'tls']) {
      expect(within(await row(id)).getByText('Unknown')).toBeTruthy();
    }
  });

  it('links to the page or the docs', async () => {
    mockAll();
    mount();
    expect((within(await row('recovery')).getByRole('link') as HTMLAnchorElement).getAttribute('href')).toBe('/time-machine');
    expect((within(await row('admin')).getByRole('link') as HTMLAnchorElement).getAttribute('href')).toContain('console/#who-may-sign-in');
  });

  it('can be dismissed and stays dismissed', async () => {
    mockAll();
    mount();
    await row('admin');
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(screen.queryByText('First-run checklist')).toBeNull();
    expect(window.localStorage.getItem(FIRST_RUN_DISMISS_KEY)).toBe('1');
    cleanup();
    const spy = vi.spyOn(api, 'consoleAccess');
    spy.mockClear();
    mount();
    await waitFor(() => expect(screen.queryByText('First-run checklist')).toBeNull());
    expect(spy).not.toHaveBeenCalled();
  });
});
