// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { SigninActivity } from '../components/SigninActivity';
import { api } from '../api/client';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('SigninActivity', () => {
  it('lists outcomes and highlights failures', async () => {
    const spy = vi.spyOn(api, 'consoleSignins').mockResolvedValue({
      realm: 'acme',
      events: [
        { time: Date.now() - 60000, user: 'alice', outcome: 'success', source: '10.0.0.5', clientId: 'app' },
        { time: Date.now() - 120000, user: 'bob', outcome: 'failure', reason: 'account_locked', source: '10.0.0.9' },
        { time: Date.now() - 180000, outcome: 'failure', reason: 'rate_limited', source: '10.0.0.9' },
      ],
    });
    const { container } = render(<SigninActivity realm="acme" />);
    expect(await screen.findByText('Account locked')).toBeTruthy();
    expect(spy).toHaveBeenCalledWith('acme');
    expect(screen.getByText('Rate limited')).toBeTruthy();
    expect(screen.getByText('unknown account')).toBeTruthy();
    expect(screen.getByText('2 failed of 3')).toBeTruthy();
    const rows = container.querySelectorAll('tbody tr');
    expect(Array.from(rows).map((r) => r.getAttribute('data-outcome'))).toEqual(['success', 'failure', 'failure']);
    expect(container.querySelectorAll('.ops-pill.warn').length).toBe(3); // 2 outcomes + the summary
  });

  it('shows an empty state', async () => {
    vi.spyOn(api, 'consoleSignins').mockResolvedValue({ realm: 'acme', events: [] });
    render(<SigninActivity realm="acme" />);
    expect((await screen.findByTestId('signin-empty')).textContent).toMatch(/No sign-ins recorded/);
  });

  it('shows an error with retry instead of the empty state', async () => {
    vi.spyOn(api, 'consoleSignins').mockRejectedValue(new Error('boom'));
    render(<SigninActivity realm="acme" />);
    await waitFor(() => expect(screen.getByText(/boom/)).toBeTruthy());
    expect(screen.queryByTestId('signin-empty')).toBeNull();
  });
});
