// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AdminAccessCard } from '../components/AdminAccessCard';
import { APIError, api, type AccessSettings } from '../api/client';

const base: AccessSettings = { gate: 'role-based', configurable: true, envGroups: ['env-g'], envRoles: [], adminGroups: ['ops'], adminRoles: [] };

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('AdminAccessCard', () => {
  it('is read-only and says why when no file is configured', async () => {
    vi.spyOn(api, 'accessSettings').mockResolvedValue({ ...base, configurable: false, reason: 'HAVEN_CONSOLE_ACCESS_FILE is not set.', adminGroups: [] });
    render(<AdminAccessCard />);
    expect((await screen.findByTestId('gate-readonly')).textContent).toMatch(/HAVEN_CONSOLE_ACCESS_FILE/);
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull();
    expect(screen.queryByLabelText('Add groups')).toBeNull();
    expect(screen.getByText('env-g')).toBeTruthy();
  });

  it('shows the gate state', async () => {
    vi.spyOn(api, 'accessSettings').mockResolvedValue({ ...base, gate: 'allow-any-user', envGroups: [], adminGroups: [] });
    render(<AdminAccessCard />);
    expect((await screen.findByTestId('gate-state')).textContent).toMatch(/allow-any-user.*loopback/);
  });

  it('adds and removes entries and saves', async () => {
    vi.spyOn(api, 'accessSettings').mockResolvedValue(base);
    const save = vi.spyOn(api, 'saveAccessSettings').mockResolvedValue({ ...base, adminGroups: ['admins'], adminRoles: [] });
    render(<AdminAccessCard />);
    await screen.findByText('ops');
    const saveBtn = screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Add groups'), { target: { value: 'admins' } });
    fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[0]);
    fireEvent.click(screen.getByRole('button', { name: 'Remove ops' }));
    expect(saveBtn.disabled).toBe(false);
    fireEvent.click(saveBtn);
    await waitFor(() => expect(save).toHaveBeenCalledWith({ adminGroups: ['admins'], adminRoles: [] }));
    expect(await screen.findByRole('status')).toBeTruthy();
  });

  it('shows the refusal when the server answers 409', async () => {
    vi.spyOn(api, 'accessSettings').mockResolvedValue({ ...base, envGroups: [] });
    vi.spyOn(api, 'saveAccessSettings').mockRejectedValue(new APIError('refused: this would remove the last admin group or role', 409));
    render(<AdminAccessCard />);
    await screen.findByText('ops');
    fireEvent.click(screen.getByRole('button', { name: 'Remove ops' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/last admin group/);
  });
});
