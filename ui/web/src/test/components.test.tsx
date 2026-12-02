// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { DataTable } from '../components/DataTable';
import { Modal } from '../components/Modal';
import { SESSION_EXPIRED_EVENT, api, setToken } from '../api/client';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  sessionStorage.clear();
});

describe('ConfirmDialog', () => {
  it('requires the typed name before enabling the action', async () => {
    const onConfirm = vi.fn().mockResolvedValue(undefined);
    render(<ConfirmDialog open danger title="Delete realm" message="gone" typedName="prod" confirmLabel="Delete" onConfirm={onConfirm} onCancel={() => {}} />);
    const btn = screen.getByRole('button', { name: 'Delete' }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/to confirm/), { target: { value: 'pro' } });
    expect(btn.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/to confirm/), { target: { value: 'prod' } });
    expect(btn.disabled).toBe(false);
    fireEvent.click(btn);
    await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
  });

  it('shows a readable error and stays open when the action fails', async () => {
    const onConfirm = vi.fn().mockRejectedValue(new Error('realm is locked'));
    render(<ConfirmDialog open title="Do it" message="m" onConfirm={onConfirm} onCancel={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    expect((await screen.findByRole('alert')).textContent).toBe('realm is locked');
  });

  it('focuses Cancel first for plain confirmations', () => {
    render(<ConfirmDialog open title="Sure?" message="m" onConfirm={() => {}} onCancel={() => {}} />);
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }));
  });
});

describe('Modal', () => {
  it('closes on Escape, traps Tab and restores focus', () => {
    const opener = document.createElement('button');
    document.body.appendChild(opener);
    opener.focus();
    const onClose = vi.fn();
    const { rerender } = render(<Modal open title="T" onClose={onClose}><button>one</button><button>two</button></Modal>);
    const dialog = screen.getByRole('dialog');
    expect(dialog.getAttribute('aria-labelledby')).toBeTruthy();
    screen.getByText('two').focus();
    fireEvent.keyDown(document, { key: 'Tab' });
    expect(document.activeElement).toBe(screen.getByText('one'));
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalled();
    rerender(<Modal open={false} title="T" onClose={onClose}><button>one</button></Modal>);
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });

  it('ignores Escape while busy', () => {
    const onClose = vi.fn();
    render(<Modal open busy title="T" onClose={onClose}><button>x</button></Modal>);
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe('DataTable', () => {
  const rows = Array.from({ length: 30 }, (_, i) => ({ id: `r${i}`, name: `item-${String(i).padStart(2, '0')}` }));
  const columns = [{ key: 'name', label: 'Name' }];

  it('pages long lists and filters', () => {
    render(<DataTable rows={rows} columns={columns} keyField={(r) => r.id} label="Items" />);
    expect(screen.getAllByRole('row')).toHaveLength(26); // header + 25
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(screen.getAllByRole('row')).toHaveLength(6);
    fireEvent.change(screen.getByLabelText(/Filter/), { target: { value: 'item-07' } });
    expect(screen.getAllByRole('row')).toHaveLength(2);
    fireEvent.change(screen.getByLabelText(/Filter/), { target: { value: 'zzz' } });
    expect(screen.getByText(/Nothing matches/)).toBeTruthy();
  });

  it('sorts by column with aria-sort', () => {
    render(<DataTable rows={rows.slice(0, 3)} columns={columns} keyField={(r) => r.id} />);
    const th = screen.getByRole('columnheader', { name: /Name/ });
    expect(th.getAttribute('aria-sort')).toBe('none');
    fireEvent.click(screen.getByRole('button', { name: /Name/ }));
    expect(th.getAttribute('aria-sort')).toBe('ascending');
    fireEvent.click(screen.getByRole('button', { name: /Name/ }));
    expect(th.getAttribute('aria-sort')).toBe('descending');
    expect(screen.getAllByRole('row')[1].textContent).toContain('item-02');
  });

  it('shows the empty-state action and the loading skeleton', () => {
    const { rerender } = render(<DataTable rows={[]} columns={columns} keyField={() => 'x'} empty="Nothing" emptyAction={<button>Create one</button>} />);
    expect(screen.getByRole('button', { name: 'Create one' })).toBeTruthy();
    rerender(<DataTable rows={[]} columns={columns} keyField={() => 'x'} loading loadingLabel="Loading things" />);
    expect(screen.getByText('Loading things')).toBeTruthy();
  });
});

describe('session expiry', () => {
  it('clears the token and announces a 401 on an authenticated request', async () => {
    setToken('tok');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"error":"expired"}', { status: 401 }));
    const seen = vi.fn();
    window.addEventListener(SESSION_EXPIRED_EVENT, seen);
    await expect(api.listRealms()).rejects.toMatchObject({ status: 401 });
    expect(seen).toHaveBeenCalledTimes(1);
    expect(sessionStorage.getItem('haven-session-token')).toBeNull();
    window.removeEventListener(SESSION_EXPIRED_EVENT, seen);
  });

  it('does not treat a failed sign-in as an expired session', async () => {
    setToken('tok');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"error":"bad credentials"}', { status: 401 }));
    const seen = vi.fn();
    window.addEventListener(SESSION_EXPIRED_EVENT, seen);
    await expect(api.authLogin('a', 'b')).rejects.toMatchObject({ message: 'bad credentials' });
    expect(seen).not.toHaveBeenCalled();
    window.removeEventListener(SESSION_EXPIRED_EVENT, seen);
  });
});
