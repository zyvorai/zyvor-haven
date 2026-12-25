// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ConsoleNavbar } from '../components/ConsoleNavbar';
import { consoleNavGroups } from '../data/mock';
import { api } from '../api/client';

function mount(path = '/deck', over: Partial<React.ComponentProps<typeof ConsoleNavbar>> = {}) {
  const props = {
    realm: 'demo',
    onOpenPalette: vi.fn(),
    user: { name: 'Ada', role: 'admin', initials: 'AD' },
    onSignOut: vi.fn(),
    dark: false,
    onToggleTheme: vi.fn(),
    ...over,
  };
  render(
    <MemoryRouter initialEntries={[path]}>
      <ConsoleNavbar {...props} />
    </MemoryRouter>,
  );
  return props;
}

beforeEach(() => {
  vi.spyOn(api, 'identityServerStatus').mockResolvedValue({ connected: true, version: '1.2.3', realmCount: 2 } as never);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  document.body.className = '';
});

describe('ConsoleNavbar', () => {
  it('lists all thirteen destinations in four groups', () => {
    expect(consoleNavGroups.map((g) => g.label)).toEqual(['Overview', 'Identity', 'Security', 'More']);
    expect(consoleNavGroups.flatMap((g) => g.items)).toHaveLength(13);
    mount();
    const nav = screen.getByRole('navigation', { name: 'Console navigation' });
    expect(within(nav).getAllByRole('button').map((b) => b.textContent)).toEqual(['Overview', 'Identity', 'Security', 'More']);
  });

  it('opens a panel from the trigger with aria-expanded/aria-controls and marks the current page', () => {
    mount('/realms/demo');
    const trigger = screen.getByRole('button', { name: 'Identity' });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(trigger.getAttribute('data-active')).toBe('true');
    fireEvent.click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    const panel = document.getElementById(trigger.getAttribute('aria-controls')!)!;
    expect(within(panel).getAllByRole('link').map((l) => l.getAttribute('href'))).toEqual(['/realms', '/clients', '/federation', '/credentials']);
    expect(within(panel).getByRole('link', { name: /Realm Studio/ }).getAttribute('aria-current')).toBe('page');
    expect(within(panel).getByRole('link', { name: /Clients/ }).getAttribute('aria-current')).toBeNull();
  });

  it('opens on hover', () => {
    vi.useFakeTimers();
    try {
      mount();
      const trigger = screen.getByRole('button', { name: 'Security' });
      fireEvent.mouseEnter(trigger.closest('li')!);
      act(() => {
        vi.advanceTimersByTime(200);
      });
      expect(trigger.getAttribute('aria-expanded')).toBe('true');
    } finally {
      vi.useRealTimers();
    }
  });

  it('moves with arrow keys, closes on Escape and returns focus to the trigger', () => {
    mount();
    const trigger = screen.getByRole('button', { name: 'Security' });
    trigger.focus();
    fireEvent.keyDown(trigger, { key: 'ArrowDown' });
    const panel = document.getElementById(trigger.getAttribute('aria-controls')!)!;
    const links = within(panel).getAllByRole('link');
    expect(document.activeElement).toBe(links[0]);
    fireEvent.keyDown(links[0], { key: 'ArrowDown' });
    expect(document.activeElement).toBe(links[1]);
    fireEvent.keyDown(links[1], { key: 'ArrowUp' });
    fireEvent.keyDown(links[0], { key: 'ArrowUp' });
    expect(document.activeElement).toBe(links[links.length - 1]);
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);
  });

  it('left/right arrows move between triggers without trapping focus', () => {
    mount();
    const overview = screen.getByRole('button', { name: 'Overview' });
    overview.focus();
    fireEvent.keyDown(overview, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Identity' }));
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowLeft' });
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowLeft' });
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'More' }));
  });

  it('closes the panel when focus leaves the bar', () => {
    mount();
    const trigger = screen.getByRole('button', { name: 'More' });
    fireEvent.click(trigger);
    fireEvent.blur(trigger, { relatedTarget: document.body });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  });

  it('palette button, theme toggle and sign out call their handlers', () => {
    const p = mount();
    fireEvent.click(screen.getByRole('button', { name: 'Open command palette' }));
    expect(p.onOpenPalette).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Switch to dark mode' }));
    expect(p.onToggleTheme).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(p.onSignOut).toHaveBeenCalledTimes(1);
    expect(screen.getByText('demo')).toBeTruthy();
  });

  it('mobile menu is an accordion that locks body scroll and closes on Escape', () => {
    mount('/clients');
    const burger = screen.getByRole('button', { name: 'Open menu' });
    expect(burger.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(burger);
    expect(burger.getAttribute('aria-expanded')).toBe('true');
    expect(document.body.classList.contains('cnav-locked')).toBe(true);
    const menu = document.getElementById(burger.getAttribute('aria-controls')!)!;
    const identity = within(menu).getByRole('button', { name: 'Identity' });
    const security = within(menu).getByRole('button', { name: 'Security' });
    expect(identity.getAttribute('aria-expanded')).toBe('true');
    expect(security.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(security);
    expect(security.getAttribute('aria-expanded')).toBe('true');
    expect(within(menu).getByRole('link', { name: 'Guard' }).getAttribute('href')).toBe('/security');
    expect(within(menu).getByRole('link', { name: 'Clients' }).getAttribute('aria-current')).toBe('page');
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(document.body.classList.contains('cnav-locked')).toBe(false);
    expect(document.activeElement).toBe(burger);
  });
});
