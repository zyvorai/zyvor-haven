// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider, consumeHavenTokenFromURL } from '../context/AuthContext';
import { ThemeProvider } from '../context/ThemeContext';
import { LoginPage, ssoErrorMessage } from '../pages/LoginPage';

beforeEach(() => {
  window.matchMedia = ((q: string) => ({ matches: false, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, onchange: null, dispatchEvent: () => false })) as typeof window.matchMedia;
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  sessionStorage.clear();
  window.history.replaceState({}, '', '/');
});

function providers(over: Record<string, unknown> = {}) {
  return {
    local: { enabled: true, default_username: 'admin' },
    lab: { operator_login: false },
    oidc: { enabled: false },
    ...over,
  };
}

/** Answer the calls the sign-in page makes: providers, readiness, and (optionally) a failing sign-in. */
function mockFetch(prov: Record<string, unknown>, loginStatus = 401) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const url = String(input);
    if (url.endsWith('/auth/providers')) return new Response(JSON.stringify(prov), { status: 200 });
    if (url.endsWith('/readyz')) return new Response('{"status":"ready"}', { status: 200 });
    if (url.endsWith('/auth/login')) return new Response(JSON.stringify({ error: 'invalid credentials' }), { status: loginStatus });
    return new Response('{}', { status: 401 });
  });
}

function page(path = '/login') {
  return render(
    <ThemeProvider>
      <MemoryRouter initialEntries={[path]}>
        <AuthProvider>
          <LoginPage />
        </AuthProvider>
      </MemoryRouter>
    </ThemeProvider>,
  );
}

describe('sign-in page', () => {
  it('has labelled fields, a readiness pill and no error until something fails', async () => {
    mockFetch(providers());
    page();
    expect((await screen.findByLabelText('Username')) as HTMLInputElement).toBeTruthy();
    expect(screen.getByLabelText(/Password/)).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Sign in to Haven.' })).toBeTruthy();
    await waitFor(() => expect(screen.getByRole('status', { name: '' }).textContent).toContain('Haven ready'));
    expect(document.querySelector('.lg-error')).toBeNull();
  });

  it('says where the password comes from', async () => {
    mockFetch(providers());
    page();
    const hint = await screen.findByTestId('lg-credentials-hint');
    expect(hint.textContent).toContain('HAVEN_CONSOLE_USER');
    expect(hint.textContent).toContain('HAVEN_CONSOLE_PASSWORD');
    expect(hint.textContent).toContain('haven-idp dev');
  });

  it('shows the single sign-on button first and keeps the password form', async () => {
    mockFetch(providers({ oidc: { enabled: true, login_url: '/api/v1/auth/oidc/login' }, providerName: 'Zyvor' }));
    page();
    const sso = (await screen.findByRole('link', { name: 'Sign in with Zyvor' })) as HTMLAnchorElement;
    expect(sso.getAttribute('href')).toBe('/api/v1/auth/oidc/login');
    expect(screen.getByLabelText('Username')).toBeTruthy();
  });

  it('hides the password form in SSO-only mode until asked', async () => {
    mockFetch(providers({ oidc: { enabled: true, login_url: '/x' }, ssoOnly: true, notice: 'Maintenance tonight.' }));
    page();
    await screen.findByRole('link', { name: /Sign in with/ });
    expect(screen.queryByLabelText('Username')).toBeNull();
    expect(screen.getByText('Maintenance tonight.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Use a password instead' }));
    expect(screen.getByLabelText('Username')).toBeTruthy();
  });

  it('announces a refused sign-in and marks the fields', async () => {
    mockFetch(providers());
    page();
    fireEvent.change(await screen.findByLabelText('Username'), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: 'nope' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    const msg = await waitFor(() => {
      const el = document.querySelector('.lg-error');
      if (!el) throw new Error('no error yet');
      return el;
    });
    expect(msg.textContent).toMatch(/check your username and password/i);
    expect(msg.closest('[aria-live]')?.getAttribute('aria-live')).toBe('assertive');
    expect(screen.getByLabelText('Username').getAttribute('aria-invalid')).toBe('true');
  });

  it('explains a paused sign-in (429) in plain words', async () => {
    mockFetch(providers(), 429);
    page();
    fireEvent.change(await screen.findByLabelText('Username'), { target: { value: 'admin' } });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(document.querySelector('.lg-error')?.textContent).toMatch(/Too many failed sign-in attempts/));
  });

  it('turns ?sso_error into a sentence', async () => {
    mockFetch(providers({ oidc: { enabled: true, login_url: '/x' }, providerName: 'Zyvor' }));
    page('/login?sso_error=no_access');
    await waitFor(() => expect(document.querySelector('.lg-error')?.textContent).toMatch(/not allowed to use the console/));
  });

  it('says how to set up the admin gate when it is closed', async () => {
    mockFetch(providers({ oidc: { enabled: true, login_url: '/x' }, providerName: 'Zyvor' }));
    page('/login?sso_error=admin_not_configured');
    await waitFor(() => expect(document.querySelector('.lg-error')?.textContent).toMatch(/HAVEN_OIDC_ADMIN_GROUPS.*Who may sign in/));
  });

  it('reveals the password on request', async () => {
    mockFetch(providers());
    page();
    const pw = (await screen.findByLabelText(/^Password/)) as HTMLInputElement;
    expect(pw.type).toBe('password');
    fireEvent.click(screen.getByRole('button', { name: /Show/ }));
    expect(pw.type).toBe('text');
  });
});

describe('sso helpers', () => {
  it('names every error code', () => {
    for (const c of ['denied', 'state', 'no_access', 'admin_not_configured', 'unavailable', 'exchange', 'token']) {
      expect(ssoErrorMessage(c, 'Zyvor').length).toBeGreaterThan(20);
    }
    expect(ssoErrorMessage('denied', 'Zyvor')).toContain('Zyvor');
  });

  it('takes the session token from the URL fragment and removes it', () => {
    window.history.replaceState({}, '', '/login#haven_token=abc&sso=1');
    consumeHavenTokenFromURL();
    expect(sessionStorage.getItem('haven-session-token')).toBe('abc');
    expect(window.location.hash).toBe('');
  });
});
