// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { HavenLogo } from '../components/HavenLogo';

/** What the page says when the console sends the browser back with ?sso_error=<code>. */
export function ssoErrorMessage(code: string, provider = 'your identity provider'): string {
  switch (code) {
    case 'denied':
      return `Sign-in was cancelled or refused by ${provider}. Try again.`;
    case 'state':
      return 'That sign-in attempt expired or was interrupted. Start again.';
    case 'no_access':
      return 'You signed in, but your account is not allowed to use the console. Ask an administrator to add you to a console admin group or role.';
    case 'admin_not_configured':
      return 'Single sign-on is not set up for this console yet: no admin group or role is configured, so nobody can sign in with it. An administrator must set HAVEN_OIDC_ADMIN_GROUPS or HAVEN_OIDC_ADMIN_ROLES (console documentation, section "Who may sign in").';
    case 'unavailable':
      return `${provider} is not reachable right now. Try again in a minute.`;
    default: // exchange, token
      return `${provider} could not verify your sign-in. Try again; if it keeps failing, ask an administrator to check the console's OIDC settings.`;
  }
}

type Readiness = 'checking' | 'ok' | 'warn' | 'down';

function useReadiness(): Readiness {
  const [state, setState] = useState<Readiness>('checking');
  useEffect(() => {
    let live = true;
    fetch('/readyz', { headers: { Accept: 'application/json' } })
      .then(async (r) => {
        if (!live) return;
        setState(r.ok ? 'ok' : 'warn');
      })
      .catch(() => live && setState('down'));
    return () => {
      live = false;
    };
  }, []);
  return state;
}

const PILL: Record<Readiness, string> = {
  checking: 'Checking Haven…',
  ok: 'Haven ready',
  warn: 'Haven is up, identity server unreachable',
  down: 'Haven unreachable',
};

export function LoginPage() {
  const { user, ready, signIn, defaultUsername, labHint, oidcLoginUrl, expired, ssoOnly, providerName, notice } =
    useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from || '/deck';
  const readiness = useReadiness();

  const [username, setUsername] = useState(defaultUsername);
  const [password, setPassword] = useState('');
  const [reveal, setReveal] = useState(false);
  const [pending, setPending] = useState(false);
  const [err, setErr] = useState('');
  // SSO-only hides the password form; "?method=password" or the link brings it back for break-glass use.
  const [passwordForm, setPasswordForm] = useState(
    () => new URLSearchParams(window.location.search).get('method') === 'password',
  );
  const userRef = useRef<HTMLInputElement>(null);
  const passRef = useRef<HTMLInputElement>(null);

  const ssoCode = new URLSearchParams(location.search).get('sso_error') || '';
  const provider = providerName && providerName !== 'Haven' ? providerName : '';
  const hideForm = !!oidcLoginUrl && ssoOnly && !passwordForm;
  const dest = useMemo(() => {
    const { hostname, port, protocol } = window.location;
    return `${hostname || 'localhost'}:${port || (protocol === 'https:' ? '443' : '80')}`;
  }, []);

  useEffect(() => setUsername((u) => u || defaultUsername), [defaultUsername]);
  useEffect(() => {
    if (ssoCode) setErr(ssoErrorMessage(ssoCode, provider || undefined));
  }, [ssoCode, provider]);
  useEffect(() => {
    document.title = `Sign in · Haven · ${window.location.hostname || 'cluster'}`;
    return () => {
      document.title = 'Haven';
    };
  }, []);
  // Focus the first control once the page knows which ones exist.
  useEffect(() => {
    if (!ready || document.activeElement !== document.body) return;
    if (oidcLoginUrl) document.getElementById('lg-sso')?.focus();
    else userRef.current?.focus();
  }, [ready, oidcLoginUrl]);

  if (ready && user) return <Navigate to={from} replace />;

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (pending) return;
    if (!username.trim()) {
      setErr('Enter your username.');
      userRef.current?.focus();
      return;
    }
    if (!password) {
      setErr('Enter your password.');
      passRef.current?.focus();
      return;
    }
    setPending(true);
    setErr('');
    const failure = await signIn(username.trim(), password);
    setPending(false);
    if (!failure) {
      setPassword('');
      navigate(from, { replace: true });
    } else {
      setErr(failure);
      setPassword('');
      passRef.current?.focus();
    }
  };

  const invalid = Boolean(err) && !ssoCode;

  return (
    <div className="lg-shell">
      <a
        className="lg-skip"
        href="#lg-card"
        onClick={(e) => {
          e.preventDefault();
          (oidcLoginUrl ? document.getElementById('lg-sso') : userRef.current)?.focus();
        }}
      >
        Skip to sign in
      </a>
      <header className="lg-head">
        <HavenLogo className="lg-logo" />
        <p className="lg-eyebrow">Haven · Zyvor</p>
        <p className={`lg-pill lg-pill--${readiness}`} role="status">
          <span className="lg-pill-dot" aria-hidden="true" />
          {PILL[readiness]}
        </p>
      </header>

      <main id="main" className="lg-main">
        <form id="lg-card" className="lg-card" onSubmit={onSubmit} noValidate aria-labelledby="lg-title">
          <h1 id="lg-title">Sign in to Haven.</h1>
          <p className="lg-intro">Identity for the private cloud: realms, clients and planes in one console.</p>

          <div className="lg-live" aria-live="assertive" aria-atomic="true">
            {err ? (
              <p className="lg-error" id="lg-error">
                {err}
              </p>
            ) : null}
          </div>
          {expired && !err ? (
            <p className="lg-expired" role="status">
              Your session expired. Sign in again and you will return to the page you were on.
            </p>
          ) : null}
          {notice ? (
            <p className="lg-notice" role="note">
              {notice}
            </p>
          ) : null}
          {labHint ? (
            <p className="lg-lab" role="status">
              Lab login is on: use <strong>{labHint}</strong>.
            </p>
          ) : null}

          {oidcLoginUrl ? (
            <>
              <a id="lg-sso" className="lg-btn lg-btn--primary" href={oidcLoginUrl}>
                Sign in with {providerName || 'single sign-on'}
              </a>
              {hideForm ? (
                <button type="button" className="lg-btn lg-link" onClick={() => setPasswordForm(true)}>
                  Use a password instead
                </button>
              ) : (
                <p className="lg-or" aria-hidden="true">
                  <span>or use a password</span>
                </p>
              )}
            </>
          ) : null}

          {hideForm ? null : (
            <>
              <label className="lg-field" htmlFor="lg-user">
                <span>Username</span>
                <input
                  id="lg-user"
                  ref={userRef}
                  className="lg-input"
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    if (err) setErr('');
                  }}
                  placeholder="admin"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  disabled={pending}
                  aria-invalid={invalid}
                  aria-describedby={err ? 'lg-error' : undefined}
                />
              </label>
              <label className="lg-field" htmlFor="lg-pass">
                <span>Password</span>
                <div className="lg-row">
                  <input
                    id="lg-pass"
                    ref={passRef}
                    className="lg-input"
                    type={reveal ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (err) setErr('');
                    }}
                    autoComplete="current-password"
                    disabled={pending}
                    aria-invalid={invalid}
                    aria-describedby={err ? 'lg-error' : undefined}
                  />
                  <button
                    type="button"
                    className="lg-btn lg-reveal"
                    aria-pressed={reveal}
                    aria-controls="lg-pass"
                    onClick={() => setReveal((r) => !r)}
                  >
                    {reveal ? 'Hide' : 'Show'}
                    <span className="sr-only"> password</span>
                  </button>
                </div>
              </label>
              <button
                type="submit"
                className={`lg-btn lg-submit${oidcLoginUrl ? '' : ' lg-btn--primary'}`}
                disabled={pending}
              >
                {pending ? 'Signing in…' : 'Sign in'}
              </button>
              <p className="lg-hint">Sessions are kept in this tab and expire automatically.</p>
              <p className="lg-hint" data-testid="lg-credentials-hint">
                No password? Use “Sign in with Haven” with an identity-server account. This form is the local console
                account, set by <code>HAVEN_CONSOLE_USER</code> and <code>HAVEN_CONSOLE_PASSWORD</code>. Against{' '}
                <code>haven-idp dev</code>, the test user and its password are printed in that terminal.
              </p>
            </>
          )}
        </form>
        <p className="lg-host">
          Connecting to <code>{dest}</code>
        </p>
      </main>
    </div>
  );
}
