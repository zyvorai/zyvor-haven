// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useCallback, useEffect, useState } from 'react';
import { api, type SigninEvent } from '../api/client';
import { errorMessage } from '../lib/format';
import { ErrorNotice } from './ErrorNotice';
import { RelTime } from './RelTime';

const REASONS: Record<string, string> = {
  invalid_credentials: 'Wrong credentials',
  account_locked: 'Account locked',
  user_temporarily_disabled: 'Temporarily disabled',
  rate_limited: 'Rate limited',
  email_not_verified: 'Email not verified',
  passkey_only: 'Passkey required',
  session_limit: 'Session limit reached',
  mfa_unavailable: 'MFA unavailable',
};

export function signinReason(e: SigninEvent): string {
  if (e.outcome === 'success') return 'Signed in';
  if (!e.reason) return 'Failed';
  return REASONS[e.reason] ?? e.reason.replace(/_/g, ' ');
}

/** Recent sign-in outcomes of a realm, newest first. Failures are highlighted. */
export function SigninActivity({ realm }: { realm: string }) {
  const [events, setEvents] = useState<SigninEvent[] | null>(null);
  const [err, setErr] = useState('');

  const load = useCallback(() => {
    setErr('');
    setEvents(null);
    api.consoleSignins(realm)
      .then((r) => setEvents(r.events ?? []))
      .catch((e) => { setEvents([]); setErr(errorMessage(e, 'Failed to load sign-in activity')); });
  }, [realm]);
  useEffect(load, [load]);

  const failures = (events ?? []).filter((e) => e.outcome === 'failure').length;

  return (
    <section className="ops-panel" aria-label="Sign-in activity">
      <div className="ops-panel-head">
        <div><div className="ops-kicker">Audit</div><h2>Sign-in activity</h2></div>
        {events && events.length > 0 && <span className={`ops-pill ${failures ? 'warn' : 'ok'}`}>{failures} failed of {events.length}</span>}
      </div>
      {err && <ErrorNotice message={err} onRetry={load} />}
      {!err && events === null && <p className="ops-note">Loading…</p>}
      {!err && events && events.length === 0 && (
        <p className="ops-note" data-testid="signin-empty">No sign-ins recorded for {realm} yet. Sign-in events appear here once users sign in (the realm must have authentication events enabled).</p>
      )}
      {events && events.length > 0 && (
        <div className="ops-table-wrap"><table className="ops-table"><thead><tr><th>Time</th><th>User</th><th>Outcome</th><th>Source</th></tr></thead><tbody>
          {events.map((e, i) => (
            <tr key={`${e.time}-${i}`} data-outcome={e.outcome}>
              <td><RelTime value={e.time} /></td>
              <td>{e.user ? <strong>{e.user}</strong> : <em>unknown account</em>}{e.clientId && <small>{e.clientId}</small>}</td>
              <td><span className={`ops-pill ${e.outcome === 'failure' ? 'warn' : 'ok'}`}>{signinReason(e)}</span></td>
              <td>{e.source || '—'}</td>
            </tr>
          ))}
        </tbody></table></div>
      )}
    </section>
  );
}
