// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';

export const FIRST_RUN_DISMISS_KEY = 'haven.firstRunChecklist.dismissed';

const DOCS = 'https://zyvorai.github.io/zyvor-haven/';

export type CheckState = 'done' | 'todo' | 'unknown';

export interface CheckRow {
  id: string;
  name: string;
  state: CheckState;
  why: string;
  /** In-console page. */
  to?: string;
  /** Documentation page. */
  href?: string;
  linkLabel: string;
}

const stateLabel: Record<CheckState, string> = { done: 'Done', todo: 'To do', unknown: 'Unknown' };

function readDismissed(): boolean {
  try {
    return window.localStorage.getItem(FIRST_RUN_DISMISS_KEY) === '1';
  } catch {
    return false;
  }
}

type Settled<T> = { ok: true; value: T } | { ok: false };

function settle<T>(p: Promise<T>): Promise<Settled<T>> {
  return p.then((value) => ({ ok: true as const, value }), () => ({ ok: false as const }));
}

/** First-run checklist: the gaps a new operator should close, each read from data the console already has. */
export function FirstRunChecklist() {
  const [dismissed, setDismissed] = useState(readDismissed);
  const [rows, setRows] = useState<CheckRow[] | null>(null);

  useEffect(() => {
    if (dismissed) return;
    let live = true;
    Promise.all([
      settle(api.consoleAccess()),
      settle(api.listSnapshots()),
      settle(api.planeStatus()),
      settle(api.identityServerStatus()),
    ]).then(([access, snaps, plane, server]) => {
      if (!live) return;
      const out: CheckRow[] = [];

      let adminState: CheckState = 'unknown';
      let adminWhy = 'Could not read the console sign-in settings.';
      if (access.ok) {
        const n = access.value.adminGroups + access.value.adminRoles;
        if (n > 0) {
          adminState = 'done';
          adminWhy = `${n} admin group or role ${n === 1 ? 'is' : 'are'} allowed to sign in.`;
        } else if (access.value.allowAnyUser) {
          adminState = 'todo';
          adminWhy = 'Every realm user can sign in as an admin (development opt-in). Name an admin group or role.';
        } else {
          adminState = 'todo';
          adminWhy = 'No admin group or role is set, so single sign-on sign-in is refused.';
        }
      }
      out.push({
        id: 'admin',
        name: 'Admin group or role for console sign-in',
        state: adminState,
        why: adminWhy,
        href: `${DOCS}console/#who-may-sign-in`,
        linkLabel: 'Who may sign in',
      });

      let tmState: CheckState = 'unknown';
      let tmWhy = 'Could not read recovery points.';
      if (snaps.ok) {
        const n = snaps.value.length;
        tmState = n > 0 ? 'done' : 'todo';
        tmWhy = n > 0 ? `${n} recovery point${n === 1 ? '' : 's'} saved.` : 'No recovery point yet. Capture one before you change a realm.';
      }
      out.push({
        id: 'recovery',
        name: 'First recovery point in Time Machine',
        state: tmState,
        why: tmWhy,
        to: '/time-machine',
        linkLabel: 'Open Time Machine',
      });

      let bkState: CheckState = 'unknown';
      let bkWhy = 'Backup status is not available for this deployment.';
      if (plane.ok && plane.value.available && plane.value.backup?.live) {
        const configured = !!plane.value.backup.configured;
        bkState = configured ? 'done' : 'todo';
        bkWhy = configured ? plane.value.backup.meta || 'Backups are configured.' : 'Backups are not configured for the database.';
      }
      out.push({
        id: 'backups',
        name: 'Backups configured',
        state: bkState,
        why: bkWhy,
        href: `${DOCS}backups/`,
        linkLabel: 'Backups guide',
      });

      let tlsState: CheckState = 'unknown';
      let tlsWhy = 'The identity server is not connected, so its address is not known.';
      if (server.ok && server.value.connected && server.value.identityServerUrl) {
        const https = /^https:\/\//i.test(server.value.identityServerUrl);
        tlsState = https ? 'done' : 'todo';
        tlsWhy = https ? 'The identity server is reached over https.' : 'The identity server is reached over plain http.';
      }
      out.push({
        id: 'tls',
        name: 'TLS on the identity server',
        state: tlsState,
        why: tlsWhy,
        to: '/settings?focus=identity-server',
        linkLabel: 'Identity server settings',
      });

      setRows(out);
    });
    return () => {
      live = false;
    };
  }, [dismissed]);

  if (dismissed || !rows) return null;

  const todo = rows.filter((r) => r.state === 'todo').length;
  const dismiss = () => {
    try {
      window.localStorage.setItem(FIRST_RUN_DISMISS_KEY, '1');
    } catch {
      /* private mode: dismiss for this visit only */
    }
    setDismissed(true);
  };

  return (
    <section className="firstrun card-glass" aria-labelledby="firstrun-title">
      <div className="firstrun-head">
        <div>
          <h2 id="firstrun-title" className="firstrun-title">First-run checklist</h2>
          <p className="firstrun-sub">
            {todo === 0 ? 'Nothing left to close that Haven can see.' : `${todo} thing${todo === 1 ? '' : 's'} to close before you rely on this install.`}
          </p>
        </div>
        <button type="button" className="btn btn-ghost" onClick={dismiss}>
          Dismiss
        </button>
      </div>
      <ul className="firstrun-list">
        {rows.map((r) => (
          <li key={r.id} className={`firstrun-row is-${r.state}`} data-testid={`firstrun-${r.id}`}>
            <span className="firstrun-state">{stateLabel[r.state]}</span>
            <span className="firstrun-name">
              {r.name}
              <span className="firstrun-why">{r.why}</span>
            </span>
            {r.to ? (
              <Link to={r.to}>{r.linkLabel}</Link>
            ) : (
              <a href={r.href} target="_blank" rel="noreferrer">{r.linkLabel}</a>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
