// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useCallback, useEffect, useState } from 'react';
import { api, type AccessSettings, type GateState } from '../api/client';
import { errorMessage } from '../lib/format';

export const GATE_TEXT: Record<GateState, string> = {
  closed: 'Closed: nobody can sign in with single sign-on until an admin group or role is set.',
  'allow-any-user': 'Allow any user: every user of the identity server may sign in. This is the local-development opt-in, honored only for a loopback identity server, and cannot be changed here.',
  'role-based': 'Role-based: only members of the groups or roles below may sign in with single sign-on.',
};

/** Who may sign in to the console. Editable only when the server has HAVEN_CONSOLE_ACCESS_FILE. */
export function AdminAccessCard() {
  const [data, setData] = useState<AccessSettings | null>(null);
  const [groups, setGroups] = useState<string[]>([]);
  const [roles, setRoles] = useState<string[]>([]);
  const [newGroup, setNewGroup] = useState('');
  const [newRole, setNewRole] = useState('');
  const [err, setErr] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  const apply = (s: AccessSettings) => { setData(s); setGroups(s.adminGroups); setRoles(s.adminRoles); };
  const load = useCallback(() => {
    setErr('');
    api.accessSettings().then(apply).catch((e) => setErr(errorMessage(e, 'Could not load the admin access settings.')));
  }, []);
  useEffect(load, [load]);

  const dirty = !!data && (groups.join('\n') !== data.adminGroups.join('\n') || roles.join('\n') !== data.adminRoles.join('\n'));
  const add = (list: string[], set: (v: string[]) => void, v: string, clear: () => void) => {
    const t = v.trim();
    if (t && !list.includes(t)) set([...list, t]);
    clear();
  };
  const save = async () => {
    setBusy(true); setErr(''); setMsg('');
    try { apply(await api.saveAccessSettings({ adminGroups: groups, adminRoles: roles })); setMsg('Saved. The change applies to the next single sign-on sign-in.'); }
    catch (e) { setErr(errorMessage(e, 'Could not save.')); }
    finally { setBusy(false); }
  };

  const editable = !!data?.configurable;
  const list = (label: string, env: string[], mine: string[], set: (v: string[]) => void, draft: string, setDraft: (v: string) => void) => (
    <div className="settings-field">
      <h3>{label}</h3>
      <ul aria-label={`${label} in the gate`}>
        {env.map((v) => <li key={`e-${v}`}>{v} <small>(set by the server environment)</small></li>)}
        {mine.map((v) => (
          <li key={`f-${v}`}>{v}{editable && <> <button type="button" className="btn btn-ghost" aria-label={`Remove ${v}`} onClick={() => set(mine.filter((x) => x !== v))}>Remove</button></>}</li>
        ))}
        {!env.length && !mine.length && <li><em>none</em></li>}
      </ul>
      {editable && (
        <div className="settings-row">
          <input value={draft} maxLength={128} aria-label={`Add ${label.toLowerCase()}`} onChange={(e) => setDraft(e.target.value)} />
          <button type="button" className="btn btn-ghost" disabled={!draft.trim()} onClick={() => add(mine, set, draft, () => setDraft(''))}>Add</button>
        </div>
      )}
    </div>
  );

  return (
    <section className="card settings-card" aria-label="Console admin access">
      <h2>Who may sign in</h2>
      <p className="settings-desc">The identity server groups and roles that may use this console with single sign-on.</p>
      {err && <div className="error-notice" role="alert">{err}</div>}
      {!data && !err && <p className="settings-desc">Loading…</p>}
      {data && <>
        <p data-testid="gate-state"><strong>{data.gate}</strong>: {GATE_TEXT[data.gate]}</p>
        {!editable && <p className="settings-desc" data-testid="gate-readonly">Read-only. {data.reason}</p>}
        {list('Groups', data.envGroups, groups, setGroups, newGroup, setNewGroup)}
        {list('Roles', data.envRoles, roles, setRoles, newRole, setNewRole)}
        {editable && <>
          <p className="settings-desc">You cannot remove the last group or role. The allow-any-user opt-in cannot be turned on here. Make sure your own account is in a group or role you keep: a wrong entry locks everyone out of single sign-on at the next sign-in (existing sessions stay valid; remove the access file on the server to recover).</p>
          <button type="button" className="btn btn-primary" disabled={!dirty || busy} onClick={() => void save()}>{busy ? 'Saving…' : 'Save'}</button>
        </>}
        {msg && <p role="status">{msg}</p>}
      </>}
    </section>
  );
}
