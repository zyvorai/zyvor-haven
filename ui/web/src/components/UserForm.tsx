// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import type { User } from '../api/client';
import { errorMessage, validateEmail, validatePassword } from '../lib/format';

interface UserFormProps {
  onSubmit: (user: User, password?: string) => Promise<void>;
  onCancel: () => void;
}

export function UserForm({ onSubmit, onCancel }: UserFormProps) {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const emailError = validateEmail(email);
  const pwError = validatePassword(password);

  const handle = async () => {
    if (!username.trim() || emailError || pwError || busy) return;
    setBusy(true);
    setErr('');
    try {
      await onSubmit(
        {
          username: username.trim(),
          email: email.trim(),
          enabled: true,
          emailVerified: true,
        },
        password || undefined,
      );
    } catch (e) {
      setErr(errorMessage(e, 'Could not create the user.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ padding: 20, maxWidth: 420 }}>
      <h3 style={{ margin: '0 0 16px' }}>Invite user</h3>
      <div className="wizard-field">
        <label htmlFor="uname">Username</label>
        <input id="uname" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" autoFocus />
      </div>
      <div className="wizard-field">
        <label htmlFor="uemail">Email</label>
        <input id="uemail" type="email" value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={!!emailError} aria-describedby="uemail-msg" />
        {emailError && <p id="uemail-msg" className="field-error">{emailError}</p>}
      </div>
      <div className="wizard-field">
        <label htmlFor="upw">Temporary password (optional)</label>
        <input id="upw" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} aria-invalid={!!pwError} aria-describedby="upw-msg" />
        <p id="upw-msg" className={pwError ? 'field-error' : 'field-hint'}>{pwError || 'The user must change it at first sign-in.'}</p>
      </div>
      {err && <p className="modal-error" role="alert">{err}</p>}
      <div style={{ display: 'flex', gap: 12, marginTop: 8 }}>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Cancel</button>
        <button type="button" className="btn btn-primary" disabled={busy || !username.trim() || !!emailError || !!pwError} onClick={handle}>
          {busy ? 'Creating…' : 'Create'}
        </button>
      </div>
    </div>
  );
}
