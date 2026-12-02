// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { Modal } from './Modal';
import { errorMessage } from '../lib/format';

type Props = {
  open: boolean;
  title: string;
  subtitle?: string;
  confirmLabel?: string;
  requireCurrent?: boolean;
  temporaryToggle?: boolean;
  onCancel: () => void;
  onSubmit: (opts: {
    currentPassword?: string;
    newPassword: string;
    temporary: boolean;
  }) => Promise<void>;
};

export function PasswordDialog({
  open,
  title,
  subtitle,
  confirmLabel = 'Update password',
  requireCurrent = false,
  temporaryToggle = false,
  onCancel,
  onSubmit,
}: Props) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [temporary, setTemporary] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  // Never keep a typed password around after the dialog closes.
  useEffect(() => {
    if (!open) {
      setCurrentPassword('');
      setNewPassword('');
      setConfirm('');
      setTemporary(false);
      setErr('');
    }
  }, [open]);

  const canSubmit =
    newPassword.length >= 8 &&
    newPassword === confirm &&
    (!requireCurrent || currentPassword.length > 0) &&
    !busy;

  const handle = async () => {
    if (!canSubmit) return;
    setBusy(true);
    setErr('');
    try {
      await onSubmit({
        currentPassword: requireCurrent ? currentPassword : undefined,
        newPassword,
        temporary,
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirm('');
      setTemporary(false);
    } catch (e) {
      setErr(errorMessage(e, 'Could not update the password.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} title={title} onClose={onCancel} busy={busy} width={420}>
      <form onSubmit={(e) => { e.preventDefault(); void handle(); }}>
        {subtitle && <p className="modal-body">{subtitle}</p>}
        {requireCurrent && (
          <div className="wizard-field">
            <label htmlFor="pw-current">Current password</label>
            <input
              id="pw-current"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
            />
          </div>
        )}
        <div className="wizard-field">
          <label htmlFor="pw-new">New password</label>
          <input
            id="pw-new"
            data-autofocus
            type="password"
            autoComplete="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
          />
        </div>
        <div className="wizard-field">
          <label htmlFor="pw-confirm">Confirm new password</label>
          <input
            id="pw-confirm"
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </div>
        {temporaryToggle && (
          <label
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              fontSize: 13,
              marginBottom: 12,
              color: 'var(--zy-slate)',
            }}
          >
            <input
              type="checkbox"
              checked={temporary}
              onChange={(e) => setTemporary(e.target.checked)}
            />
            Temporary — user must change on next login
          </label>
        )}
        {newPassword && newPassword.length < 8 && (
          <p style={{ color: 'var(--zy-warn)', fontSize: 13 }}>At least 8 characters.</p>
        )}
        {confirm && newPassword !== confirm && (
          <p style={{ color: 'var(--zy-danger)', fontSize: 13 }}>Passwords do not match.</p>
        )}
        {err && <p className="modal-error" role="alert">{err}</p>}
        <div className="modal-actions">
          <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={!canSubmit}>
            {busy ? 'Saving…' : confirmLabel}
          </button>
        </div>
      </form>
    </Modal>
  );
}
