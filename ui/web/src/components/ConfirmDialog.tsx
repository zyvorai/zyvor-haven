// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState, type ReactNode } from 'react';
import { Modal } from './Modal';
import { errorMessage } from '../lib/format';

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  message: ReactNode;
  confirmLabel?: string;
  danger?: boolean;
  /** Irreversible actions: the operator must type this exact name before the button enables. */
  typedName?: string;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  danger,
  typedName,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    if (open) {
      setTyped('');
      setErr('');
      setBusy(false);
    }
  }, [open]);

  const matches = !typedName || typed === typedName;

  const submit = async () => {
    if (!matches || busy) return;
    setBusy(true);
    setErr('');
    try {
      await onConfirm();
    } catch (e) {
      setErr(errorMessage(e, 'The action failed. Nothing was changed.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} title={title} onClose={onCancel} busy={busy}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <div className="modal-body">{message}</div>
        {typedName && (
          <div className="wizard-field">
            <label htmlFor="confirm-typed">
              Type <strong className="modal-typed-name">{typedName}</strong> to confirm
            </label>
            <input
              id="confirm-typed"
              data-autofocus
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
            />
          </div>
        )}
        {err && <p className="modal-error" role="alert">{err}</p>}
        <div className="modal-actions">
          <button type="button" className="btn btn-ghost" onClick={onCancel} disabled={busy} data-autofocus={typedName ? undefined : ''}>
            Cancel
          </button>
          <button type="submit" className={danger ? 'btn btn-danger' : 'btn btn-primary'} disabled={!matches || busy}>
            {busy ? 'Working…' : confirmLabel}
          </button>
        </div>
      </form>
    </Modal>
  );
}
