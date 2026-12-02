// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import { useToast } from '../context/ToastContext';

/** Copies text to the clipboard and confirms (or explains the failure) with a toast. */
export function CopyButton({ value, label = 'Copy', what = 'Value', className = 'copy-btn' }: {
  value: string;
  label?: string;
  what?: string;
  className?: string;
}) {
  const toast = useToast();
  const [done, setDone] = useState(false);
  const copy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setDone(true);
      toast(`${what} copied to clipboard`);
      window.setTimeout(() => setDone(false), 1500);
    } catch {
      toast('Copy was blocked by the browser. Select the text and copy it manually.', 'error');
    }
  };
  return (
    <button type="button" className={className} onClick={copy} aria-label={`${label} ${what.toLowerCase()}`}>
      {done ? 'Copied' : label}
    </button>
  );
}

/** Monospace identifier that is shortened for layout but fully available via title and copy. */
export function IdChip({ value, head = 8, what = 'ID' }: { value?: string; head?: number; what?: string }) {
  if (!value) return <span>—</span>;
  const short = value.length > head + 6 ? `${value.slice(0, head)}…${value.slice(-4)}` : value;
  return (
    <span className="id-chip">
      <code title={value}>{short}</code>
      <CopyButton value={value} what={what} />
    </span>
  );
}
