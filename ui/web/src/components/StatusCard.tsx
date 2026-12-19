// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import type { ReactNode } from 'react';

type Props = {
  label: string;
  value: string;
  meta: string;
  ok?: boolean;
  icon?: ReactNode;
  variant?: 'live' | 'mock' | 'default';
  /** Recent results of this check, oldest first (true is healthy). */
  history?: boolean[];
};

/** A strip of ticks, one per recent poll: a sparkline for a yes/no check. */
export function StatusTicks({ history, label }: { history: boolean[]; label: string }) {
  const bad = history.filter((h) => !h).length;
  return (
    <div className="status-ticks" role="img" aria-label={`${label}: ${history.length - bad} of the last ${history.length} checks healthy`}>
      {history.map((ok, i) => (
        <span key={i} className={ok ? 'tick ok' : 'tick bad'} />
      ))}
    </div>
  );
}

export function StatusCard({ label, value, meta, ok, icon, variant = 'default', history }: Props) {
  const cardClass = [
    'status-card',
    variant === 'live' ? 'status-card--live' : '',
    variant === 'mock' ? 'status-card--mock' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={cardClass}>
      <div className="status-card-header">
        <div className="status-card-label">{label}</div>
        {icon && <span className="status-card-icon" aria-hidden>{icon}</span>}
      </div>
      {variant === 'live' && (
        <span className="status-card-badge status-card-badge--live">Live</span>
      )}
      {variant === 'mock' && (
        <span className="status-card-badge">Preview</span>
      )}
      <div className={`status-card-value ${ok ? 'ok' : ''}`}>{value}</div>
      <div className="status-card-meta">{meta}</div>
      {history && history.length > 1 && <StatusTicks history={history} label={label} />}
    </div>
  );
}
