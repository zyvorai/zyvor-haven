// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { absoluteTime, relativeTime } from '../lib/format';

/** "5 minutes ago" with the exact timestamp in the tooltip and machine-readable dateTime. */
export function RelTime({ value }: { value?: string | number | Date | null }) {
  const abs = absoluteTime(value);
  if (!abs) return <span>—</span>;
  const iso = new Date(value as string | number | Date).toISOString();
  return (
    <time dateTime={iso} title={abs}>
      {relativeTime(value)}
    </time>
  );
}
