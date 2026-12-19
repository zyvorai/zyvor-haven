// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';

export const HEALTH_SAMPLES = 24;

export type HealthCheck = { label: string; ok: boolean };

export type HealthHistory = {
  /** Number of healthy checks at each sample, oldest first. */
  healthy: number[];
  /** Per check: whether it was healthy at each sample, oldest first. */
  checks: Record<string, boolean[]>;
};

export const emptyHistory: HealthHistory = { healthy: [], checks: {} };

const tail = <T,>(xs: T[], x: T, max: number) => [...xs, x].slice(-max);

/** Appends one sample of the health checks (pure, so it can be tested). */
export function pushSample(h: HealthHistory, checks: HealthCheck[], max = HEALTH_SAMPLES): HealthHistory {
  const next: Record<string, boolean[]> = {};
  for (const c of checks) next[c.label] = tail(h.checks[c.label] ?? [], c.ok, max);
  return { healthy: tail(h.healthy, checks.filter((c) => c.ok).length, max), checks: next };
}

/**
 * Keeps what the Deck saw since it was opened. `tick` changes with every status
 * poll; nothing is stored or sent anywhere.
 */
export function useHealthHistory(checks: HealthCheck[], tick: number): HealthHistory {
  const [h, setH] = useState<HealthHistory>(emptyHistory);
  const key = checks.map((c) => `${c.label}:${c.ok ? 1 : 0}`).join('|');
  useEffect(() => {
    if (!key) return;
    setH((prev) => pushSample(prev, checks));
    // checks is summarised by key; tick marks a new poll
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick]);
  return h;
}
