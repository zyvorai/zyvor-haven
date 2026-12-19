// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** Relative time ("5 minutes ago") for a date; the absolute value belongs in a tooltip. */
export function relativeTime(value: string | number | Date | undefined | null, now: number = Date.now()): string {
  if (value === undefined || value === null || value === '') return '—';
  const t = value instanceof Date ? value.getTime() : new Date(value).getTime();
  if (Number.isNaN(t)) return '—';
  const diff = Math.round((now - t) / 1000);
  const future = diff < 0;
  const s = Math.abs(diff);
  if (s < 45) return future ? 'in a moment' : 'just now';
  let n: number;
  let unit: string;
  if (s < 90 * 60) { n = Math.max(1, Math.round(s / 60)); unit = 'minute'; }
  else if (s < 36 * 3600) { n = Math.round(s / 3600); unit = 'hour'; }
  else if (s < 45 * 86400) { n = Math.round(s / 86400); unit = 'day'; }
  else if (s < 540 * 86400) { n = Math.round(s / (30 * 86400)); unit = 'month'; }
  else { n = Math.round(s / (365 * 86400)); unit = 'year'; }
  const label = `${n} ${unit}${n === 1 ? '' : 's'}`;
  return future ? `in ${label}` : `${label} ago`;
}

/** Absolute timestamp, always the same format everywhere in the console. */
export function absoluteTime(value: string | number | Date | undefined | null): string {
  if (value === undefined || value === null || value === '') return '';
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
}

/** Turn a raw API/network failure into a sentence an operator can act on. */
export function friendlyError(status: number | undefined, raw: string | undefined, fallback = 'Request failed'): string {
  const text = (raw ?? '').trim();
  const looksRaw = text === '' || text.startsWith('<') || text.startsWith('{') || text.startsWith('[') || text.length > 300;
  if (status === 401) return 'Your session has expired. Sign in again to continue.';
  if (status === 403) return 'You do not have permission to do that. Ask an administrator for access.';
  if (status === 404 && looksRaw) return 'That item no longer exists. Refresh the page and try again.';
  if (status === 408 || status === 504) return 'The identity server took too long to respond. Try again in a moment.';
  if (status === 429) return 'Too many requests. Wait a few seconds and try again.';
  if (status === 502 || status === 503) return 'Haven cannot reach the identity server right now. Check Settings, then try again.';
  if (status !== undefined && status >= 500 && looksRaw) return 'Something went wrong on the server. Try again, and check the Haven logs if it keeps happening.';
  if (looksRaw) return fallback;
  return text;
}

/** Message for any thrown value, mapping browser network failures too. */
export function errorMessage(e: unknown, fallback = 'Request failed'): string {
  if (e instanceof TypeError) return 'Cannot reach Haven. Check your network connection and try again.';
  if (e instanceof Error && e.message) return friendlyError(undefined, e.message, fallback);
  return fallback;
}

/** Realm names: lowercase letters, digits, dash, underscore; must start with a letter or digit. */
export function validateRealmName(name: string, existing: string[] = []): string {
  const v = name.trim();
  if (!v) return '';
  if (v.length > 64) return 'Use 64 characters or fewer.';
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(v)) {
    return 'Use lowercase letters, digits, dashes and underscores, starting with a letter or digit.';
  }
  if (existing.includes(v) || v === 'master') return `A realm named "${v}" already exists.`;
  return '';
}

export type SortDir = 'asc' | 'desc';

export function compareValues(a: unknown, b: unknown): number {
  const an = a === undefined || a === null || a === '';
  const bn = b === undefined || b === null || b === '';
  if (an || bn) return an === bn ? 0 : an ? 1 : -1; // empties last
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b);
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
}

export function sortRows<T>(rows: T[], get: (row: T) => unknown, dir: SortDir): T[] {
  const sign = dir === 'asc' ? 1 : -1;
  const empty = (v: unknown) => v === undefined || v === null || v === '';
  return rows
    .map((row, i) => ({ row, i }))
    .sort((x, y) => {
      const a = get(x.row);
      const b = get(y.row);
      if (empty(a) || empty(b)) return compareValues(a, b) || x.i - y.i; // empties last in both directions
      return sign * compareValues(a, b) || x.i - y.i;
    })
    .map((x) => x.row);
}

export function pageSlice<T>(rows: T[], page: number, size: number): { rows: T[]; page: number; pages: number } {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const p = Math.min(Math.max(1, page), pages);
  return { rows: rows.slice((p - 1) * size, p * size), page: p, pages };
}

export function validateClientId(id: string): string {
  const v = id.trim();
  if (!v) return '';
  if (/\s/.test(v)) return 'Client IDs cannot contain spaces.';
  if (v.length > 128) return 'Use 128 characters or fewer.';
  return '';
}

export function validateEmail(email: string): string {
  const v = email.trim();
  if (!v) return '';
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) ? '' : 'Enter an email address like name@example.com.';
}

/** One message per problem line; empty array when every redirect URI is acceptable. */
export function validateRedirectUris(text: string): string[] {
  const problems: string[] = [];
  for (const line of text.split('\n').map((l) => l.trim()).filter(Boolean)) {
    if (line === '*') {
      problems.push('"*" allows redirects to any site. Use an exact URL or a path wildcard such as https://app.example.com/*.');
      continue;
    }
    let u: URL;
    try {
      u = new URL(line.replace(/\*$/, ''));
    } catch {
      problems.push(`"${line}" is not a valid URL. Start with https:// (or http://localhost for development).`);
      continue;
    }
    const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
    if (u.protocol === 'http:' && !local) problems.push(`"${line}" uses http. Use https unless it points at localhost.`);
  }
  return problems;
}

export function validatePassword(pw: string): string {
  if (!pw) return '';
  return pw.length < 8 ? 'Use at least 8 characters.' : '';
}

export function validateServerUrl(url: string): string {
  const v = url.trim();
  if (!v) return '';
  try {
    const u = new URL(v);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'Use an http:// or https:// URL.';
    return '';
  } catch {
    return 'Enter a full URL, for example https://idp.example.com.';
  }
}

/** The most a client logo may weigh; the identity server enforces the same cap. */
export const MAX_LOGO_BYTES = 64 * 1024;
export const LOGO_TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'];

/** Returns a message when the file cannot be a client logo, '' when it may be. The server checks the content again. */
export function validateLogoFile(file: { type: string; size: number }): string {
  if (!LOGO_TYPES.includes(file.type)) return 'Use a PNG, JPEG, WebP or SVG image.';
  if (file.size > MAX_LOGO_BYTES) return 'The logo is larger than 64 KB.';
  if (file.size === 0) return 'The file is empty.';
  return '';
}
