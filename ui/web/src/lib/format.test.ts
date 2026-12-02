// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import {
  errorMessage,
  friendlyError,
  pageSlice,
  relativeTime,
  sortRows,
  validateClientId,
  validateEmail,
  validatePassword,
  validateRealmName,
  validateRedirectUris,
  validateServerUrl,
} from './format';

const NOW = Date.parse('2026-12-02T12:00:00Z');

describe('relativeTime', () => {
  it('formats past and future offsets', () => {
    expect(relativeTime(NOW - 10_000, NOW)).toBe('just now');
    expect(relativeTime(NOW - 5 * 60_000, NOW)).toBe('5 minutes ago');
    expect(relativeTime(NOW - 60 * 60_000, NOW)).toBe('60 minutes ago');
    expect(relativeTime(NOW - 3 * 3600_000, NOW)).toBe('3 hours ago');
    expect(relativeTime(NOW - 2 * 86400_000, NOW)).toBe('2 days ago');
    expect(relativeTime(NOW - 90 * 86400_000, NOW)).toBe('3 months ago');
    expect(relativeTime(NOW + 2 * 3600_000, NOW)).toBe('in 2 hours');
  });
  it('is safe for missing or invalid values', () => {
    expect(relativeTime(undefined, NOW)).toBe('—');
    expect(relativeTime('nonsense', NOW)).toBe('—');
  });
});

describe('friendlyError', () => {
  it('keeps clear server messages', () => {
    expect(friendlyError(409, 'realm already exists')).toBe('realm already exists');
  });
  it('hides HTML and JSON bodies', () => {
    expect(friendlyError(502, '<html>Bad Gateway</html>')).toMatch(/cannot reach the identity server/);
    expect(friendlyError(500, '{"stack":"..."}')).toMatch(/Something went wrong/);
    expect(friendlyError(400, '<html>', 'Bad Request')).toBe('Bad Request');
  });
  it('maps auth failures', () => {
    expect(friendlyError(401, '')).toMatch(/session has expired/);
    expect(friendlyError(403, 'forbidden')).toMatch(/permission/);
  });
  it('explains network failures', () => {
    expect(errorMessage(new TypeError('Failed to fetch'))).toMatch(/Cannot reach Haven/);
    expect(errorMessage('x', 'fallback')).toBe('fallback');
  });
});

describe('validators', () => {
  it('realm names', () => {
    expect(validateRealmName('')).toBe('');
    expect(validateRealmName('platform')).toBe('');
    expect(validateRealmName('Platform')).toMatch(/lowercase/);
    expect(validateRealmName('a b')).toMatch(/lowercase/);
    expect(validateRealmName('platform', ['platform'])).toMatch(/already exists/);
    expect(validateRealmName('master')).toMatch(/already exists/);
  });
  it('client ids, emails, passwords, server urls', () => {
    expect(validateClientId('my app')).toMatch(/spaces/);
    expect(validateClientId('my-app')).toBe('');
    expect(validateEmail('nope')).not.toBe('');
    expect(validateEmail('a@b.co')).toBe('');
    expect(validatePassword('short')).not.toBe('');
    expect(validatePassword('longenough')).toBe('');
    expect(validateServerUrl('idp.example.com')).not.toBe('');
    expect(validateServerUrl('ftp://x')).not.toBe('');
    expect(validateServerUrl('https://idp.example.com')).toBe('');
  });
  it('redirect URIs', () => {
    expect(validateRedirectUris('https://app.example.com/*\nhttp://localhost:3000/cb')).toEqual([]);
    expect(validateRedirectUris('*')).toHaveLength(1);
    expect(validateRedirectUris('http://app.example.com/cb')[0]).toMatch(/https/);
    expect(validateRedirectUris('not a url')[0]).toMatch(/not a valid URL/);
  });
});

describe('sortRows / pageSlice', () => {
  it('sorts numerically-aware with empties last and stable', () => {
    const rows = [{ n: 'a10' }, { n: 'a2' }, { n: '' }, { n: 'a1' }];
    expect(sortRows(rows, (r) => r.n, 'asc').map((r) => r.n)).toEqual(['a1', 'a2', 'a10', '']);
    expect(sortRows(rows, (r) => r.n, 'desc').map((r) => r.n)).toEqual(['a10', 'a2', 'a1', '']);
  });
  it('pages with clamping', () => {
    const rows = Array.from({ length: 53 }, (_, i) => i);
    expect(pageSlice(rows, 1, 25).pages).toBe(3);
    expect(pageSlice(rows, 3, 25).rows).toHaveLength(3);
    expect(pageSlice(rows, 99, 25).page).toBe(3);
    expect(pageSlice([], 1, 25).pages).toBe(1);
  });
});
