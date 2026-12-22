// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import { versionLabel } from './version';

describe('versionLabel', () => {
  it('prefixes a bare version with one v', () => {
    expect(versionLabel('0.2.1')).toBe('v0.2.1');
    expect(versionLabel('v0.2.1')).toBe('v0.2.1');
    expect(versionLabel('0.3.0-rc.1')).toBe('v0.3.0-rc.1');
  });
  it('shows a build label as it is, never "vdev" or "vhaven-idp"', () => {
    expect(versionLabel('dev')).toBe('dev');
    expect(versionLabel('haven-idp')).toBe('haven-idp');
  });
  it('is empty for nothing', () => {
    expect(versionLabel(undefined)).toBe('');
    expect(versionLabel('  ')).toBe('');
  });
});
