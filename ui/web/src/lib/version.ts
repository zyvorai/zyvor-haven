// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

/** "0.2.1" and "v0.2.1" show as "v0.2.1"; a build label such as "dev" is shown as it is. */
export function versionLabel(v?: string | null): string {
  const s = (v ?? '').trim();
  if (!s) return '';
  const bare = s.replace(/^v(?=\d)/, '');
  return /^\d/.test(bare) ? `v${bare}` : s;
}
