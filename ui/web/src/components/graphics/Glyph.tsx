// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { ICON_PATHS, type IconName } from './iconPaths';

export type { IconName };

type GlyphProps = {
  name: IconName;
  size?: number;
  className?: string;
  /** Accessible name. Without it the icon is decorative (aria-hidden). */
  title?: string;
};

/**
 * One icon of the 24px stroke set (docs/assets/icons). The markup comes from the
 * static ICON_PATHS table, never from data, and the stroke follows currentColor.
 */
export function Glyph({ name, size = 20, className, title }: GlyphProps) {
  return (
    <svg
      className={`glyph${className ? ` ${className}` : ''}`}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      focusable="false"
      {...(title ? { role: 'img', 'aria-label': title } : { 'aria-hidden': true })}
      dangerouslySetInnerHTML={{ __html: ICON_PATHS[name] }}
    />
  );
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

/** A different outline for each severity, so the level does not rest on colour alone. */
const SEVERITY_SHAPE: Record<Severity, string> = {
  critical: '<path d="M8.4 3h7.2L21 8.4v7.2L15.6 21H8.4L3 15.6V8.4Z"/><path d="M12 7.5v5.5"/><path d="M12 16.4h.01"/>',
  high: '<path d="M12 3.5 21.5 19.5h-19Z"/><path d="M12 10v4.5"/><path d="M12 17.2h.01"/>',
  medium: '<path d="M12 3 21 12l-9 9-9-9Z"/><path d="M12 8.5v4"/><path d="M12 15.6h.01"/>',
  low: '<circle cx="12" cy="12" r="9"/><path d="M8.5 12h7"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 7.9h.01"/>',
};

export function isSeverity(s: string): s is Severity {
  return s in SEVERITY_SHAPE;
}

/** Decorative severity mark: the severity word always sits next to it. */
export function SeverityGlyph({ severity, size = 14 }: { severity: string; size?: number }) {
  const sev: Severity = isSeverity(severity) ? severity : 'info';
  return (
    <svg
      className={`glyph sev-glyph ${sev}`}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
      focusable="false"
      aria-hidden
      dangerouslySetInnerHTML={{ __html: SEVERITY_SHAPE[sev] }}
    />
  );
}
