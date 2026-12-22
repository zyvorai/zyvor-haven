// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { describe, expect, it } from 'vitest';
import source from './FirstRunChecklist.tsx?raw';

// Every documentation link in the first-run checklist must name a page (and heading) that exists in docs/.
// Vite reads the docs at test time; keys look like '../../../../docs/console.md'.
const docs = import.meta.glob('../../../../docs/**/*.md', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

function docFor(page: string): string | undefined {
  const base = '../../../../docs/' + page;
  return docs[base + '.md'] ?? docs[base + '/index.md'];
}

function slug(heading: string): string {
  // Python-Markdown toc slugify, as used by mkdocs: lowercase, drop punctuation, spaces to hyphens.
  return heading
    .toLowerCase()
    .replace(/[^a-z0-9\s_-]/g, '')
    .trim()
    .replace(/[\s-]+/g, '-');
}

function docLinks(): string[] {
  return [...source.matchAll(/\$\{DOCS\}([^`'"]*)/g)].map((m) => m[1]);
}

describe('FirstRunChecklist documentation links', () => {
  it('finds the links (guards against the pattern silently matching nothing)', () => {
    expect(docLinks().length).toBeGreaterThan(0);
  });

  it.each(docLinks())('%s points at an existing docs page and heading', (link) => {
    const [pagePath, anchor] = link.split('#');
    const text = docFor(pagePath.replace(/\/$/, ''));
    expect(text, `no docs page for "${link}"`).toBeDefined();
    if (anchor) {
      const headings = (text as string)
        .split('\n')
        .filter((l: string) => /^#{1,6}\s/.test(l))
        .map((l: string) => slug(l.replace(/^#{1,6}\s+/, '')));
      expect(headings, `no heading "#${anchor}" for "${link}"`).toContain(anchor);
    }
  });
});
