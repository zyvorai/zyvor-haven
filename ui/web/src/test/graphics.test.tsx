// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { act, cleanup, render, renderHook, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { Glyph, SeverityGlyph, isSeverity } from '../components/graphics/Glyph';
import { ICON_PATHS, type IconName } from '../components/graphics/iconPaths';
import { Art, EmptyState, type ArtName } from '../components/graphics/Art';
import { StatusCard } from '../components/StatusCard';
import { RealmTabs } from '../components/RealmTabs';
import { NotFoundPage } from '../pages/NotFoundPage';
import { HEALTH_SAMPLES, emptyHistory, pushSample, useHealthHistory } from '../components/graphics/useHealthHistory';

afterEach(cleanup);

const icons = Object.keys(ICON_PATHS) as IconName[];
const arts: ArtName[] = ['plane', 'key', 'hub', 'shield', 'clock', 'people', 'offline', 'apps', 'realm', 'search', 'lost', 'audit'];

describe('icon set', () => {
  it('has the same icons as docs/assets/icons', () => {
    const files = import.meta.glob('../../../../docs/assets/icons/*.svg', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;
    const names = Object.keys(files)
      .map((p) => p.replace(/^.*\//, '').replace(/\.svg$/, ''))
      .filter((n) => n !== 'sprite' && n !== 'icon-set')
      .sort();
    expect(names).toEqual([...icons].sort());
    for (const n of icons) {
      // the docs file draws the same markup the console renders
      expect(files[Object.keys(files).find((p) => p.endsWith(`/${n}.svg`)) as string]).toContain(ICON_PATHS[n]);
    }
  });

  it('renders every icon decorative by default and named on request', () => {
    for (const name of icons) {
      const { container, unmount } = render(<Glyph name={name} />);
      const svg = container.querySelector('svg')!;
      expect(svg.getAttribute('viewBox')).toBe('0 0 24 24');
      expect(svg.getAttribute('aria-hidden')).toBe('true');
      expect(svg.getAttribute('stroke')).toBe('currentColor');
      expect(svg.children.length).toBeGreaterThan(0);
      unmount();
    }
    render(<Glyph name="realm" title="Realm" size={32} />);
    const named = screen.getByRole('img', { name: 'Realm' });
    expect(named.getAttribute('width')).toBe('32');
    expect(named.getAttribute('aria-hidden')).toBeNull();
  });

  it('keeps icon markup free of anything but drawing elements', () => {
    for (const name of icons) expect(ICON_PATHS[name]).toMatch(/^(<(path|circle|rect|ellipse)\b[^<>]*\/>)+$/);
  });
});

describe('SeverityGlyph', () => {
  it('draws a different shape for each severity and is decorative', () => {
    const shapes = (['critical', 'high', 'medium', 'low', 'info'] as const).map((s) => {
      const { container, unmount } = render(<SeverityGlyph severity={s} />);
      const svg = container.querySelector('svg')!;
      expect(svg.getAttribute('aria-hidden')).toBe('true');
      expect(svg.classList.contains(s)).toBe(true);
      const html = svg.innerHTML;
      unmount();
      return html;
    });
    expect(new Set(shapes).size).toBe(5);
  });

  it('falls back to the information mark for an unknown severity', () => {
    expect(isSeverity('high')).toBe(true);
    expect(isSeverity('bogus')).toBe(false);
    const { container } = render(<SeverityGlyph severity="bogus" />);
    expect(container.querySelector('svg')!.classList.contains('info')).toBe(true);
  });
});

describe('Art', () => {
  it('draws every illustration, decorative and themed by tokens only', () => {
    for (const name of arts) {
      const { container, unmount } = render(<Art name={name} />);
      const svg = container.querySelector('svg.art')!;
      expect(svg, name).not.toBeNull();
      expect(svg.getAttribute('aria-hidden')).toBe('true');
      expect(svg.innerHTML).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
      unmount();
    }
  });

  it('shows the art, title and body of an empty state', () => {
    const { container } = render(<EmptyState art="audit" title="No admin events" body="Nothing yet" />);
    expect(container.querySelector('svg.art')).not.toBeNull();
    expect(screen.getByRole('heading', { name: 'No admin events' })).toBeTruthy();
    expect(screen.getByText('Nothing yet')).toBeTruthy();
  });
});

describe('StatusCard ticks', () => {
  const card = { label: 'Postgres primary', value: 'ready', meta: '3 instances' };

  it('shows no strip without a history or with a single sample', () => {
    const { container, rerender } = render(<StatusCard {...card} />);
    expect(container.querySelector('.status-ticks')).toBeNull();
    rerender(<StatusCard {...card} history={[true]} />);
    expect(container.querySelector('.status-ticks')).toBeNull();
  });

  it('draws one tick per sample and says how many were healthy', () => {
    const { container } = render(<StatusCard {...card} history={[true, true, false, true]} />);
    expect(container.querySelectorAll('.status-ticks .tick')).toHaveLength(4);
    expect(container.querySelectorAll('.status-ticks .tick.bad')).toHaveLength(1);
    expect(screen.getByRole('img', { name: 'Postgres primary: 3 of the last 4 checks healthy' })).toBeTruthy();
  });
});

describe('health history', () => {
  it('records the healthy count and each check, newest last', () => {
    let h = pushSample(emptyHistory, [{ label: 'A', ok: true }, { label: 'B', ok: false }]);
    h = pushSample(h, [{ label: 'A', ok: true }, { label: 'B', ok: true }]);
    expect(h.healthy).toEqual([1, 2]);
    expect(h.checks).toEqual({ A: [true, true], B: [false, true] });
  });

  it('keeps only the latest samples', () => {
    let h = emptyHistory;
    for (let i = 0; i < HEALTH_SAMPLES + 10; i++) h = pushSample(h, [{ label: 'A', ok: i % 2 === 0 }]);
    expect(h.healthy).toHaveLength(HEALTH_SAMPLES);
    expect(h.checks.A).toHaveLength(HEALTH_SAMPLES);
  });

  it('adds a sample when a poll changes the result or ticks, not on every render', () => {
    const checks = [{ label: 'A', ok: true }];
    const { result, rerender } = renderHook(({ c, t }) => useHealthHistory(c, t), { initialProps: { c: checks, t: 0 } });
    expect(result.current.healthy).toEqual([1]);
    rerender({ c: [...checks], t: 0 }); // same content, same poll: no new sample
    expect(result.current.healthy).toEqual([1]);
    act(() => rerender({ c: [...checks], t: 1 })); // next poll
    expect(result.current.healthy).toEqual([1, 1]);
    act(() => rerender({ c: [{ label: 'A', ok: false }], t: 1 }));
    expect(result.current.healthy).toEqual([1, 1, 0]);
    const empty = renderHook(() => useHealthHistory([], 0));
    expect(empty.result.current.healthy).toEqual([]);
  });
});

describe('pages', () => {
  it('shows the 404 illustration with a way back', () => {
    const { container } = render(
      <MemoryRouter>
        <NotFoundPage />
      </MemoryRouter>,
    );
    expect(container.querySelector('svg.art')).not.toBeNull();
    expect(screen.getByRole('heading', { name: 'Page not found' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Back to Haven' }).getAttribute('href')).toBe('/');
    expect(screen.getByRole('link', { name: 'Open Realm Studio' }).getAttribute('href')).toBe('/realms');
  });

  it('puts an icon in each realm tab without changing the link names', () => {
    const { container } = render(
      <MemoryRouter initialEntries={['/realms/acme']}>
        <Routes>
          <Route path="/realms/:realm" element={<RealmTabs active="users" />} />
        </Routes>
      </MemoryRouter>,
    );
    const links = screen.getAllByRole('link');
    expect(links.map((l) => l.textContent)).toEqual(['Overview', 'Clients', 'Users', 'Roles', 'IdPs', 'Events']);
    expect(container.querySelectorAll('a.realm-tab svg.glyph')).toHaveLength(6);
    expect(container.querySelector('a.active')!.textContent).toBe('Users');
  });
});
