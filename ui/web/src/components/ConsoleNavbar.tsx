// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { consoleNavGroups, type ConsoleNavGroup } from '../data/mock';
import { api, type IdentityServerStatus } from '../api/client';
import { IconMoon, IconSearch, IconSun } from './NavIcons';

type Props = {
  realm?: string;
  onOpenPalette: () => void;
  user?: { name: string; role: string; initials: string } | null;
  onSignOut?: () => void;
  dark: boolean;
  onToggleTheme: () => void;
};

const HOVER_CLOSE_MS = 140;
const HOVER_OPEN_MS = 60;

function isActive(pathname: string, path: string) {
  return pathname === path || pathname.startsWith(`${path}/`);
}

function groupActive(pathname: string, g: ConsoleNavGroup) {
  return g.items.some((i) => isActive(pathname, i.path));
}

function Chevron() {
  return (
    <svg className="cnav-chev" width="10" height="10" viewBox="0 0 10 10" aria-hidden focusable="false">
      <path d="M2 3.5 5 6.5 8 3.5" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/**
 * Sticky top navigation for the console, in the style of apple.com: a 44px
 * translucent bar with the Haven mark, grouped destinations that open a
 * full-width panel, and the palette, realm, theme and sign-out controls on the
 * right. Under 834px the groups move into a full-screen accordion menu.
 */
export function ConsoleNavbar({ realm = 'platform', onOpenPalette, user, onSignOut, dark, onToggleTheme }: Props) {
  const { pathname } = useLocation();
  const uid = useId();
  const [openId, setOpenId] = useState<string | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [accordion, setAccordion] = useState<Set<string>>(new Set());
  const [server, setServer] = useState<IdentityServerStatus | null>(null);

  const headerRef = useRef<HTMLElement>(null);
  const triggers = useRef<Record<string, HTMLButtonElement | null>>({});
  const burger = useRef<HTMLButtonElement>(null);
  const openedBy = useRef<'hover' | 'click' | 'key'>('click');
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const focusFirst = useRef(false);

  const panelId = (id: string) => `${uid}-panel-${id}`;
  const mobileId = `${uid}-mobile`;

  useEffect(() => {
    api.identityServerStatus().then(setServer).catch(() => setServer(null));
  }, [pathname]);

  // Navigating closes everything; the active group starts expanded on phones.
  useEffect(() => {
    setOpenId(null);
    setMobileOpen(false);
    const active = consoleNavGroups.find((g) => groupActive(pathname, g));
    setAccordion(new Set(active ? [active.id] : []));
  }, [pathname]);

  // Desktop panel: move focus to the first link when opened from the keyboard.
  useEffect(() => {
    if (openId && focusFirst.current) {
      focusFirst.current = false;
      document.getElementById(panelId(openId))?.querySelector<HTMLElement>('a')?.focus();
    }
  });

  const closeAll = useCallback((returnFocus?: boolean) => {
    clearTimeout(timer.current);
    setOpenId((cur) => {
      if (cur && returnFocus) triggers.current[cur]?.focus();
      return null;
    });
  }, []);

  // Click or focus leaving the bar closes the panel; Esc closes from anywhere.
  useEffect(() => {
    if (!openId && !mobileOpen) return;
    const onDown = (e: MouseEvent) => {
      if (headerRef.current && !headerRef.current.contains(e.target as Node)) {
        setOpenId(null);
        setMobileOpen(false);
      }
    };
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (mobileOpen) {
        setMobileOpen(false);
        burger.current?.focus();
      } else {
        closeAll(true);
      }
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [openId, mobileOpen, closeAll]);

  // Lock page scroll behind the full-screen menu and drop it when the viewport grows.
  useEffect(() => {
    document.body.classList.toggle('cnav-locked', mobileOpen);
    return () => document.body.classList.remove('cnav-locked');
  }, [mobileOpen]);

  useEffect(() => {
    if (!mobileOpen || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(min-width: 835px)');
    const onChange = () => mq.matches && setMobileOpen(false);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, [mobileOpen]);

  useEffect(() => () => clearTimeout(timer.current), []);

  const hoverOpen = (id: string) => {
    clearTimeout(timer.current);
    timer.current = setTimeout(() => {
      if (openId !== id) openedBy.current = 'hover';
      setOpenId(id);
    }, openId ? 0 : HOVER_OPEN_MS);
  };
  const hoverLeave = () => {
    clearTimeout(timer.current);
    if (openedBy.current !== 'hover') return;
    timer.current = setTimeout(() => setOpenId(null), HOVER_CLOSE_MS);
  };

  const onTriggerKey = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    const g = consoleNavGroups[idx];
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      openedBy.current = 'key';
      focusFirst.current = true;
      setOpenId(g.id);
    } else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = consoleNavGroups[(idx + (e.key === 'ArrowRight' ? 1 : consoleNavGroups.length - 1)) % consoleNavGroups.length];
      triggers.current[next.id]?.focus();
      if (openId) {
        openedBy.current = 'key';
        setOpenId(next.id);
      }
    }
  };

  const onPanelKey = (e: KeyboardEvent<HTMLDivElement>, idx: number) => {
    const links = Array.from(e.currentTarget.querySelectorAll<HTMLElement>('a'));
    const at = links.indexOf(document.activeElement as HTMLElement);
    const go = (i: number) => {
      e.preventDefault();
      links[(i + links.length) % links.length]?.focus();
    };
    if (e.key === 'ArrowDown') go(at + 1);
    else if (e.key === 'ArrowUp') go(at - 1);
    else if (e.key === 'Home') go(0);
    else if (e.key === 'End') go(links.length - 1);
    else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const next = consoleNavGroups[(idx + (e.key === 'ArrowRight' ? 1 : consoleNavGroups.length - 1)) % consoleNavGroups.length];
      openedBy.current = 'key';
      focusFirst.current = true;
      setOpenId(next.id);
    }
  };

  // Tabbing out of the bar closes the panel (focus is never trapped).
  const onBlur = (e: React.FocusEvent<HTMLElement>) => {
    if (!e.relatedTarget || !headerRef.current?.contains(e.relatedTarget as Node)) {
      if (!mobileOpen) setOpenId(null);
    }
  };

  const statusText = server?.connected
    ? `Identity server connected · v${server.version ?? '—'} · ${server.realmCount} realm${server.realmCount === 1 ? '' : 's'}`
    : 'Identity server offline';

  const toggleAcc = (id: string) =>
    setAccordion((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const themeLabel = dark ? 'Switch to light mode' : 'Switch to dark mode';
  const activeGroup = consoleNavGroups.find((g) => g.id === openId);

  return (
    <header className="cnav" ref={headerRef} onBlur={onBlur} data-open={openId ? 'true' : undefined}>
      <div className="cnav-bar">
        <Link to="/deck" className="cnav-brand" aria-label="Haven console home">
          <img src="/favicon.svg" alt="" width={20} height={20} />
        </Link>

        <nav className="cnav-links" aria-label="Console navigation">
          <ul>
            {consoleNavGroups.map((g, idx) => {
              const open = openId === g.id;
              return (
                <li
                  key={g.id}
                  className="cnav-group"
                  onMouseEnter={(e) => {
                    if (e.nativeEvent && (e.nativeEvent as PointerEvent).pointerType === 'touch') return;
                    hoverOpen(g.id);
                  }}
                  onMouseLeave={hoverLeave}
                >
                  <button
                    type="button"
                    id={`${uid}-trigger-${g.id}`}
                    ref={(el) => {
                      triggers.current[g.id] = el;
                    }}
                    className="cnav-trigger"
                    aria-expanded={open}
                    aria-controls={panelId(g.id)}
                    data-active={groupActive(pathname, g) ? 'true' : undefined}
                    onClick={() => {
                      clearTimeout(timer.current);
                      openedBy.current = 'click';
                      setOpenId(open ? null : g.id);
                    }}
                    onKeyDown={(e) => onTriggerKey(e, idx)}
                  >
                    {g.label}
                    <Chevron />
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="cnav-tools">
          <button type="button" className="cnav-icon-btn cnav-palette" onClick={onOpenPalette} aria-label="Open command palette" aria-keyshortcuts="Meta+K Control+K" title="Command palette (⌘K)">
            <IconSearch size={16} />
            <kbd aria-hidden>⌘K</kbd>
          </button>
          <span className="cnav-realm cnav-desk" title={statusText}>
            <span className="cnav-realm-dot" data-ok={server?.connected ? 'true' : 'false'} aria-hidden />
            <span>{realm}</span>
            <span className="sr-only">. {statusText}</span>
          </span>
          <button type="button" className="cnav-icon-btn cnav-desk" onClick={onToggleTheme} aria-label={themeLabel} title={themeLabel}>
            {dark ? <IconSun size={16} /> : <IconMoon size={16} />}
          </button>
          {user && (
            <span className="cnav-user cnav-desk">
              <span className="cnav-user-chip" title={`${user.name} · ${user.role}`}>
                {user.initials}
              </span>
              <button type="button" className="cnav-text-btn" onClick={onSignOut}>
                Sign out
              </button>
            </span>
          )}
          <button
            type="button"
            ref={burger}
            className="cnav-icon-btn cnav-burger"
            aria-expanded={mobileOpen}
            aria-controls={mobileId}
            aria-label={mobileOpen ? 'Close menu' : 'Open menu'}
            onClick={() => {
              setOpenId(null);
              setMobileOpen((v) => !v);
            }}
          >
            <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden focusable="false">
              <path className="cnav-burger-top" d="M2 6h14" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
              <path className="cnav-burger-bot" d="M2 12h14" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
            </svg>
          </button>
        </div>
      </div>

      {/* Desktop dropdown: one full-width panel, rendered only while open. */}
      {activeGroup && (
        <div
          className="cnav-panel"
          id={panelId(activeGroup.id)}
          role="group"
          aria-labelledby={`${uid}-trigger-${activeGroup.id}`}
          onKeyDown={(e) => onPanelKey(e, consoleNavGroups.indexOf(activeGroup))}
          onMouseEnter={() => clearTimeout(timer.current)}
          onMouseLeave={hoverLeave}
        >
          <div className="cnav-panel-inner">
            <p className="cnav-panel-label">{activeGroup.label}</p>
            <ul>
              {activeGroup.items.map((item) => (
                <li key={item.path}>
                  <Link to={item.path} aria-current={isActive(pathname, item.path) ? 'page' : undefined}>
                    <span className="cnav-panel-title">{item.label}</span>
                    <span className="cnav-panel-desc">{item.desc}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* Phone menu: full-screen translucent accordion with the same groups. */}
      {mobileOpen && (
        <div className="cnav-mobile" id={mobileId}>
          <nav aria-label="Console menu">
            {consoleNavGroups.map((g) => {
              const expanded = accordion.has(g.id);
              const listId = `${uid}-acc-${g.id}`;
              return (
                <div className="cnav-acc" key={g.id}>
                  <button type="button" className="cnav-acc-btn" aria-expanded={expanded} aria-controls={listId} data-active={groupActive(pathname, g) ? 'true' : undefined} onClick={() => toggleAcc(g.id)}>
                    {g.label}
                    <Chevron />
                  </button>
                  <ul id={listId} hidden={!expanded}>
                    {g.items.map((item) => (
                      <li key={item.path}>
                        <Link to={item.path} aria-current={isActive(pathname, item.path) ? 'page' : undefined}>
                          {item.label}
                        </Link>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </nav>
          <div className="cnav-mobile-foot">
            <span className="cnav-realm" title={statusText}>
              <span className="cnav-realm-dot" data-ok={server?.connected ? 'true' : 'false'} aria-hidden />
              <span>{realm}</span>
              <span className="sr-only">. {statusText}</span>
            </span>
            <button type="button" className="cnav-text-btn" onClick={onToggleTheme}>
              {dark ? 'Light mode' : 'Dark mode'}
            </button>
            {user && (
              <button type="button" className="cnav-text-btn" onClick={onSignOut}>
                Sign out
              </button>
            )}
          </div>
        </div>
      )}
    </header>
  );
}
