// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useRef } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ZyvorLogo } from './ZyvorLogo';

const mobileLinks = [
  { path: '/deck', label: 'Deck' },
  { path: '/planes', label: 'Planes' },
  { path: '/atlas', label: 'Atlas' },
  { path: '/realms', label: 'Realms' },
  { path: '/clients', label: 'Clients' },
  { path: '/federation', label: 'Federation' },
  { path: '/credentials', label: 'Credentials' },
  { path: '/security', label: 'Guard' },
  { path: '/access-review', label: 'Access' },
  { path: '/time-machine', label: 'Time Machine' },
  { path: '/settings', label: 'Settings' },
];

export function ConsoleMobileNav() {
  const { pathname } = useLocation();
  const pills = useRef<HTMLDivElement>(null);

  // The pill row scrolls sideways on phones: keep the current page in view.
  useEffect(() => {
    const el = pills.current?.querySelector<HTMLElement>('[aria-current="page"]');
    if (el && pills.current) {
      pills.current.scrollLeft = Math.max(0, el.offsetLeft - pills.current.clientWidth / 2 + el.offsetWidth / 2);
    }
  }, [pathname]);

  return (
    <nav className="console-mobile-nav" aria-label="Console navigation">
      <div className="console-mobile-brand">
        <a href="https://zyvor.dev" target="_blank" rel="noreferrer">
          <ZyvorLogo />
        </a>
        <span className="console-mobile-brand-name">Haven</span>
      </div>
      <div className="console-mobile-pills" ref={pills}>
        {mobileLinks.map((item) => (
          <Link
            key={item.path}
            to={item.path}
            aria-current={pathname === item.path || pathname.startsWith(item.path + '/') ? 'page' : undefined}
            className={`console-mobile-pill ${
              pathname === item.path || pathname.startsWith(item.path + '/')
                ? 'active'
                : ''
            }`}
          >
            {item.label}
          </Link>
        ))}
      </div>
    </nav>
  );
}
