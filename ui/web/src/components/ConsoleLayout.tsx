// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useRef, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useToast } from '../context/ToastContext';
import { ConsoleNavbar } from './ConsoleNavbar';
import { CommandPalette, useCommandPalette } from './CommandPalette';
import { useTheme } from '../context/ThemeContext';
import { useAuth } from '../context/AuthContext';

let consoleNavigated = false;

type Props = {
  children: ReactNode;
  realm?: string;
};

export function ConsoleLayout({ children, realm }: Props) {
  const { open, setOpen } = useCommandPalette();
  const { toggle, resolved } = useTheme();
  const { user, signOut } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const { pathname } = useLocation();
  const mainRef = useRef<HTMLElement>(null);

  // Each page mounts its own layout: name the tab after the page and, when
  // navigating inside the app, move focus to the content so keyboard and screen
  // reader users start at the top of the new page.
  useEffect(() => {
    const name = document.querySelector('#main-content h1')?.textContent?.trim();
    document.title = name ? `${name} · Haven` : 'Haven';
    if (consoleNavigated) {
      mainRef.current?.focus({ preventScroll: true });
      window.scrollTo({ top: 0 });
    }
    consoleNavigated = true;
  }, [pathname]);

  return (
    <div className="console-layout">
      <a href="#main-content" className="skip-link">Skip to main content</a>
      <ConsoleNavbar
        realm={realm}
        onOpenPalette={() => setOpen(true)}
        user={user}
        onSignOut={async () => {
          await signOut();
          navigate('/login');
        }}
        dark={resolved === 'dark'}
        onToggleTheme={toggle}
      />
      <div className="console-main">
        <main id="main-content" ref={mainRef} tabIndex={-1} className="console-content">
          {children}
        </main>
      </div>
      <CommandPalette
        open={open}
        onClose={() => setOpen(false)}
        onNavigate={(path) => navigate(path)}
        onShell={(hint) => toast(hint ?? 'Coming soon')}
      />
    </div>
  );
}
