// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useRef, type ReactNode } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useToast } from '../context/ToastContext';
import { Sidebar } from './Sidebar';
import { ConsoleMobileNav } from './ConsoleMobileNav';
import { ConsoleTopbar } from './ConsoleTopbar';
import { CommandPalette, useCommandPalette } from './CommandPalette';
import { useTheme } from '../context/ThemeContext';
import { useAuth } from '../context/AuthContext';
import { IconMoon, IconSun } from './NavIcons';

let consoleNavigated = false;

type Props = {
  children: ReactNode;
  realm?: string;
  trailing?: ReactNode;
  hideTopbar?: boolean;
};

export function ConsoleLayout({ children, realm, trailing, hideTopbar }: Props) {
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
      <ConsoleMobileNav />
      <Sidebar />
      <div className="console-main">
        {!hideTopbar && (
          <ConsoleTopbar
            realm={realm}
            onOpenPalette={() => setOpen(true)}
            trailing={
              <>
                {trailing}
                {user && (
                  <div className="console-user">
                    <span className="console-user-chip" title={`${user.name} · ${user.role}`}>
                      {user.initials}
                    </span>
                    <button
                      type="button"
                      className="console-signout"
                      onClick={async () => {
                        await signOut();
                        navigate('/login');
                      }}
                    >
                      Sign out
                    </button>
                  </div>
                )}
                <button
                  type="button"
                  className="theme-toggle-btn"
                  onClick={toggle}
                  aria-label={resolved === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
                  title={resolved === 'dark' ? 'Light mode' : 'Dark mode'}
                >
                  {resolved === 'dark' ? <IconSun size={18} /> : <IconMoon size={18} />}
                </button>
              </>
            }
          />
        )}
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
