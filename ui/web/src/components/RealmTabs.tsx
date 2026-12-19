// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { Link, useParams } from 'react-router-dom';
import { Glyph, type IconName } from './graphics/Glyph';

const tabs = [
  { id: 'overview', label: 'Overview', icon: 'realm' },
  { id: 'clients', label: 'Clients', icon: 'client' },
  { id: 'users', label: 'Users', icon: 'users' },
  { id: 'roles', label: 'Roles', icon: 'key' },
  { id: 'idps', label: 'IdPs', icon: 'federation' },
  { id: 'events', label: 'Events', icon: 'audit' },
] as const satisfies readonly { id: string; label: string; icon: IconName }[];

export type RealmTab = (typeof tabs)[number]['id'];

interface RealmTabsProps {
  active: RealmTab;
}

export function RealmTabs({ active }: RealmTabsProps) {
  const { realm = '' } = useParams();
  return (
    <nav className="realm-tabs" aria-label="Realm sections">
      {tabs.map((t) => (
        <Link
          key={t.id}
          to={`/realms/${encodeURIComponent(realm)}?tab=${t.id}`}
          className={`realm-tab ${active === t.id ? 'active' : ''}`}
        >
          <Glyph name={t.icon} size={16} />
          {t.label}
        </Link>
      ))}
    </nav>
  );
}
