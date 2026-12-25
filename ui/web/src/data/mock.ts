// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

export const planeStatus = {
  phase: { label: 'Phase', value: 'Ready', meta: 'All systems nominal', ok: true },
  identity: { label: 'Identity server', value: '3/3', meta: 'All instances ready', ok: true },
  postgres: { label: 'Postgres primary', value: 'healthy', meta: '2 replicas streaming', ok: true },
  backup: { label: 'Last Backup', value: '2h ago', meta: 'snapshot-20260827-0200', ok: true },
  cert: { label: 'Certificate', value: '84 days', meta: 'expires 2026-11-20', ok: true },
};

export const reconcileSteps = [
  { id: 'observatory', label: 'Observatory', sub: 'watchers synced' },
  { id: 'ingress', label: 'Ingress', sub: 'rules reconciled' },
  { id: 'certs', label: 'Certificates', sub: 'secrets valid' },
  { id: 'identity', label: 'Identity server', sub: 'realms synced' },
  { id: 'postgres', label: 'Postgres', sub: 'clusters healthy' },
  { id: 'vault', label: 'Vault', sub: 'leases rotated' },
  { id: 'gateway', label: 'API Gateway', sub: 'routes active' },
];

export type ConsoleNavItem = { path: string; label: string; desc: string };
export type ConsoleNavGroup = { id: string; label: string; items: readonly ConsoleNavItem[] };

/** Top navbar destinations: the thirteen console pages in four apple.com-style groups. */
export const consoleNavGroups: readonly ConsoleNavGroup[] = [
  {
    id: 'overview',
    label: 'Overview',
    items: [
      { path: '/deck', label: 'Command Deck', desc: 'Health and next steps' },
      { path: '/planes', label: 'Planes', desc: 'Every identity plane' },
      { path: '/deploy', label: 'Deploy wizard', desc: 'Stand up a new plane' },
      { path: '/backups', label: 'Backups', desc: 'Database and recovery points' },
    ],
  },
  {
    id: 'identity',
    label: 'Identity',
    items: [
      { path: '/realms', label: 'Realm Studio', desc: 'Realms, users and roles' },
      { path: '/clients', label: 'Clients', desc: 'OIDC apps and catalog' },
      { path: '/federation', label: 'Federation', desc: 'External identity providers' },
      { path: '/credentials', label: 'Credentials', desc: 'Secrets and rotation' },
    ],
  },
  {
    id: 'security',
    label: 'Security',
    items: [
      { path: '/security', label: 'Guard', desc: 'Posture and findings' },
      { path: '/access-review', label: 'Access Review', desc: 'Who can reach what' },
      { path: '/time-machine', label: 'Time Machine', desc: 'Realm recovery points' },
    ],
  },
  {
    id: 'more',
    label: 'More',
    items: [
      { path: '/atlas', label: 'Atlas', desc: 'Topology map' },
      { path: '/settings', label: 'Settings', desc: 'Server connection and preferences' },
    ],
  },
];

export const commandPaletteItems = [
  'Deploy a new identity plane',
  'Open plane "platform"',
  'Mint OIDC client for Grafana',
  'Invite tenant admin',
];

export const problems = [
  {
    title: 'Database is bring-your-own',
    desc: 'Identity servers need a database, and most operators leave Postgres to you. Teams wire Bitnami charts, random StatefulSets, or forgotten RDS URLs.',
  },
  {
    title: 'Secrets are tribal knowledge',
    desc: 'Bootstrap admin passwords live in Slack threads. JDBC credentials are kubectl one-offs nobody rotates.',
  },
  {
    title: 'Day-2 is two UIs',
    desc: 'kubectl plus a separate identity admin console, no backup story, no realm GitOps. Haven is one plane you operate.',
  },
];
