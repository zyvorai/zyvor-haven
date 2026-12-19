// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { Glyph } from '../components/graphics/Glyph';
import { useCallback, useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { ConsoleLayout } from '../components/ConsoleLayout';
import { SkeletonBlock } from '../components/graphics/Art';
import { RealmTabs, type RealmTab } from '../components/RealmTabs';
import { DataTable } from '../components/DataTable';
import { ClientForm } from '../components/ClientForm';
import { UserForm } from '../components/UserForm';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { PasswordDialog } from '../components/PasswordDialog';
import { Modal } from '../components/Modal';
import { CopyButton, IdChip } from '../components/CopyButton';
import { ErrorNotice } from '../components/ErrorNotice';
import { RelTime } from '../components/RelTime';
import { useToast } from '../context/ToastContext';
import { errorMessage } from '../lib/format';
import {
  api,
  type AdminEvent,
  type Client,
  type IdentityProvider,
  type Realm,
  type Role,
  type User,
} from '../api/client';

export function RealmDetailPage() {
  const { realm = '' } = useParams();
  const [search] = useSearchParams();
  const tab = (search.get('tab') as RealmTab) || 'overview';
  const [detail, setDetail] = useState<Realm | null>(null);
  const [clients, setClients] = useState<Client[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [idps, setIdps] = useState<IdentityProvider[]>([]);
  const [events, setEvents] = useState<AdminEvent[]>([]);
  const [err, setErr] = useState('');
  const [showClientForm, setShowClientForm] = useState(false);
  const [showUserForm, setShowUserForm] = useState(false);
  const [secret, setSecret] = useState<{ clientId: string; value: string } | null>(null);
  const [regenClient, setRegenClient] = useState<Client | null>(null);
  const [pwUser, setPwUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const toast = useToast();

  const load = useCallback(async () => {
    setErr('');
    setLoading(true);
    try {
      setDetail(await api.getRealm(realm));
      if (tab === 'clients') setClients(await api.listClients(realm));
      if (tab === 'users') setUsers(await api.listUsers(realm));
      if (tab === 'roles') setRoles(await api.listRoles(realm));
      if (tab === 'idps') setIdps(await api.listIdentityProviders(realm));
      if (tab === 'events') setEvents(await api.listEvents(realm));
    } catch (e) {
      setErr(errorMessage(e, 'Could not load this realm'));
    } finally {
      setLoading(false);
    }
  }, [realm, tab]);

  useEffect(() => {
    load();
  }, [load]);

  const showSecret = async (c: Client) => {
    if (!c.id || c.publicClient) return;
    try {
      const sec = await api.getClientSecret(realm, c.id);
      setSecret({ clientId: c.clientId, value: sec.value });
    } catch (e) {
      toast(errorMessage(e, 'Could not read the client secret'), 'error');
    }
  };

  const doRegen = async () => {
    if (!regenClient?.id) return;
    const sec = await api.regenerateClientSecret(realm, regenClient.id);
    setRegenClient(null);
    setSecret({ clientId: regenClient.clientId, value: sec.value });
    toast(`New secret generated for ${regenClient.clientId}`);
    load();
  };

  return (
    <ConsoleLayout realm={realm}>
        <div className="console-content">
          <div className="console-content-inner">
            <div style={{ marginBottom: 'var(--zy-s4)' }}>
              <Link to="/realms" className="console-eyebrow" style={{ textDecoration: 'none' }}>
                ← Realms
              </Link>
              <h1 className="console-page-title">{realm}</h1>
            </div>
          <RealmTabs active={tab} />
          {err && <ErrorNotice title={`Could not load ${realm}`} message={err} onRetry={() => void load()} />}

          {tab === 'overview' && loading && !detail && !err && <SkeletonBlock card label="Loading realm" rows={3} />}

          {tab === 'overview' && detail && (
            <div className="card" style={{ padding: 20 }}>
              <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', gap: 12, fontSize: 14 }}>
                <dt style={{ color: 'var(--zy-muted)' }}>Display name</dt>
                <dd style={{ margin: 0 }}>{detail.displayName || detail.realm}</dd>
                <dt style={{ color: 'var(--zy-muted)' }}>Enabled</dt>
                <dd style={{ margin: 0, color: detail.enabled ? 'var(--zy-ok)' : 'var(--zy-muted)' }}>
                  {detail.enabled ? 'Yes' : 'No'}
                </dd>
                <dt style={{ color: 'var(--zy-muted)' }}>Realm ID</dt>
                <dd style={{ margin: 0, fontFamily: 'var(--zy-mono)', fontSize: 12 }}>{detail.id ? <IdChip value={detail.id} head={12} what="Realm ID" /> : '—'}</dd>
              </dl>
            </div>
          )}

          {tab === 'clients' && (
            <>
              <div style={{ marginBottom: 16 }}>
                <button type="button" className="btn btn-primary" onClick={() => setShowClientForm(true)}>
                  + Mint client
                </button>
              </div>
              {showClientForm && (
                <div style={{ marginBottom: 20 }}>
                  <ClientForm
                    onCancel={() => setShowClientForm(false)}
                    onSubmit={async (c) => {
                      await api.createClient(realm, c);
                      setShowClientForm(false);
                      toast(`Client ${c.clientId} created`);
                      load();
                    }}
                  />
                </div>
              )}
              <DataTable
                rows={clients.filter((c) => !c.clientId.startsWith('account') && c.clientId !== 'broker')}
                keyField={(c) => c.id ?? c.clientId}
                loading={loading && clients.length === 0 && !err}
                loadingLabel="Loading clients"
                label="Clients"
                empty="No clients in this realm"
                emptyArt="apps"
                emptyBody="Mint a client so an application can sign users in through this realm."
                emptyAction={<button type="button" className="btn btn-primary" onClick={() => setShowClientForm(true)}>+ Mint client</button>}
                columns={[
                  { key: 'clientId', label: 'Client ID', render: (c) => (
                    <span className="id-chip"><span>{c.clientId}</span><CopyButton value={c.clientId} what="Client ID" /></span>
                  ) },
                  { key: 'name', label: 'Name' },
                  {
                    key: 'type',
                    label: 'Type',
                    render: (c) => (c.publicClient ? 'Public' : 'Confidential'),
                  },
                  {
                    key: 'actions',
                    label: '',
                    render: (c) => (
                      <span style={{ display: 'flex', gap: 8 }}>
                        {!c.publicClient && c.id && (
                          <>
                            <button type="button" className="btn btn-ghost" style={{ fontSize: 12 }} aria-label={`Secret value for ${c.clientId}`} onClick={() => void showSecret(c)}>
                              Secret
                            </button>
                            <button type="button" className="btn btn-ghost" style={{ fontSize: 12 }} aria-label={`Rotate secret of ${c.clientId}`} onClick={() => setRegenClient(c)}>
                              Rotate
                            </button>
                          </>
                        )}
                      </span>
                    ),
                  },
                ]}
              />
            </>
          )}

          {tab === 'users' && (
            <>
              <div style={{ marginBottom: 16 }}>
                <button type="button" className="btn btn-primary" onClick={() => setShowUserForm(true)}>
                  + Invite user
                </button>
              </div>
              {showUserForm && (
                <div style={{ marginBottom: 20 }}>
                  <UserForm
                    onCancel={() => setShowUserForm(false)}
                    onSubmit={async (u, pw) => {
                      await api.createUser(realm, u);
                      setShowUserForm(false);
                      toast(`User ${u.username} created`);
                      load();
                      if (pw && u.username) {
                        const list = await api.listUsers(realm, u.username);
                        const created = list.find((x) => x.username === u.username);
                        if (created?.id) await api.resetPassword(realm, created.id, pw, true);
                      }
                    }}
                  />
                </div>
              )}
              <DataTable
                rows={users}
                keyField={(u) => u.id ?? u.username}
                loading={loading && users.length === 0 && !err}
                loadingLabel="Loading users"
                label="Users"
                empty="No users in this realm"
                emptyArt="people"
                emptyBody="Invite the first user, optionally with a temporary password."
                emptyAction={<button type="button" className="btn btn-primary" onClick={() => setShowUserForm(true)}>+ Invite user</button>}
                columns={[
                  { key: 'username', label: 'Username', render: (u) => <span className="entity"><Glyph name="user" size={16} />{u.username}</span> },
                  { key: 'email', label: 'Email' },
                  {
                    key: 'enabled',
                    label: 'Status',
                    render: (u) => (
                      <span style={{ color: u.enabled ? 'var(--zy-ok)' : 'var(--zy-muted)' }}>
                        {u.enabled ? 'Active' : 'Disabled'}
                      </span>
                    ),
                  },
                  {
                    key: 'actions',
                    label: '',
                    render: (u) =>
                      u.id ? (
                        <button
                          type="button"
                          className="btn btn-ghost"
                          style={{ fontSize: 12 }}
                          aria-label={`Set password for ${u.username}`}
                          onClick={() => setPwUser(u)}
                        >
                          Set password
                        </button>
                      ) : null,
                  },
                ]}
              />
            </>
          )}

          {tab === 'roles' && (
            <DataTable
              rows={roles}
              keyField={(r) => r.id ?? r.name}
              loading={loading && roles.length === 0 && !err}
              loadingLabel="Loading roles"
              label="Roles"
              empty="No roles defined"
              emptyArt="key"
              emptyBody="Realm roles appear here once they are created in the identity server."
              columns={[
                { key: 'name', label: 'Role' },
                { key: 'description', label: 'Description' },
              ]}
            />
          )}

          {tab === 'idps' && (
            <DataTable
              rows={idps}
              keyField={(i) => i.alias}
              loading={loading && idps.length === 0 && !err}
              loadingLabel="Loading identity providers"
              label="Identity providers"
              emptyBody="Connect Microsoft Entra ID, Google, GitHub or SAML from the Federation Hub."
              emptyAction={<Link to="/federation" className="btn btn-primary">Open Federation Hub</Link>}
              empty="No identity providers configured"
              emptyArt="hub"
              columns={[
                { key: 'alias', label: 'Alias' },
                { key: 'providerId', label: 'Provider' },
                {
                  key: 'enabled',
                  label: 'Status',
                  render: (i) => (i.enabled ? 'Enabled' : 'Disabled'),
                },
              ]}
            />
          )}

          {tab === 'events' && (
            <DataTable
              rows={events}
              keyField={(e) => `${e.time}-${e.resourcePath ?? ''}`}
              loading={loading && events.length === 0 && !err}
              loadingLabel="Loading events"
              label="Admin events"
              empty="No admin events"
              emptyArt="audit"
              emptyBody="Admin events appear when someone changes this realm and admin-event recording is on."
              columns={[
                {
                  key: 'time',
                  label: 'Time',
                  render: (e) => <RelTime value={e.time} />,
                },
                { key: 'operationType', label: 'Operation' },
                { key: 'resourceType', label: 'Resource' },
                { key: 'resourcePath', label: 'Path' },
              ]}
            />
          )}
          </div>
        </div>

      <Modal open={!!secret} title={`Client secret: ${secret?.clientId ?? ''}`} onClose={() => setSecret(null)} width={480}>
        <p className="modal-body">Copy it now and store it in your secret manager. Anyone with this value can act as the client.</p>
        <code className="secret-value">{secret?.value}</code>
        <div className="modal-actions">
          <button type="button" className="btn btn-ghost" onClick={() => setSecret(null)}>Close</button>
          {secret && <CopyButton value={secret.value} what="Client secret" className="btn btn-primary" />}
        </div>
      </Modal>

      <ConfirmDialog
        open={!!regenClient}
        title="Regenerate client secret"
        message={`Generate a new secret for "${regenClient?.clientId}"? The old secret will stop working immediately.`}
        confirmLabel="Regenerate"
        danger
        onConfirm={doRegen}
        onCancel={() => setRegenClient(null)}
      />

      <PasswordDialog
        open={!!pwUser}
        title={`Set password — ${pwUser?.username ?? ''}`}
        subtitle="Updates this user's credentials in the current realm."
        confirmLabel="Set password"
        temporaryToggle
        onCancel={() => setPwUser(null)}
        onSubmit={async ({ newPassword, temporary }) => {
          if (!pwUser?.id) return;
          await api.resetPassword(realm, pwUser.id, newPassword, temporary);
          setPwUser(null);
          toast(`Password updated for ${pwUser.username}`);
        }}
      />
    </ConsoleLayout>
  );
}
