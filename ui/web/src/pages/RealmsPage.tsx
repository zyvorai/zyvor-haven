// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { Glyph } from '../components/graphics/Glyph';
import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ConsoleLayout } from '../components/ConsoleLayout';
import { ConsolePageHeader } from '../components/ConsolePageHeader';
import { Art, SkeletonBlock } from '../components/graphics/Art';
import { DataTable } from '../components/DataTable';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Modal } from '../components/Modal';
import { useToast } from '../context/ToastContext';
import { errorMessage, validateRealmName } from '../lib/format';
import { api, type Realm } from '../api/client';

export function RealmsPage() {
  const nav = useNavigate();
  const [realms, setRealms] = useState<Realm[]>([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [newRealm, setNewRealm] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<Realm | null>(null);
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState('');
  const toast = useToast();
  const nameError = validateRealmName(newRealm, realms.map((r) => r.realm));

  const load = () => {
    setLoading(true);
    setErr('');
    api
      .listRealms()
      .then((r) => setRealms(r.filter((x) => x.realm !== 'master')))
      .catch((e) => setErr(errorMessage(e, 'Could not load realms')))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const openCreate = () => {
    setNewRealm('');
    setCreateErr('');
    setShowCreate(true);
  };

  const create = async (e: FormEvent) => {
    e.preventDefault();
    const name = newRealm.trim();
    if (!name || nameError || creating) return;
    setCreating(true);
    setCreateErr('');
    try {
      await api.createRealm({ realm: name, displayName: name, enabled: true });
      setShowCreate(false);
      setNewRealm('');
      toast(`Realm ${name} created`);
      nav(`/realms/${encodeURIComponent(name)}`);
    } catch (e) {
      setCreateErr(errorMessage(e, 'Could not create the realm.'));
    } finally {
      setCreating(false);
    }
  };

  const remove = async () => {
    if (!deleteTarget) return;
    await api.deleteRealm(deleteTarget.realm);
    toast(`Realm ${deleteTarget.realm} deleted`);
    setDeleteTarget(null);
    load();
  };

  return (
    <ConsoleLayout>
        <div className="console-content">
          <div className="console-content-inner">
            <ConsolePageHeader
              art="realm"
              eyebrow="Identity"
              title="Realm Studio"
              subtitle="Create and manage realms as tenant boundaries."
              actions={
                <button type="button" className="btn btn-primary" onClick={openCreate}>
                  + Create realm
                </button>
              }
            />
          {err && (
            <div className="settings-offline-hint settings-offline-hint--art" role="alert">
              <Art name="offline" size={110} />
              <div>
              <strong>Identity server unreachable</strong>
              <p>{err}</p>
              <Link to="/settings?focus=identity-server" className="btn btn-primary">
                Configure in Settings
              </Link>{' '}
              <button type="button" className="btn btn-ghost" onClick={load}>Try again</button>
              </div>
            </div>
          )}
          {loading ? (
            <SkeletonBlock card label="Loading realms…" rows={3} />
          ) : err ? null : (
            <DataTable
              rows={realms}
              empty="No realms yet"
              emptyBody="A realm is a tenant boundary: its own users, clients and roles. Create your first realm to start issuing sign-ins."
              emptyAction={<button type="button" className="btn btn-primary" onClick={openCreate}>+ Create realm</button>}
              label="Realms"
              emptyArt="realm"
              keyField={(r) => r.realm}
              onRowClick={(r) => nav(`/realms/${encodeURIComponent(r.realm)}`)}
              columns={[
                { key: 'realm', label: 'Realm', render: (r) => (
                  <Link to={`/realms/${encodeURIComponent(r.realm)}`} className="entity" style={{ color: 'var(--zy-500)' }}>
                    <Glyph name="realm" size={16} />
                    {r.realm}
                  </Link>
                )},
                { key: 'displayName', label: 'Display name' },
                {
                  key: 'enabled',
                  label: 'Status',
                  render: (r) => (
                    <span style={{ color: r.enabled ? 'var(--zy-ok)' : 'var(--zy-muted)' }}>
                      {r.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  ),
                },
                {
                  key: 'actions',
                  label: '',
                  render: (r) => (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ fontSize: 12, padding: '4px 8px' }}
                      aria-label={`Delete realm ${r.realm}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setDeleteTarget(r);
                      }}
                    >
                      Delete
                    </button>
                  ),
                },
              ]}
            />
          )}
          </div>
        </div>

      <Modal open={showCreate} title="Create realm" onClose={() => setShowCreate(false)} busy={creating} width={400}>
        <form onSubmit={create} noValidate>
          <div className="wizard-field">
            <label htmlFor="nr">Realm name</label>
            <input
              id="nr"
              data-autofocus
              value={newRealm}
              onChange={(e) => setNewRealm(e.target.value)}
              placeholder="platform"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              aria-invalid={!!nameError}
              aria-describedby="nr-help"
              className={nameError ? 'field-invalid' : undefined}
            />
            <p id="nr-help" className={nameError ? 'field-error' : 'field-hint'}>
              {nameError || 'Lowercase letters, digits, dashes and underscores. It appears in sign-in URLs and cannot be renamed later.'}
            </p>
          </div>
          {createErr && <p className="modal-error" role="alert">{createErr}</p>}
          <div className="modal-actions">
            <button type="button" className="btn btn-ghost" onClick={() => setShowCreate(false)} disabled={creating}>Cancel</button>
            <button type="submit" className="btn btn-primary" disabled={!newRealm.trim() || !!nameError || creating}>
              {creating ? 'Creating…' : 'Create realm'}
            </button>
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={!!deleteTarget}
        title="Delete realm"
        message={<p>Permanently delete realm <strong>{deleteTarget?.realm}</strong>? Every user, client, role and session in it is removed. This cannot be undone. Take a Time Machine recovery point first if you may need it back.</p>}
        confirmLabel="Delete realm"
        typedName={deleteTarget?.realm}
        danger
        onConfirm={remove}
        onCancel={() => setDeleteTarget(null)}
      />
    </ConsoleLayout>
  );
}
