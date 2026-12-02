// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useCallback, useEffect, useMemo, useState } from 'react';
import { ConsoleLayout } from '../components/ConsoleLayout';
import { ConsolePageHeader } from '../components/ConsolePageHeader';
import { EmptyState, SkeletonBlock } from '../components/graphics/Art';
import { BarList, Donut } from '../components/graphics/Charts';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { CopyButton } from '../components/CopyButton';
import { ErrorNotice } from '../components/ErrorNotice';
import { RelTime } from '../components/RelTime';
import { useToast } from '../context/ToastContext';
import { errorMessage } from '../lib/format';
import { api, type CredentialInventoryItem } from '../api/client';

export function CredentialCenterPage() {
  const [items, setItems] = useState<CredentialInventoryItem[]>([]);
  const [rotationDays, setRotationDays] = useState(90);
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState('');
  const [loadErr, setLoadErr] = useState('');
  const [confirm, setConfirm] = useState<{ kind: 'rotate' | 'retire'; item: CredentialInventoryItem } | null>(null);
  const toast = useToast();
  const [loaded, setLoaded] = useState(false);
  const [secret, setSecret] = useState<{ clientId: string; value: string; overlap: boolean; note: string } | null>(null);

  const load = useCallback(async () => {
    setLoadErr('');
    try { const r = await api.listCredentials(); setItems(r.items); setRotationDays(r.rotationDays); }
    catch (e) { setLoadErr(errorMessage(e, 'Failed to load credentials')); }
    finally { setLoaded(true); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const due = useMemo(() => items.filter((i) => i.rotationDue).length, [items]);
  const overlap = useMemo(() => items.filter((i) => i.overlapAvailable).length, [items]);
  const aged = useMemo(() => items.filter((i) => i.ageDays != null), [items]);
  const ready = Math.max(0, items.length - due - overlap);

  const rotate = async (item: CredentialInventoryItem) => {
    setBusy(item.clientUuid); setSecret(null); setMessage('');
    try {
      const r = await api.rotateCredential(item.realm, item.clientUuid);
      setSecret({ clientId: item.clientId, value: r.secret, overlap: r.overlapAvailable, note: r.note });
      toast(`Secret rotated for ${item.clientId}`);
      await load();
    } catch (e) { setMessage(errorMessage(e, 'Rotation failed')); }
    finally { setBusy(''); }
  };

  const retire = async (item: CredentialInventoryItem) => {
    setBusy(`retire:${item.clientUuid}`); setMessage('');
    try { await api.retireCredential(item.realm, item.clientUuid); toast(`Previous secret retired for ${item.clientId}`); await load(); }
    catch (e) { setMessage(errorMessage(e, 'Retire failed')); }
    finally { setBusy(''); }
  };

  return (
    <ConsoleLayout>
      <div className="console-content"><div className="console-content-inner">
        <ConsolePageHeader art="key" eyebrow="Secure" title="Credential Center" subtitle="Rotate confidential OIDC client secrets, track age, and use the identity server's overlap window when available." />

        <div className="ops-stat-grid">
          <div className="ops-stat"><span>Confidential clients</span><strong>{items.length}</strong></div>
          <div className="ops-stat"><span>Rotation policy</span><strong>{rotationDays}d</strong></div>
          <div className="ops-stat"><span>Due</span><strong>{due}</strong></div>
          <div className="ops-stat"><span>Overlap active</span><strong>{overlap}</strong></div>
        </div>

        {items.length > 0 && (
          <section className="ops-panel ops-chart-panel">
            <div className="ops-panel-head"><div><div className="ops-kicker">Rotation health</div><h2>Secret age against policy</h2></div></div>
            <div className="ops-chart-row">
              <Donut
                label="Credential states"
                center={`${items.length}`}
                parts={[
                  { label: 'due', value: due, tone: 'err' },
                  { label: 'overlap', value: overlap, tone: 'warn' },
                  { label: 'ready', value: ready, tone: 'ok' },
                ]}
              />
              <ul className="chart-legend" aria-hidden>
                <li><i style={{ background: 'var(--zy-chart-4)' }} />Due {due}</li>
                <li><i style={{ background: 'var(--zy-chart-3)' }} />Overlap {overlap}</li>
                <li><i style={{ background: 'var(--zy-chart-2)' }} />Ready {ready}</li>
              </ul>
              <div className="ops-chart-main">
                {aged.length > 0 ? (
                  <BarList
                    label="Secret age in days"
                    unit="d"
                    max={Math.max(rotationDays * 1.25, ...aged.map((i) => i.ageDays ?? 0))}
                    marker={{ at: rotationDays, text: `${rotationDays}d policy` }}
                    data={aged.map((i) => ({ label: i.clientId, value: i.ageDays ?? 0, tone: i.rotationDue ? 'err' : i.overlapAvailable ? 'warn' : 'ok' }))}
                  />
                ) : (
                  <p className="ops-note">No rotation history is tracked yet.</p>
                )}
              </div>
            </div>
          </section>
        )}

        {secret && <section className="ops-secret" role="status"><div><div className="ops-kicker">Copy once</div><h2>{secret.clientId}</h2><p>{secret.note}</p></div><div className="ops-secret-value"><code>{secret.value}</code><CopyButton value={secret.value} what="Secret" className="btn btn-ghost" /></div></section>}
        {loadErr && <ErrorNotice message={loadErr} onRetry={() => void load()} />}
        {message && <div className="ops-message" role="alert">{message}</div>}

        <section className="ops-panel">
          <div className="ops-panel-head"><div><div className="ops-kicker">Inventory</div><h2>Client credentials</h2></div><button className="btn btn-ghost" onClick={() => void load()}>Refresh</button></div>
          <div className="ops-table-wrap"><table className="ops-table"><thead><tr><th>Client</th><th>Realm</th><th>Age</th><th>State</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>
            {!loaded && <tr><td colSpan={5}><SkeletonBlock label="Loading credentials" rows={2} /></td></tr>}
            {items.map((item) => <tr key={`${item.realm}:${item.clientUuid}`}><td><strong>{item.clientId}</strong>{item.serviceAccount && <small>service account</small>}</td><td>{item.realm}</td><td>{item.ageDays == null ? 'Untracked' : <span title={item.lastRotatedAt ? `Rotated ${item.lastRotatedAt}` : undefined}>{item.ageDays}d{item.lastRotatedAt && <small><RelTime value={item.lastRotatedAt} /></small>}</span>}</td><td>{item.overlapAvailable ? <span className="ops-pill warn">Overlap</span> : item.rotationDue ? <span className="ops-pill warn">Due</span> : <span className="ops-pill ok">Ready</span>}</td><td className="ops-row-actions"><button className="btn btn-primary" disabled={!!busy} onClick={() => setConfirm({ kind: 'rotate', item })} aria-label={`Rotate secret for ${item.clientId}`}>{busy === item.clientUuid ? 'Rotating…' : 'Rotate'}</button>{item.overlapAvailable && <button className="btn btn-ghost" disabled={!!busy} onClick={() => setConfirm({ kind: 'retire', item })} aria-label={`Retire previous secret for ${item.clientId}`}>{busy === `retire:${item.clientUuid}` ? 'Retiring…' : 'Retire previous'}</button>}</td></tr>)}
            {loaded && !items.length && <tr><td colSpan={5}><EmptyState compact art="key" title="No confidential clients" body="No confidential clients were found." /></td></tr>}
          </tbody></table></div>
        </section>
      </div></div>
      <ConfirmDialog
        open={!!confirm}
        danger
        title={confirm?.kind === 'rotate' ? 'Rotate client secret' : 'Retire previous secret'}
        message={confirm?.kind === 'rotate'
          ? <p>Generate a new secret for <strong>{confirm.item.clientId}</strong> in <strong>{confirm.item.realm}</strong>. Applications still using the current secret will fail to authenticate unless the identity server keeps it valid during the overlap window. The new secret is shown once.</p>
          : <p>Stop accepting the previous secret for <strong>{confirm?.item.clientId}</strong>. Any application still using it will be rejected immediately.</p>}
        confirmLabel={confirm?.kind === 'rotate' ? 'Rotate secret' : 'Retire previous secret'}
        onCancel={() => setConfirm(null)}
        onConfirm={async () => {
          if (!confirm) return;
          const c = confirm;
          setConfirm(null);
          if (c.kind === 'rotate') await rotate(c.item); else await retire(c.item);
        }}
      />
    </ConsoleLayout>
  );
}
