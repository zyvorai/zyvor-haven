// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useCallback, useEffect, useMemo, useState, type ChangeEvent } from 'react';
import { ConsoleLayout } from '../components/ConsoleLayout';
import { ConsolePageHeader } from '../components/ConsolePageHeader';
import { EmptyState, SkeletonBlock } from '../components/graphics/Art';
import { Donut } from '../components/graphics/Charts';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { ErrorNotice } from '../components/ErrorNotice';
import { useToast } from '../context/ToastContext';
import { errorMessage } from '../lib/format';
import { api, type FederationTemplate, type IdentityProvider, type Realm } from '../api/client';

export function FederationHubPage() {
  const [catalog, setCatalog] = useState<FederationTemplate[]>([]);
  const [realms, setRealms] = useState<Realm[]>([]);
  const [realm, setRealm] = useState('platform');
  const [connections, setConnections] = useState<IdentityProvider[]>([]);
  const [selected, setSelected] = useState<FederationTemplate | null>(null);
  const [alias, setAlias] = useState('');
  const [values, setValues] = useState<Record<string,string>>({});
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [loadErr, setLoadErr] = useState('');
  const [removeTarget, setRemoveTarget] = useState<IdentityProvider | null>(null);
  const [touched, setTouched] = useState(false);
  const toast = useToast();

  const loadConnections = useCallback(async (r: string) => {
    if (!r) return;
    setLoadErr('');
    try { setConnections(await api.listFederationConnections(r)); }
    catch (e) { setLoadErr(errorMessage(e, 'Failed to load federation')); }
  }, []);

  useEffect(() => {
    void Promise.all([api.federationCatalog(), api.listRealms()]).then(([c, rs]) => {
      setCatalog(c); const filtered = rs.filter((r) => r.realm !== 'master'); setRealms(filtered);
      const active = filtered.some((r) => r.realm === realm) ? realm : (filtered[0]?.realm ?? realm); setRealm(active); void loadConnections(active);
    }).catch((e) => setLoadErr(errorMessage(e, 'Failed to load federation'))).finally(() => setLoaded(true));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (realms.length) void loadConnections(realm); }, [realm, realms.length, loadConnections]);

  const connectedAliases = useMemo(() => new Set(connections.map((c) => c.alias)), [connections]);

  const choose = (t: FederationTemplate) => { setTouched(false); setSelected(t); setAlias(t.id); setValues({}); setMessage(''); };
  const missing = selected ? selected.fields.filter((f) => f.required && !(values[f.name] ?? '').trim()).map((f) => f.label) : [];
  const aliasError = alias.trim() ? (/^[A-Za-z0-9_-]+$/.test(alias.trim()) ? (connectedAliases.has(alias.trim()) ? `"${alias.trim()}" is already connected in ${realm}.` : '') : 'Use letters, digits, dashes and underscores.') : 'Alias is required.';
  const connect = async () => {
    setTouched(true);
    if (!selected || missing.length || aliasError) return;
    setBusy('connect'); setMessage('');
    try {
      await api.createFederationConnection({ realm, template: selected.id, alias, displayName: selected.name, values });
      toast(`${selected.name} connected to ${realm}`); setSelected(null); await loadConnections(realm);
    } catch (e) { setMessage(errorMessage(e, 'Connection failed')); }
    finally { setBusy(''); }
  };
  const remove = async (idp: IdentityProvider) => {
    setBusy(idp.alias); setMessage('');
    try { await api.deleteFederationConnection(realm, idp.alias); toast(`${idp.alias} removed from ${realm}`); await loadConnections(realm); }
    catch (e) { setMessage(errorMessage(e, 'Delete failed')); }
    finally { setBusy(''); }
  };

  return (
    <ConsoleLayout>
      <div className="console-content"><div className="console-content-inner">
        <ConsolePageHeader art="hub" eyebrow="Operate" title="Federation Hub" subtitle="Connect enterprise identity providers without dropping operators into raw identity server configuration." actions={<label className="ops-realm-select">Realm<select value={realm} onChange={(e: ChangeEvent<HTMLSelectElement>) => setRealm(e.target.value)}>{realms.map((r) => <option key={r.realm}>{r.realm}</option>)}</select></label>} />

        {!loaded && <section className="ops-provider-grid" aria-busy="true">{[0, 1, 2, 3, 4].map((i) => <SkeletonBlock key={i} card rows={2} label="Loading provider catalog" />)}</section>}
        <section className="ops-provider-grid">
          {catalog.map((t) => <button key={t.id} className={`ops-provider-card${selected?.id === t.id ? ' active' : ''}`} onClick={() => choose(t)}><span className={`ops-provider-mark ops-provider-mark--${(catalog.indexOf(t) % 6) + 1}`} aria-hidden>{t.name.slice(0,2).toUpperCase()}</span><strong>{t.name}</strong><p>{t.description}</p>{connectedAliases.has(t.id) && <span className="ops-pill ok">Connected</span>}</button>)}
        </section>

        {selected && <section className="ops-panel ops-form-panel"><div className="ops-panel-head"><div><div className="ops-kicker">New connection</div><h2>{selected.name}</h2></div><button className="btn btn-ghost" onClick={() => setSelected(null)}>Close</button></div>
          <div className="ops-form-grid"><label>Alias<input value={alias} aria-invalid={touched && !!aliasError} onChange={(e: ChangeEvent<HTMLInputElement>) => setAlias(e.target.value)} />{aliasError && <small className="field-error">{aliasError}</small>}</label>{selected.fields.map((f) => <label key={f.name}>{f.label}{f.required && ' *'}<input type={f.secret ? 'password' : 'text'} autoComplete="off" required={f.required} aria-invalid={touched && !!f.required && !(values[f.name] ?? '').trim()} placeholder={f.placeholder} value={values[f.name] ?? ''} onChange={(e: ChangeEvent<HTMLInputElement>) => setValues((v) => ({...v, [f.name]: e.target.value}))} /></label>)}</div>
          <div className="ops-form-actions"><p>Haven enables trust-email by default and applies secure SAML/OIDC defaults where the provider supports them.</p><button className="btn btn-primary" disabled={busy === 'connect'} onClick={() => void connect()}>{busy === 'connect' ? 'Connecting…' : 'Connect provider'}</button></div>
          {touched && missing.length > 0 && <p className="field-error" role="alert">Fill in: {missing.join(', ')}.</p>}
        </section>}

        {loadErr && <ErrorNotice message={loadErr} onRetry={() => void loadConnections(realm)} />}
        {message && <div className="ops-message" role="alert">{message}</div>}

        <section className="ops-panel"><div className="ops-panel-head"><div><div className="ops-kicker">Live</div><h2>Connected providers</h2></div>{connections.length > 0 && <div className="ops-panel-chart"><Donut size={64} label="Providers by status" center={`${connections.length}`} parts={[{ label: 'enabled', value: connections.filter((c) => c.enabled).length, tone: 'ok' }, { label: 'disabled', value: connections.filter((c) => !c.enabled).length, tone: 'warn' }]} /></div>}</div><div className="ops-table-wrap"><table className="ops-table"><thead><tr><th>Provider</th><th>Type</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{connections.map((idp) => <tr key={idp.alias}><td><strong>{idp.displayName || idp.alias}</strong><small>{idp.alias}</small></td><td>{idp.providerId}</td><td><span className={`ops-pill ${idp.enabled ? 'ok' : 'warn'}`}>{idp.enabled ? 'Enabled' : 'Disabled'}</span></td><td className="ops-row-actions"><button className="btn btn-ghost" disabled={!!busy} onClick={() => setRemoveTarget(idp)} aria-label={`Remove ${idp.alias}`}>{busy === idp.alias ? 'Removing…' : 'Remove'}</button></td></tr>)}{!connections.length && <tr><td colSpan={4}><EmptyState compact art="hub" title="No providers connected" body="Pick a provider above to let people in this realm sign in with their existing work accounts." /></td></tr>}</tbody></table></div></section>
      </div></div>
      <ConfirmDialog
        open={!!removeTarget}
        danger
        title="Remove identity provider"
        typedName={removeTarget?.alias}
        message={<p>Remove <strong>{removeTarget?.displayName || removeTarget?.alias}</strong> from realm <strong>{realm}</strong>? Users who sign in through it will no longer be able to, and their federated links are deleted.</p>}
        confirmLabel="Remove provider"
        onCancel={() => setRemoveTarget(null)}
        onConfirm={async () => { const t = removeTarget; setRemoveTarget(null); if (t) await remove(t); }}
      />
    </ConsoleLayout>
  );
}
