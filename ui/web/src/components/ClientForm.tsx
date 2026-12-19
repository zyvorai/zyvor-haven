// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useState } from 'react';
import type { Client } from '../api/client';
import { errorMessage, LOGO_TYPES, validateClientId, validateLogoFile, validateRedirectUris } from '../lib/format';

interface ClientFormProps {
  initial?: Partial<Client>;
  onSubmit: (client: Client) => Promise<void>;
  onCancel: () => void;
}

export function ClientForm({ initial, onSubmit, onCancel }: ClientFormProps) {
  const [clientId, setClientId] = useState(initial?.clientId ?? '');
  const [name, setName] = useState(initial?.name ?? '');
  const [publicClient, setPublicClient] = useState(initial?.publicClient ?? true);
  const [redirectUris, setRedirectUris] = useState(
    (initial?.redirectUris ?? ['http://localhost/*']).join('\n'),
  );
  const [logo, setLogo] = useState<string | undefined>(undefined); // data URI chosen in this form
  const [logoErr, setLogoErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const idError = validateClientId(clientId);
  const uriProblems = validateRedirectUris(redirectUris);

  const pickLogo = (file: File | undefined) => {
    setLogoErr('');
    if (!file) return;
    const problem = validateLogoFile(file);
    if (problem) {
      setLogoErr(problem);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setLogo(typeof reader.result === 'string' ? reader.result : undefined);
    reader.onerror = () => setLogoErr('Could not read the file.');
    reader.readAsDataURL(file);
  };

  const initialLetter = (name || clientId).trim().charAt(0).toUpperCase() || '•';

  const handle = async () => {
    if (!clientId.trim() || idError || uriProblems.length || busy) return;
    setBusy(true);
    setErr('');
    try {
      await onSubmit({
        clientId: clientId.trim(),
        name: name || clientId.trim(),
        enabled: true,
        publicClient,
        protocol: 'openid-connect',
        standardFlowEnabled: true,
        directAccessGrantsEnabled: false,
        redirectUris: redirectUris.split('\n').map((s) => s.trim()).filter(Boolean),
        webOrigins: publicClient ? ['+'] : [],
        ...(logo ? { logo } : {}),
      });
    } catch (e) {
      setErr(errorMessage(e, 'Could not save the client.'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ padding: 20, maxWidth: 480 }}>
      <h3 style={{ margin: '0 0 16px' }}>{initial ? 'Edit client' : 'Mint OIDC client'}</h3>
      <div className="wizard-field">
        <label htmlFor="cid">Client ID</label>
        <input id="cid" value={clientId} onChange={(e) => setClientId(e.target.value)} disabled={!!initial?.clientId} aria-invalid={!!idError} aria-describedby="cid-msg" autoFocus />
        <p id="cid-msg" className={idError ? 'field-error' : 'field-hint'}>{idError || 'Unique within the realm; applications send it as client_id.'}</p>
      </div>
      <div className="wizard-field">
        <label htmlFor="cname">Name</label>
        <input id="cname" value={name} onChange={(e) => setName(e.target.value)} />
      </div>
      <div className="wizard-field">
        <label htmlFor="clogo">Logo (optional)</label>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          {logo ? (
            <img src={logo} alt="Preview of the logo" width={72} height={72} style={{ objectFit: 'contain', borderRadius: 18 }} />
          ) : (
            <span
              aria-label="Preview of the generated initial tile, shown when there is no logo"
              style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', width: 72, height: 72, borderRadius: 20, color: '#fff', fontSize: 32, fontWeight: 600, background: 'linear-gradient(135deg,#2997ff,#0071e3 60%,#0058c8)' }}
            >
              {initialLetter}
            </span>
          )}
          <div>
            <input id="clogo" type="file" accept={LOGO_TYPES.join(',')} onChange={(e) => pickLogo(e.target.files?.[0])} aria-describedby="clogo-msg" />
            {logo && <button type="button" className="btn btn-ghost" onClick={() => { setLogo(undefined); setLogoErr(''); }}>Remove</button>}
          </div>
        </div>
        <p id="clogo-msg" className={logoErr ? 'field-error' : 'field-hint'}>
          {logoErr || 'Shown on the sign-in, consent and sign-out pages instead of the initial tile. PNG, JPEG, WebP or SVG, up to 64 KB; Haven stores it and serves it itself.'}
        </p>
      </div>
      <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, fontSize: 14 }}>
        <input type="checkbox" checked={publicClient} onChange={(e) => setPublicClient(e.target.checked)} />
        Public client (browser / SPA)
      </label>
      <div className="wizard-field">
        <label htmlFor="uris">Redirect URIs (one per line)</label>
        <textarea
          id="uris"
          rows={3}
          value={redirectUris}
          onChange={(e) => setRedirectUris(e.target.value)}
          style={{ width: '100%', fontFamily: 'var(--zy-mono)', fontSize: 13 }}
          aria-invalid={uriProblems.length > 0}
          aria-describedby="uris-msg"
        />
        <div id="uris-msg">
          {uriProblems.length > 0
            ? uriProblems.map((p) => <p key={p} className="field-error">{p}</p>)
            : <p className="field-hint">Where the identity server may send users back after sign-in.</p>}
        </div>
      </div>
      {err && <p className="modal-error" role="alert">{err}</p>}
      <div style={{ display: 'flex', gap: 12, marginTop: 8 }}>
        <button type="button" className="btn btn-ghost" onClick={onCancel}>Cancel</button>
        <button type="button" className="btn btn-primary" disabled={busy || !clientId.trim() || !!idError || uriProblems.length > 0} onClick={handle}>
          {busy ? 'Saving…' : 'Save'}
        </button>
      </div>
    </div>
  );
}
