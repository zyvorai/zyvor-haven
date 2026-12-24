// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ConsoleLayout } from '../components/ConsoleLayout';
import { ConsolePageHeader } from '../components/ConsolePageHeader';
import { Art, EmptyState, SkeletonBlock } from '../components/graphics/Art';
import { StatusCard } from '../components/StatusCard';
import { RelTime } from '../components/RelTime';
import { ErrorNotice } from '../components/ErrorNotice';
import { api, type PlaneStatus, type Realm, type SnapshotSummary } from '../api/client';
import { IconBackup, IconDatabase } from '../components/NavIcons';

export function BackupsPage() {
  const [plane, setPlane] = useState<PlaneStatus | null>(null);
  const [realms, setRealms] = useState<Realm[]>([]);
  const [snapshots, setSnapshots] = useState<SnapshotSummary[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [p, rs] = await Promise.all([
          api.planeStatus().catch(() => null),
          api.listRealms(),
        ]);
        if (cancelled) return;
        setPlane(p);
        const usable = rs.filter((r) => r.realm !== 'master');
        setRealms(usable);
        const all: SnapshotSummary[] = [];
        for (const r of usable) {
          try {
            const snaps = await api.listSnapshots(r.realm);
            all.push(...snaps.map((s) => ({ ...s, realm: r.realm })));
          } catch {
            /* per-realm failure is non-fatal */
          }
        }
        if (!cancelled) setSnapshots(all.sort((a, b) => +new Date(b.createdAt) - +new Date(a.createdAt)));
      } catch (e) {
        if (!cancelled) setErr(e instanceof Error ? e.message : 'Failed to load backups');
      } finally {
        if (!cancelled) setLoaded(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const backupCard = plane?.backup;

  return (
    <ConsoleLayout>
      <div className="console-content"><div className="console-content-inner">
        <ConsolePageHeader
          art="clock"
          eyebrow="Recover"
          title="Backups"
          subtitle="Database backups (CloudNativePG) and realm recovery points (Time Machine) in one place."
        />

        {err && <ErrorNotice message={err} />}

        <section className="ops-hero">
          <div className="ops-hero-main">
            <div className="ops-kicker">Plane database backup</div>
            {backupCard ? (
              <>
                <h2>{backupCard.value}</h2>
                <p>{backupCard.meta}</p>
              </>
            ) : (
              <h2>Backup status unavailable</h2>
            )}
            <div className="ops-hero-art"><Art name="database" size={140} /></div>
          </div>
          <div className="ops-actions">
            <p className="ops-note">
              Database backups are owned by CloudNativePG. Configure an ObjectStore and ScheduledBackup (see the production overlay example) then return here for status.
            </p>
            <a className="btn btn-ghost" href="https://github.com/zyvorai/zyvor-haven/tree/main/deploy/overlays/prod/backup" target="_blank" rel="noreferrer">
              Backup example YAML
            </a>
            <Link to="/time-machine" className="btn btn-primary">Open Time Machine</Link>
          </div>
        </section>

        <div className="deck-bento" style={{ marginTop: 24 }}>
          {backupCard && (
            <StatusCard
              label={backupCard.label}
              value={backupCard.value}
              meta={backupCard.meta}
              ok={backupCard.ok}
              icon={<IconBackup size={20} />}
              variant={backupCard.live ? 'live' : 'mock'}
            />
          )}
          <StatusCard
            label="Recovery points"
            value={loaded ? String(snapshots.length) : '…'}
            meta={realms.length ? `across ${realms.length} realm${realms.length === 1 ? '' : 's'}` : 'no realms'}
            ok={snapshots.length > 0}
            icon={<IconDatabase size={20} />}
            variant="live"
          />
        </div>

        <section className="ops-panel" style={{ marginTop: 32 }}>
          <div className="ops-panel-head">
            <div>
              <div className="ops-kicker">Time Machine</div>
              <h3>Recent recovery points</h3>
            </div>
            <Link to="/time-machine" className="btn btn-ghost">Manage</Link>
          </div>
          <div className="ops-list">
            {!loaded && <SkeletonBlock label="Loading recovery points" rows={3} />}
            {loaded && snapshots.length === 0 && (
              <EmptyState
                compact
                art="clock"
                title="No recovery points yet"
                body="Create one from Time Machine before the next production change."
              />
            )}
            {snapshots.slice(0, 12).map((s) => (
              <div key={s.id} className="ops-list-row">
                <span>
                  <strong>{s.realm}</strong>
                  <small><RelTime value={s.createdAt} /> · {s.reason || 'recovery point'}</small>
                </span>
                <span className="ops-meta">{s.clients} apps · {s.users} users</span>
              </div>
            ))}
          </div>
        </section>
      </div></div>
    </ConsoleLayout>
  );
}
