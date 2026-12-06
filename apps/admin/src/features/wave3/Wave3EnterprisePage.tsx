import React, { useEffect, useState } from 'react';
import { PageHeader } from '../../components/ui';
import { useAuth } from '../auth/AuthContext';

export const Wave3EnterprisePage: React.FC = () => {
  const { client } = useAuth();
  const [orgsCount, setOrgsCount] = useState<number>(0);
  const [bundlesCount, setBundlesCount] = useState<number>(0);
  const [siemEventsCount, setSiemEventsCount] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [orgs, bundles, ndjson] = await Promise.all([
          client.adminListB2bOrganizations(),
          client.adminListBundles(),
          client.adminExportSiemAuditNdjson(),
        ]);
        if (!active) return;
        setOrgsCount(orgs.items.length);
        setBundlesCount(bundles.items.length);
        setSiemEventsCount(ndjson.split('\n').filter((l) => l.trim().length > 0).length);
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : 'Failed to load Enterprise v2.0 status');
      }
    })();
    return () => {
      active = false;
    };
  }, [client]);

  return (
    <div data-testid="wave3-enterprise-page">
      <PageHeader
        title="Enterprise v2.0 Workspace"
        subtitle="B2B organizations & quotes, composite bundles, WASM policy hooks, POS channel, SSO/SCIM & statutory e-invoicing."
      />
      {error && (
        <div role="alert" className="banner banner-danger" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      <div className="grid-2">
        <section className="card">
          <h2 className="card-title">B2B Organizations</h2>
          <p className="text-sm">
            Active corporate buyer orgs: <strong>{orgsCount}</strong>
          </p>
        </section>
        <section className="card">
          <h2 className="card-title">Composite Bundles &amp; Kits</h2>
          <p className="text-sm">
            Configured BOM bundles: <strong>{bundlesCount}</strong>
          </p>
        </section>
        <section className="card">
          <h2 className="card-title">SIEM Audit Stream</h2>
          <p className="text-sm">
            Recent scrubbed NDJSON events: <strong>{siemEventsCount}</strong>
          </p>
        </section>
        <section className="card">
          <h2 className="card-title">WASM Hooks, POS &amp; E-Invoicing</h2>
          <p className="text-sm">
            Sandboxed WASM VM (`&lt;= 50ms`), POS offline sync, OIDC/SCIM, VN Decree 70 &amp; EU Peppol UBL 2.1 active.
          </p>
        </section>
      </div>
    </div>
  );
};
