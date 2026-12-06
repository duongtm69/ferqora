import React, { useEffect, useState } from 'react';
import { PageHeader } from '../../components/ui';
import { useAuth } from '../auth/AuthContext';

export const Wave2WorkspacePage: React.FC = () => {
  const { client } = useAuth();
  const [pageKey] = useState('home');
  const [sectionsCount, setSectionsCount] = useState<number>(0);
  const [giftCardsCount, setGiftCardsCount] = useState<number>(0);
  const [bulkJobsCount, setBulkJobsCount] = useState<number>(0);
  const [routingStrategy, setRoutingStrategy] = useState<string>('fewest_splits');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [layout, routing, giftCards, bulkJobs] = await Promise.all([
          client.adminGetThemeLayout(pageKey),
          client.adminGetRoutingPolicy(),
          client.adminListGiftCards(),
          client.adminListBulkJobs(),
        ]);
        if (!active) return;
        setSectionsCount(layout.draft_sections.length);
        setRoutingStrategy(routing.strategy);
        setGiftCardsCount(giftCards.items.length);
        setBulkJobsCount(bulkJobs.items.length);
      } catch (e) {
        if (active) setError(e instanceof Error ? e.message : 'Failed to load Community v1.1 overview');
      }
    })();
    return () => {
      active = false;
    };
  }, [client, pageKey]);

  return (
    <div data-testid="wave2-workspace-page">
      <PageHeader
        title="Community v1.1 Operations"
        subtitle="Visual theme layouts, multi-warehouse routing, gift cards, async bulk jobs & analytics cohorts."
      />
      {error && (
        <div role="alert" className="banner banner-danger" style={{ marginBottom: 16 }}>
          {error}
        </div>
      )}
      <div className="grid-2">
        <section className="card">
          <h2 className="card-title">Visual Theme Layout Editor</h2>
          <p className="text-sm">
            Page <code>{pageKey}</code> draft sections: <strong>{sectionsCount}</strong>
          </p>
        </section>
        <section className="card">
          <h2 className="card-title">Inventory Routing Policy</h2>
          <p className="text-sm">
            Active strategy: <strong>{routingStrategy}</strong>
          </p>
        </section>
        <section className="card">
          <h2 className="card-title">Gift Cards &amp; Store Credit</h2>
          <p className="text-sm">
            Issued gift cards: <strong>{giftCardsCount}</strong>
          </p>
        </section>
        <section className="card">
          <h2 className="card-title">Bulk Import / Export Jobs</h2>
          <p className="text-sm">
            Recent batch jobs: <strong>{bulkJobsCount}</strong>
          </p>
        </section>
      </div>
    </div>
  );
};
