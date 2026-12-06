import React, { useCallback, useEffect, useState } from 'react';
import { PackageCheck, Plus, RefreshCw, Truck } from 'lucide-react';
import type { Order } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime } from '../../lib/money';
import {
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

interface FulfillmentOrderRow {
  readonly id: string;
  readonly order_id: string;
  readonly location_id?: string | null;
  readonly status: string;
  readonly version?: number;
  readonly created_at: string;
}

export const FulfillmentPage: React.FC = () => {
  const { client } = useAuth();
  const { pushToast } = useToast();
  const [items, setItems] = useState<readonly FulfillmentOrderRow[]>([]);
  const [orders, setOrders] = useState<readonly Order[]>([]);
  const [locations, setLocations] = useState<readonly { id: string; code: string; name: string }[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [orderId, setOrderId] = useState('');
  const [locationId, setLocationId] = useState('');

  const [shipForId, setShipForId] = useState<string | null>(null);
  const [carrier, setCarrier] = useState('UPS');
  const [trackingNumber, setTrackingNumber] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [fRes, oRes, lRes] = await Promise.all([
        client.adminListFulfillments(),
        client.adminListOrders({ limit: 50 }),
        client.adminListInventoryLocations(),
      ]);
      setItems((fRes.items as FulfillmentOrderRow[] | undefined) ?? []);
      setOrders(oRes.items);
      const locs = (lRes.items as { id: string; code: string; name: string }[] | undefined) ?? [];
      setLocations(locs);
      if (locs[0]) setLocationId((prev) => prev || locs[0].id);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreateFulfillment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orderId || !locationId) return;
    setError(null);
    try {
      const detail = await client.adminGetOrder(orderId);
      const lines = (detail.lines ?? []).map((l) => ({
        order_line_id: l.id,
        quantity: l.quantity,
      }));
      await client.adminCreateFulfillmentOrder(
        {
          order_id: orderId,
          location_id: locationId,
          lines,
        },
        createIdempotencyKey('ful')
      );
      setCreateOpen(false);
      pushToast('Fulfillment order created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onCreateShipment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shipForId) return;
    setError(null);
    try {
      await client.adminCreateShipment(
        shipForId,
        {
          carrier: carrier.trim(),
          tracking_number: trackingNumber.trim(),
          lines: [],
        },
        createIdempotencyKey('shp')
      );
      setShipForId(null);
      setTrackingNumber('');
      pushToast('Shipment recorded and inventory deducted idempotently.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Fulfillment & Shipments"
        subtitle="Pick, pack, allocate locations, and dispatch shipments with idempotent inventory deduction."
        actions={
          <div className="row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              Create Fulfillment
            </button>
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(f) => f.id}
            emptyTitle="No fulfillment orders"
            emptyDescription="Create a fulfillment order from any paid, unfulfilled order."
            columns={[
              { key: 'id', header: 'Fulfillment', render: (f) => <span className="mono">{f.id.slice(0, 8)}</span> },
              { key: 'order', header: 'Order ID', render: (f) => <span className="mono">{f.order_id.slice(0, 8)}</span> },
              { key: 'status', header: 'Status', render: (f) => <StatusBadge status={f.status} /> },
              { key: 'at', header: 'Created', render: (f) => <span className="num">{formatDateTime(f.created_at)}</span> },
              {
                key: 'act',
                header: 'Actions',
                align: 'right',
                render: (f) => (
                  <div className="row" style={{ justifyContent: 'flex-end' }}>
                    {f.status === 'pending' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={async () => {
                          try {
                            await client.adminUpdateFulfillmentOrder(f.id, {
                              status: 'packed',
                              expected_version: f.version ?? 1,
                            });
                            pushToast('Fulfillment marked packed.', 'success');
                            await load();
                          } catch (err) {
                            setError(extractApiError(err));
                          }
                        }}
                      >
                        <PackageCheck size={14} aria-hidden="true" />
                        Mark Packed
                      </button>
                    )}
                    {f.status !== 'cancelled' && f.status !== 'delivered' && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => setShipForId(f.id)}
                      >
                        <Truck size={14} aria-hidden="true" />
                        Record Shipment
                      </button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={createOpen} title="Create Fulfillment Order" onClose={() => setCreateOpen(false)}>
        <form className="stack-md" onSubmit={onCreateFulfillment}>
          <div className="field">
            <label className="field-label" htmlFor="ful-order">
              Order
            </label>
            <select
              id="ful-order"
              className="select"
              value={orderId}
              onChange={(e) => setOrderId(e.target.value)}
              required
            >
              <option value="">Select order...</option>
              {orders.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.order_number} ({o.payment_status} / {o.fulfillment_status})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="ful-loc">
              Fulfillment Location
            </label>
            <select
              id="ful-loc"
              className="select"
              value={locationId}
              onChange={(e) => setLocationId(e.target.value)}
              required
            >
              {locations.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name} ({l.code})
                </option>
              ))}
            </select>
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!orderId || !locationId}>
              Create Fulfillment
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={Boolean(shipForId)} title="Record Shipment" onClose={() => setShipForId(null)}>
        <form className="stack-md" onSubmit={onCreateShipment}>
          <div className="field">
            <label className="field-label" htmlFor="shp-carrier">
              Carrier
            </label>
            <input
              id="shp-carrier"
              className="input"
              value={carrier}
              onChange={(e) => setCarrier(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="shp-track">
              Tracking Number
            </label>
            <input
              id="shp-track"
              className="input mono"
              value={trackingNumber}
              onChange={(e) => setTrackingNumber(e.target.value)}
              placeholder="1Z999AA10123456784"
              required
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setShipForId(null)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Dispatch Shipment
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
