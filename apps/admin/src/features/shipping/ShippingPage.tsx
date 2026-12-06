import React, { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { parseMoneyToMinor } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

interface ShippingZoneRow {
  readonly id: string;
  readonly name: string;
  readonly country_codes?: readonly string[];
  readonly region_codes?: readonly string[];
  readonly postal_prefixes?: readonly string[];
  readonly priority?: number;
  readonly active: boolean;
  readonly method_count?: number;
}

interface ShippingZoneWrapper {
  readonly zone?: ShippingZoneRow;
  readonly methods?: readonly unknown[];
}

function unwrapZone(raw: ShippingZoneWrapper | ShippingZoneRow): ShippingZoneRow {
  if ('zone' in raw && raw.zone) {
    return { ...raw.zone, method_count: raw.methods?.length ?? 0 };
  }
  return raw as ShippingZoneRow;
}

export const ShippingPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const currency = user?.store_currency ?? 'USD';

  const [zones, setZones] = useState<readonly ShippingZoneRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [zoneOpen, setZoneOpen] = useState(false);
  const [zoneName, setZoneName] = useState('');
  const [countryCodes, setCountryCodes] = useState('US');
  const [postalPrefixes, setPostalPrefixes] = useState('');

  const [methodOpen, setMethodOpen] = useState(false);
  const [methodZoneId, setMethodZoneId] = useState('');
  const [methodCode, setMethodCode] = useState('standard');
  const [methodName, setMethodName] = useState('Standard Ground');
  const [rateType, setRateType] = useState('flat');
  const [rateAmount, setRateAmount] = useState('9.99');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListShippingZones();
      const rawList = (res.items as (ShippingZoneWrapper | ShippingZoneRow)[] | undefined) ?? [];
      const list = rawList.map(unwrapZone);
      setZones(list);
      if (list[0]) setMethodZoneId((prev) => prev || list[0].id);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreateZone = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await client.adminCreateShippingZone(createIdempotencyKey('sz'), {
        name: zoneName.trim(),
        country_codes: countryCodes
          .split(',')
          .map((c) => c.trim().toUpperCase())
          .filter(Boolean),
        postal_prefixes: postalPrefixes
          .split(',')
          .map((p) => p.trim())
          .filter(Boolean),
        priority: 10,
        active: true,
      });
      setZoneOpen(false);
      setZoneName('');
      pushToast('Shipping zone created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onCreateMethodAndRate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!methodZoneId) return;
    setError(null);
    try {
      const minor =
        rateType === 'free' ? 0 : parseMoneyToMinor(rateAmount, currency);
      if (minor === null) throw new Error('Invalid shipping rate amount');

      const method = await client.adminCreateShippingMethod(createIdempotencyKey('sm'), {
        zone_id: methodZoneId,
        code: methodCode.trim().toLowerCase(),
        name: methodName.trim(),
        priority: 10,
        active: true,
      });
      const methodId = String(method.id);
      await client.adminCreateShippingRate(createIdempotencyKey('sr'), {
        method_id: methodId,
        currency,
        rate_type: rateType,
        amount_minor: minor,
        priority: 10,
        active: true,
      });
      setMethodOpen(false);
      pushToast('Shipping method and rate configured.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Shipping Zones & Rates"
        subtitle="Configure geographic shipping zones, methods, flat/tiered/free rates, and priority matching."
        actions={
          <div className="row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setMethodOpen(true)}
              disabled={zones.length === 0}
            >
              <Plus size={14} aria-hidden="true" />
              Add Method &amp; Rate
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setZoneOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New Shipping Zone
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
            rows={zones}
            rowKey={(z) => z.id}
            emptyTitle="No shipping zones configured"
            emptyDescription="Checkout blocks physical orders to unconfigured destinations (zero silent free-shipping fallback). Create a shipping zone first."
            columns={[
              { key: 'name', header: 'Zone Name', render: (z) => <strong>{z.name}</strong> },
              {
                key: 'countries',
                header: 'Countries',
                render: (z) => (
                  <div className="row">
                    {(z.country_codes ?? []).map((c) => (
                      <Badge key={c} variant="neutral">
                        {c}
                      </Badge>
                    ))}
                  </div>
                ),
              },
              {
                key: 'prio',
                header: 'Priority',
                render: (z) => <span className="num">{z.priority ?? 0}</span>,
              },
              {
                key: 'status',
                header: 'Status',
                render: (z) => <StatusBadge status={z.active ? 'active' : 'disabled'} />,
              },
            ]}
          />
        )}
      </div>

      <Modal open={zoneOpen} title="Create Shipping Zone" onClose={() => setZoneOpen(false)}>
        <form className="stack-md" onSubmit={onCreateZone}>
          <div className="field">
            <label className="field-label" htmlFor="sz-name">
              Zone Name
            </label>
            <input
              id="sz-name"
              className="input"
              value={zoneName}
              onChange={(e) => setZoneName(e.target.value)}
              placeholder="Domestic United States"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="sz-cc">
              Country Codes (comma-separated ISO-2)
            </label>
            <input
              id="sz-cc"
              className="input mono"
              value={countryCodes}
              onChange={(e) => setCountryCodes(e.target.value)}
              placeholder="US, CA"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="sz-postal">
              Postal Prefixes (optional)
            </label>
            <input
              id="sz-postal"
              className="input mono"
              value={postalPrefixes}
              onChange={(e) => setPostalPrefixes(e.target.value)}
              placeholder="100, 941"
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setZoneOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Create Zone
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={methodOpen} title="Add Shipping Method & Rate" onClose={() => setMethodOpen(false)}>
        <form className="stack-md" onSubmit={onCreateMethodAndRate}>
          <div className="field">
            <label className="field-label" htmlFor="sm-zone">
              Shipping Zone
            </label>
            <select
              id="sm-zone"
              className="select"
              value={methodZoneId}
              onChange={(e) => setMethodZoneId(e.target.value)}
              required
            >
              {zones.map((z) => (
                <option key={z.id} value={z.id}>
                  {z.name}
                </option>
              ))}
            </select>
          </div>
          <div className="grid-2">
            <div className="field">
              <label className="field-label" htmlFor="sm-name">
                Method Name
              </label>
              <input
                id="sm-name"
                className="input"
                value={methodName}
                onChange={(e) => setMethodName(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="sm-code">
                Method Code
              </label>
              <input
                id="sm-code"
                className="input mono"
                value={methodCode}
                onChange={(e) => setMethodCode(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="sr-type">
                Rate Type
              </label>
              <select
                id="sr-type"
                className="select"
                value={rateType}
                onChange={(e) => setRateType(e.target.value)}
              >
                <option value="flat">Flat Rate</option>
                <option value="free">Free Shipping</option>
                <option value="price_tiered">Subtotal-Tiered</option>
                <option value="weight_tiered">Weight-Tiered</option>
              </select>
            </div>
            {rateType !== 'free' && (
              <div className="field">
                <label className="field-label" htmlFor="sr-amt">
                  Amount ({currency})
                </label>
                <input
                  id="sr-amt"
                  className="input mono"
                  value={rateAmount}
                  onChange={(e) => setRateAmount(e.target.value)}
                  required
                />
              </div>
            )}
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setMethodOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Save Method &amp; Rate
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
