import React, { useCallback, useEffect, useState } from 'react';
import { Plus } from 'lucide-react';
import type { AdminCategoryItem } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { hasPermission } from '../../lib/permissions';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
} from '../../components/ui';

export const CategoriesPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const [items, setItems] = useState<readonly AdminCategoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);
  const [modalOpen, setModalOpen] = useState(false);

  const [name, setName] = useState('');
  const [handle, setHandle] = useState('');
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);

  const canWrite = hasPermission(user?.permissions, 'catalog.write');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListCategories({ limit: 100 });
      setItems(res.items);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const created = await client.adminCreateCategory({
        name: name.trim(),
        handle: handle.trim().toLowerCase(),
        description: description.trim() || null,
      });
      setModalOpen(false);
      setName('');
      setHandle('');
      setDescription('');
      pushToast(`Category "${created.name}" created.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Categories"
        subtitle="Organize products into storefront collections and taxonomy trees."
        actions={
          canWrite ? (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setModalOpen(true)}
            >
              <Plus size={14} aria-hidden="true" />
              New Category
            </button>
          ) : null
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(c) => c.id}
            emptyTitle="No categories created"
            emptyDescription="Create product categories to organize your catalog and storefront navigation."
            columns={[
              { key: 'name', header: 'Name', render: (c) => <strong>{c.name}</strong> },
              { key: 'handle', header: 'Handle', render: (c) => <span className="mono">/{c.handle}</span> },
              { key: 'desc', header: 'Description', render: (c) => c.description ?? '—' },
              {
                key: 'active',
                header: 'Status',
                render: (c) => (
                  <Badge variant={c.active ? 'success' : 'neutral'}>
                    {c.active ? 'Active' : 'Inactive'}
                  </Badge>
                ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={modalOpen} title="Create Category" onClose={() => setModalOpen(false)}>
        <form className="stack-md" onSubmit={onCreate}>
          <div className="field">
            <label className="field-label" htmlFor="cat-name">
              Category Name
            </label>
            <input
              id="cat-name"
              className="input"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                if (!handle) {
                  setHandle(
                    e.target.value
                      .toLowerCase()
                      .replace(/[^a-z0-9]+/g, '-')
                      .replace(/^-|-$/g, '')
                  );
                }
              }}
              placeholder="Outerwear"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="cat-handle">
              Handle
            </label>
            <input
              id="cat-handle"
              className="input mono"
              value={handle}
              onChange={(e) => setHandle(e.target.value)}
              placeholder="outerwear"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="cat-desc">
              Description
            </label>
            <textarea
              id="cat-desc"
              className="textarea"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? 'Creating...' : 'Create Category'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
