import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search } from 'lucide-react';
import { Modal } from './ui';

export interface QuickNavEntry {
  readonly label: string;
  readonly group: string;
  readonly path: string;
}

export const CommandSearchModal: React.FC<{
  open: boolean;
  onClose: () => void;
  entries: readonly QuickNavEntry[];
}> = ({ open, onClose, entries }) => {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter(
      (e) =>
        e.label.toLowerCase().includes(q) ||
        e.group.toLowerCase().includes(q) ||
        e.path.toLowerCase().includes(q)
    );
  }, [entries, query]);

  return (
    <Modal open={open} title="Quick Navigation" onClose={onClose}>
      <div className="stack-md">
        <div className="field">
          <label className="sr-only" htmlFor="cmd-search-input">
            Jump to page
          </label>
          <div style={{ position: 'relative' }}>
            <Search
              size={16}
              style={{
                position: 'absolute',
                left: 12,
                top: '50%',
                transform: 'translateY(-50%)',
                color: 'var(--text-secondary)',
              }}
              aria-hidden="true"
            />
            <input
              id="cmd-search-input"
              className="input"
              style={{ paddingLeft: 36 }}
              placeholder="Jump to Orders, Products, Inventory, Pricing, Webhooks..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              autoFocus
            />
          </div>
        </div>
        <div className="stack-sm" style={{ maxHeight: 320, overflowY: 'auto' }}>
          {filtered.length === 0 ? (
            <p style={{ color: 'var(--text-secondary)', padding: 12 }}>
              No matching admin pages for &ldquo;{query}&rdquo;.
            </p>
          ) : (
            filtered.map((item) => (
              <button
                key={item.path}
                type="button"
                className="btn btn-ghost"
                style={{ justifyContent: 'space-between', width: '100%' }}
                onClick={() => {
                  navigate(item.path);
                  setQuery('');
                  onClose();
                }}
              >
                <span>{item.label}</span>
                <span className="badge badge-neutral">{item.group}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </Modal>
  );
};
