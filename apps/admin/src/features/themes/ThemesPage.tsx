import React, { useCallback, useEffect, useState } from 'react';
import { Globe, RefreshCw, Save, Undo2 } from 'lucide-react';
import type { AdminThemesListResponse } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { hasPermission } from '../../lib/permissions';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

export const ThemesPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const canWrite = hasPermission(user?.permissions, 'themes.write');

  const [data, setData] = useState<AdminThemesListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [themeSlug, setThemeSlug] = useState('ferqora-editorial-custom');
  const [themeName, setThemeName] = useState('Editorial Storefront');
  const [themeVersion, setThemeVersion] = useState('1.0.0');
  const [brandColor, setBrandColor] = useState('#0F766E');
  const [heroHeadline, setHeroHeadline] = useState('Crafted Essentials for Modern Living');
  const [heroCta, setHeroCta] = useState('Shop Collection');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListThemes({ limit: 25 });
      setData(res);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onSaveDraft = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await client.adminUpsertThemeDraft({
        theme_id: themeSlug.trim(),
        name: themeName.trim(),
        theme_version: themeVersion.trim(),
        compatibility_version: '^1.0.0',
        locale: 'en-US',
        config: {
          tokens: {
            colors: {
              brand_primary: brandColor.trim(),
              bg_canvas: '#F8FAFC',
              bg_surface: '#FFFFFF',
              text_primary: '#0F172A',
            },
            typography: {
              font_heading: 'Plus Jakarta Sans, Inter, sans-serif',
              font_body: 'Inter, system-ui, sans-serif',
              base_size_px: 16,
            },
          },
          sections: {
            hero: {
              headline: heroHeadline.trim(),
              cta_label: heroCta.trim(),
            },
          },
          layout: { header_sticky: true },
          navigation: {},
          components: {},
          assets: [],
          responsive: {},
        },
      });
      pushToast('Theme draft validated and saved.', 'success');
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
        title="Storefront Themes"
        subtitle="Manage validated declarative theme configurations, ETag projections, and safe publish/unpublish lifecycle. No arbitrary code execution."
        actions={
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading && !data ? (
        <LoadingSkeleton rows={5} />
      ) : data ? (
        <>
          <section className="card stack-sm" aria-label="Active storefront theme">
            <div className="row-between">
              <div>
                <h2 className="card-title">Live Storefront Resolution</h2>
                <p className="field-hint">
                  Served to shoppers via <code className="mono">GET /api/v1/storefront/theme</code>{' '}
                  (private metadata strictly excluded).
                </p>
              </div>
              <Badge variant={data.active_storefront_theme.is_system_default ? 'neutral' : 'success'}>
                {data.active_storefront_theme.is_system_default
                  ? 'System Default Fallback'
                  : 'Custom Published Theme'}
              </Badge>
            </div>
            <div className="row">
              <span>
                Theme: <strong>{data.active_storefront_theme.name}</strong> (
                <code className="mono">{data.active_storefront_theme.theme_id}</code>)
              </span>
              <span>
                Version: <code className="mono">v{data.active_storefront_theme.theme_version}</code>
              </span>
              <span>
                ETag:{' '}
                <code className="mono">{data.active_storefront_theme.etag.slice(0, 18)}...</code>
              </span>
            </div>
          </section>

          <div className="grid-main-aside">
            <section className="card">
              <h2 className="card-title" style={{ marginBottom: 12 }}>
                Registered Store Themes ({data.items.length})
              </h2>
              <ResponsiveTable
                rows={data.items}
                rowKey={(t) => t.id}
                emptyTitle="Using genuine FERQORA System Default Theme"
                emptyDescription="Save a declarative theme draft on the right to customize tokens and hero content."
                columns={[
                  {
                    key: 'name',
                    header: 'Theme',
                    render: (t) => (
                      <div>
                        <strong>{t.name}</strong>
                        <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          {t.theme_id} &bull; v{t.theme_version}
                        </div>
                      </div>
                    ),
                  },
                  { key: 'role', header: 'State', render: (t) => <StatusBadge status={t.role} /> },
                  { key: 'rev', header: 'Rev', render: (t) => <span className="num">r{t.revision}</span> },
                  {
                    key: 'act',
                    header: 'Action',
                    align: 'right',
                    render: (t) =>
                      canWrite ? (
                        t.role === 'live' ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={async () => {
                              try {
                                await client.adminUnpublishTheme(t.id);
                                pushToast('Theme unpublished; storefront restored to system default.', 'success');
                                await load();
                              } catch (err) {
                                setError(extractApiError(err));
                              }
                            }}
                          >
                            <Undo2 size={14} aria-hidden="true" />
                            Unpublish
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={async () => {
                              try {
                                await client.adminPublishTheme(t.id);
                                pushToast(`Theme "${t.name}" published live.`, 'success');
                                await load();
                              } catch (err) {
                                setError(extractApiError(err));
                              }
                            }}
                          >
                            <Globe size={14} aria-hidden="true" />
                            Publish Live
                          </button>
                        )
                      ) : null,
                  },
                ]}
              />
            </section>

            {canWrite && (
              <form className="card stack-md" onSubmit={onSaveDraft}>
                <h2 className="card-title">Draft Theme Editor</h2>
                <div className="field">
                  <label className="field-label" htmlFor="th-id">
                    Theme Identifier
                  </label>
                  <input
                    id="th-id"
                    className="input mono"
                    value={themeSlug}
                    onChange={(e) => setThemeSlug(e.target.value)}
                    required
                  />
                </div>
                <div className="grid-2">
                  <div className="field">
                    <label className="field-label" htmlFor="th-name">
                      Theme Name
                    </label>
                    <input
                      id="th-name"
                      className="input"
                      value={themeName}
                      onChange={(e) => setThemeName(e.target.value)}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="th-ver">
                      SemVer
                    </label>
                    <input
                      id="th-ver"
                      className="input mono"
                      value={themeVersion}
                      onChange={(e) => setThemeVersion(e.target.value)}
                      required
                    />
                  </div>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="th-color">
                    Brand Primary Color (Hex)
                  </label>
                  <input
                    id="th-color"
                    className="input mono"
                    value={brandColor}
                    onChange={(e) => setBrandColor(e.target.value)}
                    required
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="th-hero">
                    Hero Headline
                  </label>
                  <input
                    id="th-hero"
                    className="input"
                    value={heroHeadline}
                    onChange={(e) => setHeroHeadline(e.target.value)}
                    required
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="th-cta">
                    Hero CTA Label
                  </label>
                  <input
                    id="th-cta"
                    className="input"
                    value={heroCta}
                    onChange={(e) => setHeroCta(e.target.value)}
                    required
                  />
                </div>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  <Save size={15} aria-hidden="true" />
                  {saving ? 'Validating & Saving...' : 'Save Theme Draft'}
                </button>
              </form>
            )}
          </div>
        </>
      ) : null}
    </div>
  );
};
