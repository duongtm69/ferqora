import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import {
  FerqoraApiError,
  type AdminMeResponse,
  type AdminReadinessApprovalsResponse,
  type AdminReadinessAuditsResponse,
  type AdminReadinessCountryDetailResponse,
  type AdminReadinessEvidenceResponse,
  type AdminReadinessMatrixResponse,
  type AdminReadinessOverviewResponse,
} from '@ferqora/sdk';
import {
  canAccessPlatformReadiness,
  hasAllPermissions,
  hasPermission,
} from '../lib/permissions';
import { ToastProvider } from '../components/ToastContext';
import { AuthProvider } from '../features/auth/AuthContext';
import { AppRouter } from '../routes/AppRouter';
import { GlobalReadinessPage } from '../features/readiness/GlobalReadinessPage';

function makeUser(overrides: Partial<AdminMeResponse> = {}): AdminMeResponse {
  return {
    session_id: '11111111-1111-4111-8111-111111111111',
    user_id: '22222222-2222-4222-8222-222222222222',
    email: 'platform-owner@ferqora.app',
    full_name: 'Platform Owner',
    store_id: '33333333-3333-4333-8333-333333333333',
    store_slug: 'flagship',
    store_name: 'Flagship Store',
    store_currency: 'USD',
    role_slug: 'owner',
    permissions: ['store.read', 'store.manage', 'audit.read'],
    mfa_verified: true,
    is_platform_admin: true,
    step_up_verified_until: null,
    expires_at: '2026-12-31T00:00:00Z',
    ...overrides,
  };
}

function makeOverview(evaluatedAt = '2026-11-28T12:00:00Z'): AdminReadinessOverviewResponse {
  return {
    contract_version: 'p5-12g-03.v1',
    evaluated_at: evaluatedAt,
    read_only_projection: true,
    commercial_authorization_granted: false,
    overall_status: 'BLOCKED',
    overall_country_readiness_status: 'PENDING_REVIEW',
    overall_release_governance_status: 'BLOCKED',
    status_counts: {
      ready: 0,
      conditional: 0,
      blocked: 0,
      pending_review: 249,
      unknown: 0,
      expired: 0,
      not_applicable: 0,
    },
    country_summary: {
      total_active_countries: 249,
      stored_supported_count: 0,
      stored_conditional_count: 0,
      stored_pending_review_count: 249,
      stored_blocked_count: 0,
      active_hard_blocked_countries_count: 0,
      evaluated_status_counts: {
        ready: 0,
        conditional: 0,
        blocked: 0,
        pending_review: 249,
        unknown: 0,
        expired: 0,
        not_applicable: 0,
      },
    },
    domain_summaries: [
      'domain_01_legal_regulatory',
      'domain_02_country_sanctions',
      'domain_03_payment_rails',
      'domain_04_tax_invoicing',
      'domain_05_shipping_fulfillment',
      'domain_06_currency_fx',
      'domain_07_privacy_data',
      'domain_08_language_locale',
      'domain_09_support_disputes',
      'domain_10_security_operations',
      'domain_11_release_governance',
    ].map((domain_id, i) => ({
      domain: 'legal_and_regulatory_review',
      domain_id: domain_id as AdminReadinessOverviewResponse['domain_summaries'][number]['domain_id'],
      ordinal: i + 1,
      status_counts: {
        ready: 0,
        conditional: 0,
        blocked: 0,
        pending_review: 249,
        unknown: 0,
        expired: 0,
        not_applicable: 0,
      },
      evidence_total: 0,
      evidence_current_count: 0,
      evidence_expired_count: 0,
      evidence_revoked_count: 0,
      evidence_superseded_count: 0,
      evidence_pending_count: 0,
    })),
    scope_coverage: [
      {
        scope: 'platform_country',
        evidence_total: 0,
        current_verified_count: 0,
        conditional_count: 0,
        pending_count: 0,
        expired_count: 0,
        revoked_count: 0,
        superseded_count: 0,
        rejected_count: 0,
      },
      {
        scope: 'store_market',
        evidence_total: 0,
        current_verified_count: 0,
        conditional_count: 0,
        pending_count: 0,
        expired_count: 0,
        revoked_count: 0,
        superseded_count: 0,
        rejected_count: 0,
      },
      {
        scope: 'platform_release_governance',
        evidence_total: 0,
        current_verified_count: 0,
        conditional_count: 0,
        pending_count: 0,
        expired_count: 0,
        revoked_count: 0,
        superseded_count: 0,
        rejected_count: 0,
      },
    ],
    evidence_summary: {
      total_records: 0,
      current_verified_count: 0,
      conditional_count: 0,
      pending_count: 0,
      expired_count: 0,
      revoked_count: 0,
      rejected_count: 0,
      superseded_count: 0,
      missing_platform_country_gates_count: 1743,
    },
    owner_approvals_summary: {
      total_records: 16,
      active_approved_count: 1,
      owner_direction_confirmed_count: 1,
      pending_count: 5,
      not_authorized_count: 9,
      revoked_count: 0,
      superseded_count: 0,
      expired_count: 0,
      a6_b_approved_countries_count: 0,
      auth_01_to_09_statuses: [
        'AUTH-01',
        'AUTH-02',
        'AUTH-03',
        'AUTH-04',
        'AUTH-05',
        'AUTH-06',
        'AUTH-07',
        'AUTH-08',
        'AUTH-09',
      ].map((auth_id) => ({
        auth_id,
        decision_id: auth_id,
        scope_code: `gate_${auth_id.toLowerCase()}`,
        status: 'not_authorized',
        effective_active: false,
        approved_on: null,
        approved_at: null,
      })),
      does_not_imply_authorization: true,
    },
    release_governance: {
      posture_source: 'server_side_verified_state',
      has_server_side_branch_protection: false,
      has_server_side_env_protection: false,
      release_workflow_quarantined: true,
      overall_status: 'BLOCKED',
      actions: [
        'remote_ci',
        'oidc_signing',
        'rekor_disclosure',
        'github_release',
        'oci_publication',
        'public_beta',
      ].map((release_action) => ({
        release_action:
          release_action as AdminReadinessOverviewResponse['release_governance']['actions'][number]['release_action'],
        overall_status: 'BLOCKED',
        commercial_authorization_granted: false,
        blocker_count: 2,
        blocker_codes: ['RELEASE_WORKFLOW_QUARANTINED', 'MISSING_OWNER_AUTHORIZATION'],
        condition_count: 0,
      })),
    },
    non_activation_indicators: {
      countries_marked_supported: 0,
      live_payment_providers_active: 0,
      external_tax_providers_active: 0,
      live_fx_providers_active: 0,
      active_data_residency_regions: 0,
      external_specialist_reviews_verified: 0,
      commercial_activation_permitted: false,
    },
    parity_disclosures: {
      iso_3166_1_parity: 'NOT_VERIFIED',
      iso_3166_2_official_parity: 'NOT_VERIFIED',
    },
  };
}

function makeMatrix(page = 1): AdminReadinessMatrixResponse {
  return {
    contract_version: 'p5-12g-03.v1',
    evaluated_at: '2026-11-28T12:00:00Z',
    read_only_projection: true,
    does_not_activate_country: true,
    filters: {
      scope: 'platform_country',
      country_code: null,
      status: null,
      domain_id: null,
      store_id: null,
    },
    pagination: {
      page,
      limit: 20,
      total_items: 249,
      total_pages: 13,
      has_next_page: page < 13,
      has_prev_page: page > 1,
    },
    items: [
      {
        scope_kind: 'platform_country',
        country_code: page === 1 ? 'US' : 'DE',
        official_name_en: page === 1 ? 'United States' : 'Germany',
        store_id: null,
        overall_status: 'PENDING_REVIEW',
        platform_country_ceiling: null,
        commercial_authorization_granted: false,
        blocker_count: 7,
        condition_count: 0,
        domains: [
          {
            domain: 'legal_and_regulatory_review',
            domain_id: 'domain_01_legal_regulatory',
            ordinal: 1,
            status: 'PENDING_REVIEW',
            blocker_count: 1,
            condition_count: 0,
            evidence_count: 0,
          },
        ],
      },
    ],
    parity_disclosures: {
      iso_3166_1_parity: 'NOT_VERIFIED',
      iso_3166_2_official_parity: 'NOT_VERIFIED',
    },
  };
}

function makeCountryDetail(cc = 'US'): AdminReadinessCountryDetailResponse {
  return {
    contract_version: 'p5-12g-03.v1',
    evaluated_at: '2026-11-28T12:00:00Z',
    read_only_projection: true,
    does_not_activate_country: true,
    country: {
      country_code: cc,
      alpha3: 'USA',
      numeric_code: '840',
      official_name_en: 'United States',
      entity_type: 'sovereign_state',
      lifecycle_status: 'officially_assigned',
      has_iso3166_2_subdivisions: true,
      dataset_version: 'cldr-49.0.0',
      stored_readiness_state: 'pending_review',
      hard_blocked: false,
    },
    evaluation: {
      scope: { scope_kind: 'platform_country', country_code: cc },
      overall_status: 'PENDING_REVIEW',
      platform_country_ceiling: null,
      evaluated_at: '2026-11-28T12:00:00Z',
      commercial_authorization_granted: false,
      domains: [
        {
          domain: 'legal_and_regulatory_review',
          status: 'PENDING_REVIEW',
          subchecks: [
            {
              subcheck_id: 'legal_counsel_clearance',
              status: 'PENDING_REVIEW',
              reason_code: 'MISSING_LEGAL_CLEARANCE',
              not_applicable_reason: null,
            },
          ],
          blockers: [
            {
              domain: 'legal_and_regulatory_review',
              code: 'MISSING_LEGAL_CLEARANCE',
              class: 'external_review_pending',
              external_gate_id: 'EXT-LEGAL-01',
            },
          ],
          conditions: [],
          evidence_refs: [],
        },
      ],
      blockers: [],
      conditions: [],
      evidence_refs: [],
      parity_disclosures: {
        iso_3166_1_parity: 'NOT_VERIFIED',
        iso_3166_2_official_parity: 'NOT_VERIFIED',
      },
    },
    owner_approval_refs: [],
  };
}

function makeEvidence(): AdminReadinessEvidenceResponse {
  return {
    contract_version: 'p5-12g-03.v1',
    evaluated_at: '2026-11-28T12:00:00Z',
    read_only_projection: true,
    pagination: {
      page: 1,
      limit: 25,
      total_items: 3,
      total_pages: 1,
      has_next_page: false,
      has_prev_page: false,
    },
    items: [
      {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
        evidence_code: 'EV-DE-EXP-1',
        readiness_scope: 'platform_country',
        store_id: null,
        domain_id: 'domain_06_currency_fx',
        country_code: 'DE',
        gate_id: 'currency_and_precision_verification',
        external_gate_id: null,
        evidence_kind: 'country_promotion_gate',
        status: 'verified',
        effective_classification: 'expired',
        is_superseded_by_child: false,
        reviewer_role: 'platform_engineering_verifier',
        reviewer_identifier: 'eng-1',
        artifact_uri_or_ref: 'artifact://de/curr',
        artifact_sha256: 'a'.repeat(64),
        conditions: [],
        verified_at: '2026-09-01T00:00:00Z',
        expires_at: '2026-10-01T00:00:00Z',
        revoked_at: null,
        superseded_at: null,
        supersedes_evidence_id: null,
        created_at: '2026-09-01T00:00:00Z',
        updated_at: '2026-09-01T00:00:00Z',
      },
      {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2',
        evidence_code: 'EV-DE-REV-1',
        readiness_scope: 'platform_country',
        store_id: null,
        domain_id: 'domain_03_payment_rails',
        country_code: 'DE',
        gate_id: 'payment_rail_availability',
        external_gate_id: null,
        evidence_kind: 'country_promotion_gate',
        status: 'revoked',
        effective_classification: 'revoked',
        is_superseded_by_child: false,
        reviewer_role: 'payment_rail_verifier',
        reviewer_identifier: 'pay-1',
        artifact_uri_or_ref: 'artifact://de/pay',
        artifact_sha256: 'b'.repeat(64),
        conditions: [],
        verified_at: '2026-09-01T00:00:00Z',
        expires_at: '2027-01-01T00:00:00Z',
        revoked_at: '2026-11-01T00:00:00Z',
        superseded_at: null,
        supersedes_evidence_id: null,
        created_at: '2026-09-01T00:00:00Z',
        updated_at: '2026-11-01T00:00:00Z',
      },
      {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3',
        evidence_code: 'EV-DE-SUP-1',
        readiness_scope: 'platform_country',
        store_id: null,
        domain_id: 'domain_05_shipping_fulfillment',
        country_code: 'DE',
        gate_id: 'shipping_address_and_localization_baseline',
        external_gate_id: null,
        evidence_kind: 'country_promotion_gate',
        status: 'superseded',
        effective_classification: 'superseded',
        is_superseded_by_child: true,
        reviewer_role: 'platform_engineering_verifier',
        reviewer_identifier: 'eng-1',
        artifact_uri_or_ref: 'artifact://de/ship',
        artifact_sha256: 'c'.repeat(64),
        conditions: [],
        verified_at: '2026-09-01T00:00:00Z',
        expires_at: '2027-01-01T00:00:00Z',
        revoked_at: null,
        superseded_at: '2026-11-02T00:00:00Z',
        supersedes_evidence_id: null,
        created_at: '2026-09-01T00:00:00Z',
        updated_at: '2026-11-02T00:00:00Z',
      },
    ],
    total_missing_requirements: 1,
    missing_requirements: [
      {
        readiness_scope: 'platform_country',
        domain_id: 'domain_02_country_sanctions',
        country_code: 'DE',
        gate_id: 'sanctions_and_export_clearance',
        external_gate_id: null,
        evidence_kind: 'country_promotion_gate',
        classification: 'missing',
        reason_code: 'MISSING_VERIFIED_PROMOTION_GATE_EVIDENCE',
      },
    ],
  };
}

function makeApprovals(): AdminReadinessApprovalsResponse {
  return {
    contract_version: 'p5-12g-03.v1',
    evaluated_at: '2026-11-28T12:00:00Z',
    read_only_projection: true,
    does_not_imply_authorization: true,
    non_implication_notices: [
      'A4_OPTION_A_DOES_NOT_GRANT_AUTH_01_THROUGH_AUTH_09',
      'A6_A_GLOBAL_FIRST_STRATEGY_DOES_NOT_GRANT_A6_B_COUNTRY_ACTIVATION',
    ],
    pagination: {
      page: 1,
      limit: 25,
      total_items: 2,
      total_pages: 1,
      has_next_page: false,
      has_prev_page: false,
    },
    items: [
      {
        id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1',
        decision_id: 'A6-A',
        auth_id: null,
        country_code: null,
        scope_code: 'global_first_product_strategy',
        event_kind: 'owner_direction_recorded',
        status: 'owner_direction_confirmed',
        effective_active: true,
        permitted_actions: ['local_global_architecture'],
        prohibited_actions: ['platform_country_promote_supported'],
        approver_ref: 'repository_owner',
        approved_on: '2026-11-26',
        approved_at: null,
        expires_at: null,
        source_doc_path: 'roadmap/phase-gates.md',
        source_commit_sha: '1'.repeat(40),
        source_doc_sha256: '2'.repeat(64),
        supersedes_record_id: null,
        is_superseded_by_child: false,
        recorded_at: '2026-11-27T00:00:00Z',
      },
      {
        id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2',
        decision_id: 'AUTH-01',
        auth_id: 'AUTH-01',
        country_code: null,
        scope_code: 'remote_git_push',
        event_kind: 'initial_state',
        status: 'not_authorized',
        effective_active: false,
        permitted_actions: [],
        prohibited_actions: ['git_push'],
        approver_ref: null,
        approved_on: null,
        approved_at: null,
        expires_at: null,
        source_doc_path: 'reports/phase-5/P5-11D-authorization-boundaries.md',
        source_commit_sha: '3'.repeat(40),
        source_doc_sha256: '4'.repeat(64),
        supersedes_record_id: null,
        is_superseded_by_child: false,
        recorded_at: '2026-11-27T00:00:00Z',
      },
    ],
  };
}

function makeAudits(): AdminReadinessAuditsResponse {
  return {
    contract_version: 'p5-12g-03.v1',
    evaluated_at: '2026-11-28T12:00:00Z',
    read_only_projection: true,
    pagination: {
      page: 1,
      limit: 25,
      total_items: 1,
      total_pages: 1,
      has_next_page: false,
      has_prev_page: false,
    },
    items: [
      {
        id: 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1',
        event_kind: 'approval_projected',
        evidence_id: null,
        owner_approval_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1',
        store_id: null,
        country_code: null,
        actor_type: 'system_migration',
        actor_ref: 'migration_0018',
        outcome: 'recorded',
        reason_code: null,
        correlation_id: 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1',
        metadata: {
          decision_id: 'A6-A',
          extra_entries: [],
        },
        occurred_at: '2026-11-27T00:00:00Z',
      },
    ],
  };
}

describe('P5-12G-04 Strict Platform Readiness RBAC Helpers (AND Semantics)', () => {
  it('enforces AND semantics via hasAllPermissions vs OR semantics in hasPermission', () => {
    expect(hasPermission(['audit.read'], ['audit.read', 'store.manage'])).toBe(true);
    expect(hasAllPermissions(['audit.read'], ['audit.read', 'store.manage'])).toBe(false);
    expect(hasAllPermissions(['store.manage'], ['audit.read', 'store.manage'])).toBe(false);
    expect(hasAllPermissions(['audit.read', 'store.manage'], ['audit.read', 'store.manage'])).toBe(
      true
    );
  });

  it('denies StoreAdmin, FinanceAuditor, CatalogManager, SupportAgent, non-platform Owner, missing perms, and unverified MFA', () => {
    // 1. Platform admin with MFA + both perms -> ALLOWED
    expect(canAccessPlatformReadiness(makeUser())).toBe(true);
    // 2. StoreAdmin -> DENIED
    expect(
      canAccessPlatformReadiness(
        makeUser({
          role_slug: 'store_admin',
          is_platform_admin: false,
          permissions: ['store.read', 'audit.read', 'staff.manage'],
        })
      )
    ).toBe(false);
    // 3. FinanceAuditor / CatalogManager / SupportAgent -> DENIED
    expect(
      canAccessPlatformReadiness(
        makeUser({
          role_slug: 'finance_auditor',
          is_platform_admin: false,
          permissions: ['store.read', 'audit.read', 'refunds.approve'],
        })
      )
    ).toBe(false);
    expect(
      canAccessPlatformReadiness(
        makeUser({
          role_slug: 'catalog_manager',
          is_platform_admin: false,
          permissions: ['store.read', 'catalog.read', 'catalog.write'],
        })
      )
    ).toBe(false);
    expect(
      canAccessPlatformReadiness(
        makeUser({
          role_slug: 'support_agent',
          is_platform_admin: false,
          permissions: ['store.read', 'orders.read'],
        })
      )
    ).toBe(false);
    // 4 & 6. Non-platform Owner with is_platform_admin=false even with ALL permissions -> DENIED
    expect(
      canAccessPlatformReadiness(
        makeUser({
          role_slug: 'owner',
          is_platform_admin: false,
          permissions: ['store.read', 'store.manage', 'audit.read'],
        })
      )
    ).toBe(false);
    // 5. Missing either audit.read or store.manage -> DENIED
    expect(
      canAccessPlatformReadiness(
        makeUser({ is_platform_admin: true, permissions: ['store.read', 'audit.read'] })
      )
    ).toBe(false);
    expect(
      canAccessPlatformReadiness(
        makeUser({ is_platform_admin: true, permissions: ['store.read', 'store.manage'] })
      )
    ).toBe(false);
    // 7. MFA not verified -> DENIED
    expect(canAccessPlatformReadiness(makeUser({ mfa_verified: false }))).toBe(false);
  });
});

describe('P5-12G-04 Sidebar & Route Access Enforcement in AppRouter', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  function mockFetchWithMe(me: AdminMeResponse) {
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'tok_test_p512g04');
    return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/admin/auth/me')) {
        return new Response(JSON.stringify(me), { status: 200 });
      }
      if (url.includes('/admin/readiness/overview')) {
        return new Response(JSON.stringify(makeOverview()), { status: 200 });
      }
      if (url.includes('/admin/analytics/overview')) {
        return new Response(
          JSON.stringify({
            orders_count: 0,
            gross_revenue: { amount_minor: 0, currency: 'USD' },
            net_revenue: { amount_minor: 0, currency: 'USD' },
            refunds_total: { amount_minor: 0, currency: 'USD' },
            average_order_value: { amount_minor: 0, currency: 'USD' },
            payment_summary: { paid: 0, pending: 0, partially_refunded: 0, refunded: 0, failed: 0 },
            fulfillment_summary: {
              unfulfilled: 0,
              partially_fulfilled: 0,
              fulfilled: 0,
              cancelled: 0,
            },
            low_stock_variants: [],
            recent_orders: [],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });
  }

  it('shows Global Readiness nav link and renders hub for MFA-verified platform admin', async () => {
    mockFetchWithMe(makeUser());
    render(
      <MemoryRouter initialEntries={['/settings/readiness']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByTestId('global-readiness-hub')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Global Readiness' })).toBeInTheDocument();
  });

  it('hides Global Readiness nav link and blocks /settings/readiness for non-platform Owner and StoreAdmin', async () => {
    mockFetchWithMe(
      makeUser({
        role_slug: 'owner',
        is_platform_admin: false,
        permissions: ['store.read', 'store.manage', 'audit.read'],
      })
    );
    render(
      <MemoryRouter initialEntries={['/settings/readiness']}>
        <ToastProvider>
          <AuthProvider>
            <AppRouter />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByTestId('platform-readiness-unauthorized')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Global Readiness' })).toBeNull();
    expect(screen.queryByTestId('global-readiness-hub')).toBeNull();
  });
});

describe('P5-12G-04 GlobalReadinessPage Functional, Read-Only & Error-Handling Suite', () => {
  beforeEach(() => {
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders all 7 statuses, 11 domains, 3 scopes, matrix pagination, country detail, evidence queue, date-only approvals, 6 release actions, StoreMarket restriction, refresh, and ZERO mutations/forms', async () => {
    const fetchCalls: { url: string; method: string }[] = [];
    let overviewCount = 0;

    window.sessionStorage.setItem('ferqora.admin.session.v1', 'tok_plat_admin');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();
      fetchCalls.push({ url, method });

      if (url.endsWith('/admin/auth/me')) {
        return new Response(JSON.stringify(makeUser()), { status: 200 });
      }
      if (url.includes('/admin/readiness/overview')) {
        overviewCount += 1;
        const ts = overviewCount === 1 ? '2026-11-28T12:00:00Z' : '2026-11-28T12:05:00Z';
        return new Response(JSON.stringify(makeOverview(ts)), { status: 200 });
      }
      if (url.includes('/admin/readiness/matrix')) {
        const page = url.includes('page=2') ? 2 : 1;
        return new Response(JSON.stringify(makeMatrix(page)), { status: 200 });
      }
      if (url.includes('/admin/readiness/countries/US')) {
        return new Response(JSON.stringify(makeCountryDetail('US')), { status: 200 });
      }
      if (url.includes('/admin/readiness/evidence')) {
        return new Response(JSON.stringify(makeEvidence()), { status: 200 });
      }
      if (url.includes('/admin/readiness/approvals')) {
        return new Response(JSON.stringify(makeApprovals()), { status: 200 });
      }
      if (url.includes('/admin/readiness/audits')) {
        return new Response(JSON.stringify(makeAudits()), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    });

    const { container } = render(
      <MemoryRouter initialEntries={['/settings/readiness']}>
        <ToastProvider>
          <AuthProvider>
            <GlobalReadinessPage />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    // Overview loads with all 7 statuses, 11 domains, 3 scopes, and safety boundary
    expect(await screen.findByTestId('overview-seven-statuses')).toBeInTheDocument();
    const statusBox = screen.getByTestId('overview-seven-statuses');
    for (const s of [
      'READY',
      'CONDITIONAL',
      'BLOCKED',
      'PENDING_REVIEW',
      'UNKNOWN',
      'EXPIRED',
      'NOT_APPLICABLE',
    ]) {
      expect(within(statusBox).getAllByText(s).length).toBeGreaterThanOrEqual(1);
    }
    expect(screen.getByTestId('overview-eleven-domains').querySelectorAll('tbody tr').length).toBe(
      11
    );
    expect(screen.getByTestId('scope-card-platform_country')).toBeInTheDocument();
    expect(screen.getByTestId('scope-card-store_market')).toBeInTheDocument();
    expect(screen.getByTestId('scope-card-platform_release_governance')).toBeInTheDocument();
    expect(screen.getByTestId('safety-supported-countries')).toHaveTextContent('0');
    expect(screen.getByTestId('safety-auth-active-count')).toHaveTextContent('0 / 9');
    expect(screen.getByTestId('readiness-evaluated-at')).toHaveTextContent('2026-11-28 12:00:00 UTC');

    // Refresh updates evaluated_at
    fireEvent.click(screen.getByTestId('readiness-refresh-btn'));
    await waitFor(() =>
      expect(screen.getByTestId('readiness-evaluated-at')).toHaveTextContent(
        '2026-11-28 12:05:00 UTC'
      )
    );

    // Matrix tab: pagination + StoreMarket restriction + Country Detail Drawer
    fireEvent.click(screen.getByTestId('tab-matrix'));
    const inspectUsBtns = await screen.findAllByTestId('inspect-country-US');
    fireEvent.click(inspectUsBtns[0]);
    expect(await screen.findByTestId('country-detail-modal')).toBeInTheDocument();
    expect((await screen.findAllByText(/MISSING_LEGAL_CLEARANCE/)).length).toBeGreaterThanOrEqual(
      1
    );
    fireEvent.click(screen.getByRole('button', { name: 'Close dialog' }));

    fireEvent.click(screen.getByTestId('matrix-next-btn'));
    expect((await screen.findAllByTestId('inspect-country-DE')).length).toBeGreaterThanOrEqual(1);

    fireEvent.change(screen.getByTestId('matrix-scope-select'), {
      target: { value: 'store_market' },
    });
    expect(await screen.findByTestId('store-market-scope-notice')).toHaveTextContent(
      /Flagship Store/
    );

    // Evidence tab: expired, revoked, superseded, and missing states
    fireEvent.click(screen.getByTestId('tab-evidence'));
    expect((await screen.findAllByText('EV-DE-EXP-1')).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('EV-DE-REV-1').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('EV-DE-SUP-1').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByTestId('evidence-missing-requirements')).toBeInTheDocument();

    // Approvals tab: date-only precision (approved_on vs NULL approved_at) + AUTH-01 unauthorized
    fireEvent.click(screen.getByTestId('tab-approvals'));
    expect((await screen.findAllByText('A6-A')).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/2026-11-26/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/— \(date-only\)/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('not_authorized').length).toBeGreaterThanOrEqual(1);

    // Audits tab
    fireEvent.click(screen.getByTestId('tab-audits'));
    expect((await screen.findAllByText('approval_projected')).length).toBeGreaterThanOrEqual(1);

    // Release Governance tab: all 6 release actions
    fireEvent.click(screen.getByTestId('tab-release'));
    expect(await screen.findByTestId('release-action-card-remote_ci')).toBeInTheDocument();
    expect(screen.getByTestId('release-action-card-oidc_signing')).toBeInTheDocument();
    expect(screen.getByTestId('release-action-card-rekor_disclosure')).toBeInTheDocument();
    expect(screen.getByTestId('release-action-card-github_release')).toBeInTheDocument();
    expect(screen.getByTestId('release-action-card-oci_publication')).toBeInTheDocument();
    expect(screen.getByTestId('release-action-card-public_beta')).toBeInTheDocument();

    // Strict Read-Only DOM & Network Audit: ZERO forms, ZERO mutation HTTP methods, ZERO activation buttons
    expect(container.querySelectorAll('form').length).toBe(0);
    expect(fetchCalls.every((c) => c.method === 'GET')).toBe(true);
    const allButtons = Array.from(container.querySelectorAll('button')).map(
      (b) => b.textContent?.toLowerCase() ?? ''
    );
    for (const forbidden of ['activate', 'promote', 'approve', 'revoke', 'upload', 'submit', 'delete']) {
      expect(allButtons.some((label) => label.includes(forbidden))).toBe(false);
    }
  });

  it('shows error banner with retry on 403/network error and NEVER fabricates READY or fake zero counts', async () => {
    let attempts = 0;
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'tok_plat_retry');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/admin/auth/me')) {
        return new Response(JSON.stringify(makeUser()), { status: 200 });
      }
      if (url.includes('/admin/readiness/overview')) {
        attempts += 1;
        if (attempts === 1) {
          return new Response(
            JSON.stringify({
              code: 'PLATFORM_GOVERNANCE_READ_REQUIRED',
              message: 'Platform-level governance read authority is required',
              request_id: 'req-403-1',
            }),
            { status: 403 }
          );
        }
        return new Response(JSON.stringify(makeOverview()), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    // Verify FerqoraApiError contract explicitly
    const errObj = new FerqoraApiError(403, {
      code: 'PLATFORM_GOVERNANCE_READ_REQUIRED',
      message: 'Denied',
      request_id: 'req-1',
    });
    expect(errObj.status).toBe(403);

    render(
      <MemoryRouter initialEntries={['/settings/readiness']}>
        <ToastProvider>
          <AuthProvider>
            <GlobalReadinessPage />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('PLATFORM_GOVERNANCE_READ_REQUIRED')).toBeInTheDocument();
    // Must NOT fabricate overview KPIs when API failed
    expect(screen.queryByTestId('overview-status-kpis')).toBeNull();
    expect(screen.queryByTestId('mandatory-safety-boundary')).toBeNull();

    // Retry recovers cleanly
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByTestId('mandatory-safety-boundary')).toBeInTheDocument();
  });

  it('P5-12G-05 regression: discards out-of-order stale matrix responses and preserves Escape focus restoration', async () => {
    let resolveSlowUnfiltered: ((res: Response) => void) | null = null;
    window.sessionStorage.setItem('ferqora.admin.session.v1', 'tok_plat_race');

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith('/admin/auth/me')) {
        return Promise.resolve(new Response(JSON.stringify(makeUser()), { status: 200 }));
      }
      if (url.includes('/admin/readiness/overview')) {
        return Promise.resolve(new Response(JSON.stringify(makeOverview()), { status: 200 }));
      }
      if (url.includes('/admin/readiness/matrix')) {
        if (url.includes('country_code=US')) {
          return Promise.resolve(new Response(JSON.stringify(makeMatrix(1)), { status: 200 }));
        }
        // Simulate slower unfiltered page-1 response arriving AFTER fast filtered US response
        return new Promise<Response>((resolve) => {
          resolveSlowUnfiltered = resolve;
        });
      }
      if (url.includes('/admin/readiness/countries/US')) {
        return Promise.resolve(new Response(JSON.stringify(makeCountryDetail('US')), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }));
    });

    render(
      <MemoryRouter initialEntries={['/settings/readiness']}>
        <ToastProvider>
          <AuthProvider>
            <GlobalReadinessPage />
          </AuthProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(await screen.findByTestId('mandatory-safety-boundary')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('tab-matrix'));

    // Immediately filter by US before the slow unfiltered request resolves
    const ccInput = await screen.findByTestId('matrix-country-input');
    fireEvent.change(ccInput, { target: { value: 'US' } });

    const usBtn = (await screen.findAllByTestId('inspect-country-US'))[0];
    expect(usBtn).toBeInTheDocument();

    // Open Country Detail modal, then let the stale unfiltered (DE) response arrive out of order
    fireEvent.click(usBtn);
    expect(await screen.findByTestId('country-detail-modal')).toBeInTheDocument();

    expect(resolveSlowUnfiltered).not.toBeNull();
    resolveSlowUnfiltered!(new Response(JSON.stringify(makeMatrix(2)), { status: 200 }));

    // Wait a tick and verify stale DE response did NOT overwrite US
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByTestId('inspect-country-DE')).toBeNull();
    expect(screen.getAllByTestId('inspect-country-US').length).toBeGreaterThanOrEqual(1);

    // Press Escape and verify modal closes and focus returns to inspect-country-US
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByTestId('country-detail-modal')).toBeNull();
    });
    await waitFor(() => {
      expect(document.activeElement?.getAttribute('data-testid')).toBe('inspect-country-US');
    });
  });
});
