/**
 * Typed Integration API client for out-of-process FERQORA Extensions.
 *
 * Exposes ONLY the 5 real extension-callable `/api/v1/integrations/*` endpoints
 * documented in `specs/openapi-v1.yaml`. Never exposes administrative or staff-only endpoints.
 * Never logs API keys, tokens, or sensitive credentials.
 */
import { WEBHOOK_API_VERSION, type WebhookEventType } from './manifest.js';

export interface Money {
  readonly amount_minor: number;
  readonly currency: string;
}

export interface IntegrationOrder {
  readonly id: string;
  readonly order_number: string;
  readonly order_status: string;
  readonly financial_status: string;
  readonly fulfillment_status: string;
  readonly currency: string;
  readonly total?: Money;
  readonly created_at?: string;
  readonly [key: string]: unknown;
}

export interface PaginatedResult<T> {
  readonly items: readonly T[];
  readonly next_cursor: string | null;
}

export interface CreateFulfillmentLineInput {
  readonly order_line_id: string;
  readonly quantity: number;
}

export interface CreateFulfillmentInput {
  readonly location_id: string;
  readonly carrier?: string | null;
  readonly tracking_number?: string | null;
  readonly tracking_url?: string | null;
  readonly lines: readonly CreateFulfillmentLineInput[];
}

export interface SyncInventoryBalanceInput {
  readonly sku: string;
  readonly location_code: string;
  readonly on_hand: number;
  readonly reason: string;
}

export interface CreateWebhookSubscriptionInput {
  readonly event_type: WebhookEventType;
  readonly target_url: string;
  readonly description?: string | null;
}

export interface WebhookSubscriptionView {
  readonly id: string;
  readonly store_id: string;
  readonly installed_app_id: string;
  readonly event_type: WebhookEventType | string;
  readonly target_url: string;
  readonly description?: string | null;
  readonly active: boolean;
  readonly secret_key_version: number;
  readonly consecutive_failures: number;
  readonly created_at: string;
  readonly signing_secret?: string;
  readonly verification_challenge?: string;
}

export interface FerqoraExtensionClientConfig {
  /** Base URL to FERQORA API including `/api/v1` (e.g. `http://127.0.0.1:8080/api/v1`). */
  readonly baseUrl: string;
  /** Scoped integration API key (`int_app_...`) issued by `POST /api/v1/admin/apps`. */
  readonly apiKey: string;
  /** Per-request timeout in milliseconds (100..=120000; default 10000). */
  readonly timeoutMs?: number;
  /** Max retries for retryable GET or idempotent write failures (0..=5; default 2). */
  readonly maxRetries?: number;
  /** Base retry delay in ms (default 150ms). */
  readonly retryBaseDelayMs?: number;
  /** Expected API version tag (default `'2026-01'`). */
  readonly apiVersion?: string;
  /** Optional custom fetch implementation (defaults to global `fetch`). */
  readonly fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  readonly requestId?: string;
}

export interface IdempotentRequestOptions extends RequestOptions {
  readonly idempotencyKey: string;
}

export class FerqoraExtensionApiError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly requestId: string | null;
  public readonly retryable: boolean;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    requestId: string | null;
    retryable: boolean;
  }) {
    super(`FERQORA API Error ${params.status} (${params.code}): ${params.message}`);
    this.name = 'FerqoraExtensionApiError';
    this.status = params.status;
    this.code = params.code;
    this.requestId = params.requestId;
    this.retryable = params.retryable;
  }
}

const SENSITIVE_KEY_FRAGMENTS = [
  'authorization',
  'api_key',
  'apikey',
  'secret',
  'password',
  'token',
  'signature',
  'card_number',
  'cvv',
  'cvc',
];

const SENSITIVE_VALUE_PREFIXES = ['int_app_', 'whsec_', 'pk_', 'Bearer ', 'bearer '];

/**
 * Recursively redacts API keys, webhook secrets, bearer tokens, and sensitive fields
 * before structured application logging.
 */
export function redactSensitiveFields<T>(value: T): T {
  if (typeof value === 'string') {
    for (const prefix of SENSITIVE_VALUE_PREFIXES) {
      if (value.startsWith(prefix)) {
        return '[REDACTED]' as unknown as T;
      }
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveFields(item)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lower = k.toLowerCase();
      if (SENSITIVE_KEY_FRAGMENTS.some((frag) => lower.includes(frag))) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactSensitiveFields(v);
      }
    }
    return out as T;
  }
  return value;
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function validateIdempotencyKey(key: string): string {
  const trimmed = typeof key === 'string' ? key.trim() : '';
  if (trimmed.length < 8 || trimmed.length > 255) {
    throw new Error('Idempotency-Key must be between 8 and 255 characters');
  }
  return trimmed;
}

export class FerqoraExtensionClient {
  public readonly baseUrl: string;
  public readonly timeoutMs: number;
  public readonly maxRetries: number;
  public readonly retryBaseDelayMs: number;
  public readonly apiVersion: string;
  readonly #apiKey: string;
  readonly #fetchImpl: typeof fetch;

  constructor(config: FerqoraExtensionClientConfig) {
    const base = typeof config.baseUrl === 'string' ? config.baseUrl.trim().replace(/\/+$/, '') : '';
    if (!base.startsWith('http://') && !base.startsWith('https://')) {
      throw new Error("FerqoraExtensionClient baseUrl must start with 'http://' or 'https://'");
    }
    const key = typeof config.apiKey === 'string' ? config.apiKey.trim() : '';
    if (key.length < 8) {
      throw new Error('FerqoraExtensionClient apiKey is required and must be at least 8 characters');
    }
    const timeoutMs = config.timeoutMs ?? 10_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) {
      throw new Error('timeoutMs must be between 100 and 120000');
    }
    const maxRetries = config.maxRetries ?? 2;
    if (!Number.isInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      throw new Error('maxRetries must be an integer between 0 and 5');
    }

    this.baseUrl = base;
    this.#apiKey = key;
    this.timeoutMs = timeoutMs;
    this.maxRetries = maxRetries;
    this.retryBaseDelayMs = config.retryBaseDelayMs ?? 150;
    this.apiVersion = config.apiVersion ?? WEBHOOK_API_VERSION;
    this.#fetchImpl = config.fetchImpl ?? globalThis.fetch;
  }

  /** Safe JSON representation — never exposes the API key. */
  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      apiKey: '[REDACTED]',
      timeoutMs: this.timeoutMs,
      maxRetries: this.maxRetries,
      apiVersion: this.apiVersion,
    };
  }

  /** Safe Node.js `util.inspect` representation — never exposes the API key. */
  [Symbol.for('nodejs.util.inspect.custom')](): Record<string, unknown> {
    return this.toJSON();
  }

  private async request<T>(params: {
    method: 'GET' | 'POST' | 'PUT';
    path: string;
    body?: unknown;
    idempotencyKey?: string;
    requestId?: string;
  }): Promise<T> {
    const canRetry = params.method === 'GET' || Boolean(params.idempotencyKey);
    const maxAttempts = canRetry ? this.maxRetries + 1 : 1;
    const requestId = params.requestId?.trim() || globalThis.crypto.randomUUID();

    let lastErr: unknown;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const headers: Record<string, string> = {
          Accept: 'application/json',
          Authorization: `Bearer ${this.#apiKey}`,
          'X-Request-Id': requestId,
        };
        if (params.body !== undefined) {
          headers['Content-Type'] = 'application/json';
        }
        if (params.idempotencyKey) {
          headers['Idempotency-Key'] = params.idempotencyKey;
        }

        const response = await this.#fetchImpl(`${this.baseUrl}${params.path}`, {
          method: params.method,
          headers,
          body: params.body !== undefined ? JSON.stringify(params.body) : undefined,
          signal: controller.signal,
        });
        clearTimeout(timer);

        const respReqId = response.headers.get('x-request-id') ?? requestId;
        const text = await response.text();
        let jsonBody: Record<string, unknown> | null = null;
        if (text) {
          try {
            jsonBody = JSON.parse(text) as Record<string, unknown>;
          } catch {
            jsonBody = null;
          }
        }

        if (response.ok) {
          return (jsonBody ?? {}) as T;
        }

        const retryable = isRetryableStatus(response.status);
        const apiErr = new FerqoraExtensionApiError({
          status: response.status,
          code: typeof jsonBody?.['code'] === 'string' ? jsonBody['code'] : `HTTP_${response.status}`,
          message:
            typeof jsonBody?.['message'] === 'string'
              ? jsonBody['message']
              : response.statusText || 'Request failed',
          requestId: typeof jsonBody?.['request_id'] === 'string' ? jsonBody['request_id'] : respReqId,
          retryable,
        });

        if (retryable && canRetry && attempt < maxAttempts) {
          await sleep(this.retryBaseDelayMs * Math.pow(2, attempt - 1));
          lastErr = apiErr;
          continue;
        }
        throw apiErr;
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof FerqoraExtensionApiError) {
          throw err;
        }
        const isAbort = err instanceof Error && err.name === 'AbortError';
        const wrapped = new FerqoraExtensionApiError({
          status: isAbort ? 504 : 0,
          code: isAbort ? 'REQUEST_TIMEOUT' : 'NETWORK_ERROR',
          message: isAbort
            ? `Request timed out after ${this.timeoutMs}ms`
            : err instanceof Error
              ? err.message
              : 'Network failure',
          requestId,
          retryable: true,
        });
        if (canRetry && attempt < maxAttempts) {
          await sleep(this.retryBaseDelayMs * Math.pow(2, attempt - 1));
          lastErr = wrapped;
          continue;
        }
        throw wrapped;
      }
    }
    throw lastErr;
  }

  /** `GET /api/v1/integrations/orders` (requires `orders.read`). */
  async listOrders(
    params: { readonly cursor?: string | null; readonly limit?: number } & RequestOptions = {}
  ): Promise<PaginatedResult<IntegrationOrder>> {
    const qs = new URLSearchParams();
    if (params.cursor) qs.set('cursor', params.cursor);
    if (params.limit !== undefined) {
      if (!Number.isInteger(params.limit) || params.limit < 1 || params.limit > 100) {
        throw new Error('limit must be an integer between 1 and 100');
      }
      qs.set('limit', String(params.limit));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<PaginatedResult<IntegrationOrder>>({
      method: 'GET',
      path: `/integrations/orders${suffix}`,
      requestId: params.requestId,
    });
  }

  /** Cursor-based async iterator over `GET /api/v1/integrations/orders`. */
  async *iterateOrders(
    params: { readonly limit?: number; readonly maxPages?: number } & RequestOptions = {}
  ): AsyncGenerator<IntegrationOrder, void, unknown> {
    const maxPages = params.maxPages ?? 100;
    let cursor: string | null = null;
    for (let page = 0; page < maxPages; page++) {
      const res = await this.listOrders({
        cursor,
        limit: params.limit,
        requestId: params.requestId,
      });
      for (const item of res.items) {
        yield item;
      }
      if (!res.next_cursor || res.items.length === 0) break;
      cursor = res.next_cursor;
    }
  }

  /** `POST /api/v1/integrations/orders/{order_id}/fulfillments` (requires `fulfillments.write` + `Idempotency-Key`). */
  async createFulfillment(
    orderId: string,
    input: CreateFulfillmentInput,
    options: IdempotentRequestOptions
  ): Promise<Record<string, unknown>> {
    const idempotencyKey = validateIdempotencyKey(options.idempotencyKey);
    return this.request<Record<string, unknown>>({
      method: 'POST',
      path: `/integrations/orders/${encodeURIComponent(orderId)}/fulfillments`,
      body: input,
      idempotencyKey,
      requestId: options.requestId,
    });
  }

  /** `PUT /api/v1/integrations/inventory/balances` (requires `inventory.write` + `Idempotency-Key`). */
  async syncInventoryBalance(
    input: SyncInventoryBalanceInput,
    options: IdempotentRequestOptions
  ): Promise<Record<string, unknown>> {
    const idempotencyKey = validateIdempotencyKey(options.idempotencyKey);
    return this.request<Record<string, unknown>>({
      method: 'PUT',
      path: '/integrations/inventory/balances',
      body: input,
      idempotencyKey,
      requestId: options.requestId,
    });
  }

  /** `GET /api/v1/integrations/webhooks/subscriptions` (requires `webhooks.read`). */
  async listWebhookSubscriptions(
    params: { readonly limit?: number } & RequestOptions = {}
  ): Promise<{ readonly items: readonly WebhookSubscriptionView[] }> {
    const qs = new URLSearchParams();
    if (params.limit !== undefined) {
      if (!Number.isInteger(params.limit) || params.limit < 1 || params.limit > 100) {
        throw new Error('limit must be an integer between 1 and 100');
      }
      qs.set('limit', String(params.limit));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return this.request<{ readonly items: readonly WebhookSubscriptionView[] }>({
      method: 'GET',
      path: `/integrations/webhooks/subscriptions${suffix}`,
      requestId: params.requestId,
    });
  }

  /** `POST /api/v1/integrations/webhooks/subscriptions` (requires `webhooks.write` + `Idempotency-Key`). */
  async createWebhookSubscription(
    input: CreateWebhookSubscriptionInput,
    options: IdempotentRequestOptions
  ): Promise<WebhookSubscriptionView> {
    const idempotencyKey = validateIdempotencyKey(options.idempotencyKey);
    return this.request<WebhookSubscriptionView>({
      method: 'POST',
      path: '/integrations/webhooks/subscriptions',
      body: input,
      idempotencyKey,
      requestId: options.requestId,
    });
  }
}
