import { FerqoraApiError, FerqoraClient } from '@ferqora/sdk';

const SESSION_STORAGE_KEY = 'ferqora.admin.session.v1';

export function getApiBaseUrl(): string {
  const envBase = import.meta.env.VITE_FERQORA_API_BASE_URL as string | undefined;
  if (envBase && envBase.trim().length > 0) {
    return envBase.trim().replace(/\/+$/, '');
  }
  return '/api/v1';
}

/**
 * Reads the active staff session token from sessionStorage (tab-scoped, cleared on browser close).
 * Never stores credentials in URLs, localStorage, or console logs.
 */
export function getStoredSessionToken(): string | null {
  try {
    return window.sessionStorage.getItem(SESSION_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredSessionToken(token: string | null): void {
  try {
    if (token === null) {
      window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } else {
      window.sessionStorage.setItem(SESSION_STORAGE_KEY, token);
    }
  } catch {
    // Ignore storage unavailability in restricted contexts
  }
}

export function createIdempotencyKey(prefix = 'adm'): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}_${crypto.randomUUID()}`;
  }
  return `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;
}

export interface FormattedApiError {
  readonly status: number;
  readonly code: string;
  readonly message: string;
  readonly requestId: string;
  readonly isStepUpRequired: boolean;
  readonly isUnauthorized: boolean;
}

export function extractApiError(err: unknown): FormattedApiError {
  if (err instanceof FerqoraApiError) {
    const code = err.error?.code ?? 'API_ERROR';
    return {
      status: err.status,
      code,
      message: err.error?.message ?? err.message,
      requestId: err.error?.request_id ?? '',
      isStepUpRequired: code === 'STEP_UP_MFA_REQUIRED',
      isUnauthorized: err.status === 401,
    };
  }
  if (err instanceof Error) {
    return {
      status: 0,
      code: 'NETWORK_ERROR',
      message: err.message,
      requestId: '',
      isStepUpRequired: false,
      isUnauthorized: false,
    };
  }
  return {
    status: 0,
    code: 'UNKNOWN_ERROR',
    message: 'An unexpected error occurred',
    requestId: '',
    isStepUpRequired: false,
    isUnauthorized: false,
  };
}

export function createAdminSdkClient(
  bearerToken?: string | null,
  onUnauthorized?: () => void
): FerqoraClient {
  const token = bearerToken === undefined ? getStoredSessionToken() : bearerToken;
  const wrappedFetch: typeof fetch = async (input, init) => {
    const response = await fetch(input, init);
    if (response.status === 401 && onUnauthorized) {
      const urlStr = typeof input === 'string' ? input : input.toString();
      if (!urlStr.includes('/admin/auth/login') && !urlStr.includes('/admin/auth/mfa/verify')) {
        onUnauthorized();
      }
    }
    return response;
  };

  return new FerqoraClient({
    baseUrl: getApiBaseUrl(),
    ...(token ? { bearerToken: token } : {}),
    fetchImpl: wrappedFetch,
  });
}
