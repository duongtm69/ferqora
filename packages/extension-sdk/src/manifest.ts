/**
 * Extension manifest validation & compatibility checks mirroring
 * `crates/ferqora-extension::validate_app_manifest` and
 * `crates/ferqora-identity::PermissionScope::allowed_for_extension_app()`.
 */

export const EXTENSION_SCHEMA_VERSION = 1 as const;
export const EXTENSION_SDK_CONTRACT_MAJOR = 1 as const;
export const EXTENSION_SDK_CONTRACT_VERSION = '1.0.0' as const;
export const WEBHOOK_API_VERSION = '2026-01' as const;

export const ALLOWED_EXTENSION_PERMISSIONS = [
  'catalog.read',
  'catalog.write',
  'inventory.read',
  'inventory.write',
  'orders.read',
  'fulfillments.write',
  'customers.read',
  'webhooks.read',
  'webhooks.write',
] as const;

export type ExtensionPermissionScope = (typeof ALLOWED_EXTENSION_PERMISSIONS)[number];

export const ALLOWED_EXTENSION_PERMISSION_SET = new Set<string>(ALLOWED_EXTENSION_PERMISSIONS);

export const FORBIDDEN_ADMIN_PERMISSIONS = new Set<string>([
  'store.read',
  'store.manage',
  'staff.manage',
  'pricing.write',
  'orders.write',
  'returns.write',
  'refunds.approve',
  'promotions.write',
  'customers.manage',
  'themes.write',
  'apps.manage',
  'payments.manage',
  'audit.read',
]);

export const ALLOWED_WEBHOOK_EVENT_TYPES = [
  'product.published.v1',
  'order.placed.v1',
  'payment.captured.v1',
  'fulfillment.created.v1',
  'refund.succeeded.v1',
] as const;

export type WebhookEventType = (typeof ALLOWED_WEBHOOK_EVENT_TYPES)[number];

export const ALLOWED_WEBHOOK_EVENT_SET = new Set<string>(ALLOWED_WEBHOOK_EVENT_TYPES);

const APP_ID_RE = /^[a-z0-9_.-]{3,100}$/;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)$/;
const SAFE_PATH_RE = /^\/[a-zA-Z0-9/_-]{1,120}$/;

const ALLOWED_MANIFEST_KEYS = new Set<string>([
  'schema_version',
  'app_identifier',
  'name',
  'description',
  'version',
  'publisher',
  'license',
  'sdk_constraint',
  'ferqora_compatibility',
  'homepage_url',
  'permissions',
  'supported_events',
  'entrypoints',
  'config_schema',
  'admin_extensions',
  'theme_extensions',
]);

const FORBIDDEN_MARKUP_PATTERNS: readonly string[] = [
  '<script',
  '</script',
  '<iframe',
  'javascript:',
  'eval(',
  'new function(',
];

export type ExtensionValidationSeverity = 'error' | 'warning';

export interface ExtensionValidationIssue {
  readonly code: string;
  readonly path: string;
  readonly message: string;
  readonly severity: ExtensionValidationSeverity;
}

export interface ExtensionEntrypoints {
  readonly webhook_path: string;
  readonly health_path: string;
}

export interface ExtensionManifest {
  readonly schema_version: 1;
  readonly app_identifier: string;
  readonly name: string;
  readonly description: string;
  readonly version: string;
  readonly publisher: string;
  readonly license: string;
  readonly sdk_constraint: string;
  readonly ferqora_compatibility?: string;
  readonly homepage_url?: string;
  readonly permissions: readonly ExtensionPermissionScope[];
  readonly supported_events: readonly WebhookEventType[];
  readonly entrypoints?: ExtensionEntrypoints;
  readonly config_schema?: Record<string, unknown>;
  readonly admin_extensions?: readonly Record<string, unknown>[];
  readonly theme_extensions?: readonly Record<string, unknown>[];
}

export interface ExtensionValidationOutcome {
  readonly valid: boolean;
  readonly errors: readonly ExtensionValidationIssue[];
  readonly warnings: readonly ExtensionValidationIssue[];
}

export interface ExtensionCompatibilityResult {
  readonly compatible: boolean;
  readonly sdkConstraint: string;
  readonly contractVersion: string;
  readonly issue?: ExtensionValidationIssue;
}

export interface InstallAppRequestPayload {
  readonly app_identifier: string;
  readonly name: string;
  readonly description: string;
  readonly version: string;
  readonly publisher: string;
  readonly sdk_constraint: string;
  readonly permissions: readonly ExtensionPermissionScope[];
  readonly supported_events: readonly WebhookEventType[];
  readonly admin_extensions: readonly Record<string, unknown>[];
  readonly theme_extensions: readonly Record<string, unknown>[];
}

export class ExtensionValidationError extends Error {
  public readonly issues: readonly ExtensionValidationIssue[];

  constructor(message: string, issues: readonly ExtensionValidationIssue[]) {
    super(message);
    this.name = 'ExtensionValidationError';
    this.issues = issues;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function scanUnsafeValues(val: unknown, path: string, errors: ExtensionValidationIssue[], depth = 0): void {
  if (depth > 8) {
    errors.push({
      code: 'MANIFEST_DEPTH_EXCEEDED',
      path,
      message: 'Manifest nesting depth exceeds maximum (8)',
      severity: 'error',
    });
    return;
  }
  if (typeof val === 'string') {
    const lower = val.toLowerCase();
    for (const pat of FORBIDDEN_MARKUP_PATTERNS) {
      if (lower.includes(pat)) {
        errors.push({
          code: 'UNSAFE_EXTENSION_MANIFEST_VALUE',
          path,
          message: `Manifest value contains forbidden executable pattern '${pat}'`,
          severity: 'error',
        });
      }
    }
    return;
  }
  if (Array.isArray(val)) {
    val.forEach((item, idx) => scanUnsafeValues(item, `${path}[${idx}]`, errors, depth + 1));
    return;
  }
  if (isPlainObject(val)) {
    for (const [k, v] of Object.entries(val)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
        errors.push({
          code: 'UNSAFE_EXTENSION_MANIFEST_KEY',
          path: `${path}.${k}`,
          message: `Forbidden property key '${k}'`,
          severity: 'error',
        });
      }
      scanUnsafeValues(v, `${path}.${k}`, errors, depth + 1);
    }
  }
}

/**
 * Checks whether `sdk_constraint` targets FERQORA Extension SDK contract v1.x.
 */
export function checkExtensionCompatibility(sdkConstraint: string): ExtensionCompatibilityResult {
  const c = typeof sdkConstraint === 'string' ? sdkConstraint.trim() : '';
  if (!c || c === '*') {
    return {
      compatible: false,
      sdkConstraint: c,
      contractVersion: EXTENSION_SDK_CONTRACT_VERSION,
      issue: {
        code: 'UNSUPPORTED_SDK_CONSTRAINT',
        path: 'manifest.sdk_constraint',
        message: "Wildcard or empty sdk_constraint is forbidden; pin to ^1.0.0",
        severity: 'error',
      },
    };
  }
  const stripped = c.replace(/^[~^]/, '').replace(/^v/, '');
  const m = SEMVER_RE.exec(stripped);
  if (!m) {
    return {
      compatible: false,
      sdkConstraint: c,
      contractVersion: EXTENSION_SDK_CONTRACT_VERSION,
      issue: {
        code: 'INVALID_SDK_CONSTRAINT',
        path: 'manifest.sdk_constraint',
        message: `sdk_constraint '${c}' must use MAJOR.MINOR.PATCH (optional ^ or ~)`,
        severity: 'error',
      },
    };
  }
  if (Number(m[1]) !== EXTENSION_SDK_CONTRACT_MAJOR) {
    return {
      compatible: false,
      sdkConstraint: c,
      contractVersion: EXTENSION_SDK_CONTRACT_VERSION,
      issue: {
        code: 'UNSUPPORTED_SDK_CONSTRAINT',
        path: 'manifest.sdk_constraint',
        message: `sdk_constraint '${c}' is incompatible with FERQORA Extension SDK v${EXTENSION_SDK_CONTRACT_VERSION}`,
        severity: 'error',
      },
    };
  }
  return {
    compatible: true,
    sdkConstraint: c,
    contractVersion: EXTENSION_SDK_CONTRACT_VERSION,
  };
}

/**
 * Strictly validates an extension manifest (`ferqora.extension.json`) against FERQORA v1 rules.
 * Note: Static manifest validation confirms schema and least-privilege compliance; it does NOT
 * prove runtime integration behavior against a live server.
 */
export function validateExtensionManifest(input: unknown): ExtensionValidationOutcome {
  const errors: ExtensionValidationIssue[] = [];
  const warnings: ExtensionValidationIssue[] = [];

  if (!isPlainObject(input)) {
    return {
      valid: false,
      errors: [
        {
          code: 'INVALID_EXTENSION_MANIFEST',
          path: 'manifest',
          message: 'Extension manifest must be a JSON object',
          severity: 'error',
        },
      ],
      warnings: [],
    };
  }

  for (const key of Object.keys(input)) {
    if (!ALLOWED_MANIFEST_KEYS.has(key)) {
      errors.push({
        code: 'UNKNOWN_MANIFEST_FIELD',
        path: `manifest.${key}`,
        message: `Unsupported field '${key}' in extension manifest`,
        severity: 'error',
      });
    }
  }

  if (input['schema_version'] !== EXTENSION_SCHEMA_VERSION) {
    errors.push({
      code: 'UNSUPPORTED_EXTENSION_SCHEMA_VERSION',
      path: 'manifest.schema_version',
      message: `schema_version must be ${EXTENSION_SCHEMA_VERSION}`,
      severity: 'error',
    });
  }

  const appId = typeof input['app_identifier'] === 'string' ? input['app_identifier'].trim() : '';
  if (!APP_ID_RE.test(appId)) {
    errors.push({
      code: 'INVALID_APP_IDENTIFIER',
      path: 'manifest.app_identifier',
      message: `app_identifier '${appId}' must match ^[a-z0-9_.-]{3,100}$`,
      severity: 'error',
    });
  }

  const name = typeof input['name'] === 'string' ? input['name'].trim() : '';
  if (name.length === 0 || name.length > 120 || name.includes('<') || name.includes('>')) {
    errors.push({
      code: 'INVALID_APP_NAME',
      path: 'manifest.name',
      message: 'App name must be 1..=120 characters without HTML markup',
      severity: 'error',
    });
  }

  const description = typeof input['description'] === 'string' ? input['description'].trim() : null;
  if (description === null || description.length > 500 || description.toLowerCase().includes('<script')) {
    errors.push({
      code: 'INVALID_APP_DESCRIPTION',
      path: 'manifest.description',
      message: 'App description must be a string <= 500 characters without executable markup',
      severity: 'error',
    });
  }

  const version = typeof input['version'] === 'string' ? input['version'].trim() : '';
  if (!SEMVER_RE.test(version)) {
    errors.push({
      code: 'INVALID_APP_VERSION',
      path: 'manifest.version',
      message: `App version '${version}' must use MAJOR.MINOR.PATCH`,
      severity: 'error',
    });
  }

  const publisher = typeof input['publisher'] === 'string' ? input['publisher'].trim() : '';
  if (publisher.length === 0 || publisher.length > 120) {
    errors.push({
      code: 'INVALID_APP_PUBLISHER',
      path: 'manifest.publisher',
      message: 'App publisher must be 1..=120 characters',
      severity: 'error',
    });
  }

  const license = typeof input['license'] === 'string' ? input['license'].trim() : '';
  if (license.length === 0 || license.length > 64) {
    errors.push({
      code: 'INVALID_APP_LICENSE',
      path: 'manifest.license',
      message: 'App license must be a valid SPDX identifier (1..=64 chars)',
      severity: 'error',
    });
  }

  const compat = checkExtensionCompatibility(
    typeof input['sdk_constraint'] === 'string' ? input['sdk_constraint'] : ''
  );
  if (!compat.compatible && compat.issue) {
    errors.push(compat.issue);
  }

  if (input['ferqora_compatibility'] !== undefined) {
    const fc = typeof input['ferqora_compatibility'] === 'string' ? input['ferqora_compatibility'].trim() : '';
    const stripped = fc.replace(/^[~^]/, '').replace(/^v/, '');
    if (!SEMVER_RE.test(stripped)) {
      errors.push({
        code: 'INVALID_FERQORA_COMPATIBILITY',
        path: 'manifest.ferqora_compatibility',
        message: `ferqora_compatibility '${fc}' must use MAJOR.MINOR.PATCH (optional ^ or ~)`,
        severity: 'error',
      });
    }
  }

  if (input['homepage_url'] !== undefined) {
    const hp = typeof input['homepage_url'] === 'string' ? input['homepage_url'].trim() : '';
    if (!hp.startsWith('https://')) {
      errors.push({
        code: 'INVALID_HOMEPAGE_URL',
        path: 'manifest.homepage_url',
        message: 'homepage_url must start with https://',
        severity: 'error',
      });
    }
  }

  // Permissions (least privilege)
  const rawPerms = input['permissions'];
  if (!Array.isArray(rawPerms) || rawPerms.length === 0) {
    errors.push({
      code: 'EMPTY_APP_PERMISSIONS',
      path: 'manifest.permissions',
      message: 'At least one explicit least-privilege permission scope is required',
      severity: 'error',
    });
  } else {
    const seen = new Set<string>();
    rawPerms.forEach((raw, idx) => {
      const scope = typeof raw === 'string' ? raw.trim() : '';
      if (FORBIDDEN_ADMIN_PERMISSIONS.has(scope)) {
        errors.push({
          code: 'SCOPE_FORBIDDEN_FOR_EXTENSION_APP',
          path: `manifest.permissions[${idx}]`,
          message: `Privileged staff/admin scope '${scope}' cannot be granted to an extension app`,
          severity: 'error',
        });
      } else if (!ALLOWED_EXTENSION_PERMISSION_SET.has(scope)) {
        errors.push({
          code: 'UNDECLARED_OR_UNKNOWN_APP_SCOPE',
          path: `manifest.permissions[${idx}]`,
          message: `Unknown or undeclared app permission scope '${String(raw)}'`,
          severity: 'error',
        });
      } else if (seen.has(scope)) {
        errors.push({
          code: 'DUPLICATE_APP_SCOPE',
          path: `manifest.permissions[${idx}]`,
          message: `Duplicate permission scope '${scope}'`,
          severity: 'error',
        });
      } else {
        seen.add(scope);
      }
    });

    if (seen.size > 4) {
      warnings.push({
        code: 'BROAD_EXTENSION_PERMISSIONS',
        path: 'manifest.permissions',
        message: `Extension requests ${seen.size} scopes; verify least privilege and drop unused scopes`,
        severity: 'warning',
      });
    }
  }

  // Supported webhook events
  const rawEvents = input['supported_events'];
  if (!Array.isArray(rawEvents)) {
    errors.push({
      code: 'INVALID_SUPPORTED_EVENTS',
      path: 'manifest.supported_events',
      message: 'supported_events must be an array of allowlisted webhook event types',
      severity: 'error',
    });
  } else {
    const seenEv = new Set<string>();
    rawEvents.forEach((raw, idx) => {
      const ev = typeof raw === 'string' ? raw.trim() : '';
      if (!ALLOWED_WEBHOOK_EVENT_SET.has(ev)) {
        errors.push({
          code: 'UNSUPPORTED_WEBHOOK_EVENT_TYPE',
          path: `manifest.supported_events[${idx}]`,
          message: `Unsupported webhook event type '${String(raw)}'; allowed: ${ALLOWED_WEBHOOK_EVENT_TYPES.join(', ')}`,
          severity: 'error',
        });
      } else if (seenEv.has(ev)) {
        errors.push({
          code: 'DUPLICATE_WEBHOOK_EVENT_TYPE',
          path: `manifest.supported_events[${idx}]`,
          message: `Duplicate webhook event type '${ev}'`,
          severity: 'error',
        });
      } else {
        seenEv.add(ev);
      }
    });
  }

  // Entrypoints
  if (input['entrypoints'] !== undefined) {
    const ep = input['entrypoints'];
    if (!isPlainObject(ep)) {
      errors.push({
        code: 'INVALID_ENTRYPOINTS',
        path: 'manifest.entrypoints',
        message: 'entrypoints must be an object with webhook_path and health_path',
        severity: 'error',
      });
    } else {
      for (const k of Object.keys(ep)) {
        if (k !== 'webhook_path' && k !== 'health_path') {
          errors.push({
            code: 'UNKNOWN_ENTRYPOINT_FIELD',
            path: `manifest.entrypoints.${k}`,
            message: `Unsupported entrypoint key '${k}'`,
            severity: 'error',
          });
        }
      }
      const wp = typeof ep['webhook_path'] === 'string' ? ep['webhook_path'] : '';
      const hp = typeof ep['health_path'] === 'string' ? ep['health_path'] : '';
      if (!SAFE_PATH_RE.test(wp) || wp.includes('..')) {
        errors.push({
          code: 'INVALID_WEBHOOK_PATH',
          path: 'manifest.entrypoints.webhook_path',
          message: 'webhook_path must be a safe relative HTTP path starting with /',
          severity: 'error',
        });
      }
      if (!SAFE_PATH_RE.test(hp) || hp.includes('..')) {
        errors.push({
          code: 'INVALID_HEALTH_PATH',
          path: 'manifest.entrypoints.health_path',
          message: 'health_path must be a safe relative HTTP path starting with /',
          severity: 'error',
        });
      }
    }
  } else {
    warnings.push({
      code: 'MISSING_ENTRYPOINTS',
      path: 'manifest.entrypoints',
      message: 'Consider declaring entrypoints.webhook_path and entrypoints.health_path for operational clarity',
      severity: 'warning',
    });
  }

  if (input['config_schema'] !== undefined && !isPlainObject(input['config_schema'])) {
    errors.push({
      code: 'INVALID_CONFIG_SCHEMA',
      path: 'manifest.config_schema',
      message: 'config_schema must be a JSON object',
      severity: 'error',
    });
  }

  if (input['admin_extensions'] !== undefined && !Array.isArray(input['admin_extensions'])) {
    errors.push({
      code: 'INVALID_ADMIN_EXTENSIONS',
      path: 'manifest.admin_extensions',
      message: 'admin_extensions must be an array',
      severity: 'error',
    });
  }

  if (input['theme_extensions'] !== undefined && !Array.isArray(input['theme_extensions'])) {
    errors.push({
      code: 'INVALID_THEME_EXTENSIONS',
      path: 'manifest.theme_extensions',
      message: 'theme_extensions must be an array',
      severity: 'error',
    });
  }

  scanUnsafeValues(input, 'manifest', errors);

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

/**
 * Parses and validates raw JSON text or an object into a typed `ExtensionManifest`.
 */
export function parseExtensionManifest(raw: string | unknown): ExtensionManifest {
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new ExtensionValidationError('Malformed JSON in extension manifest', [
        {
          code: 'INVALID_EXTENSION_JSON',
          path: 'manifest',
          message: err instanceof Error ? err.message : 'Invalid JSON',
          severity: 'error',
        },
      ]);
    }
  }
  const outcome = validateExtensionManifest(parsed);
  if (!outcome.valid) {
    throw new ExtensionValidationError(
      `Invalid extension manifest: ${outcome.errors.map((e) => `${e.path}: ${e.message}`).join('; ')}`,
      outcome.errors
    );
  }
  return parsed as ExtensionManifest;
}

/**
 * Produces the exact request payload accepted by `POST /api/v1/admin/apps`.
 */
export function prepareAppInstallPayload(manifest: ExtensionManifest): InstallAppRequestPayload {
  const outcome = validateExtensionManifest(manifest);
  if (!outcome.valid) {
    throw new ExtensionValidationError(
      `Invalid extension manifest: ${outcome.errors.map((e) => `${e.path}: ${e.message}`).join('; ')}`,
      outcome.errors
    );
  }
  return {
    app_identifier: manifest.app_identifier.trim(),
    name: manifest.name.trim(),
    description: manifest.description.trim(),
    version: manifest.version.trim(),
    publisher: manifest.publisher.trim(),
    sdk_constraint: manifest.sdk_constraint.trim(),
    permissions: [...manifest.permissions],
    supported_events: [...manifest.supported_events],
    admin_extensions: manifest.admin_extensions ? [...manifest.admin_extensions] : [],
    theme_extensions: manifest.theme_extensions ? [...manifest.theme_extensions] : [],
  };
}
