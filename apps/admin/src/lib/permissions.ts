/**
 * Permission helpers mirroring `crates/ferqora-identity::PermissionScope`.
 * NOTE: UI permission checks only tailor visibility and UX; backend RBAC remains authoritative.
 */

export type AdminPermission =
  | 'store.read'
  | 'store.manage'
  | 'staff.manage'
  | 'catalog.read'
  | 'catalog.write'
  | 'pricing.write'
  | 'promotions.write'
  | 'inventory.read'
  | 'inventory.write'
  | 'orders.read'
  | 'orders.write'
  | 'fulfillments.write'
  | 'returns.write'
  | 'refunds.approve'
  | 'customers.read'
  | 'customers.manage'
  | 'payments.manage'
  | 'themes.write'
  | 'apps.manage'
  | 'webhooks.read'
  | 'webhooks.write'
  | 'audit.read';

export function hasPermission(
  granted: readonly string[] | undefined,
  required?: AdminPermission | readonly AdminPermission[]
): boolean {
  if (!required) return true;
  if (!granted || granted.length === 0) return false;
  if (typeof required === 'string') {
    return granted.includes(required);
  }
  return required.some((perm) => granted.includes(perm));
}

/**
 * Checks that ALL specified permissions are present (AND semantics).
 * Use this instead of `hasPermission(granted, array)` which uses OR semantics.
 */
export function hasAllPermissions(
  granted: readonly string[] | undefined,
  required: readonly AdminPermission[]
): boolean {
  if (required.length === 0) return true;
  if (!granted || granted.length === 0) return false;
  return required.every((perm) => granted.includes(perm));
}

export interface PlatformReadinessSubject {
  readonly is_platform_admin?: boolean;
  readonly mfa_verified?: boolean;
  readonly permissions?: readonly string[];
}

/**
 * Exact frontend visibility/UX guard mirroring backend platform governance read authority:
 * - `user.is_platform_admin === true` (authoritative DB `users.is_platform_admin`)
 * - `user.mfa_verified === true`
 * - BOTH `audit.read` AND `store.manage` permissions present (`hasAllPermissions`)
 *
 * Backend RBAC remains authoritative on every `/api/v1/admin/readiness/*` call.
 */
export function canAccessPlatformReadiness(
  user: PlatformReadinessSubject | null | undefined
): boolean {
  if (!user) return false;
  return (
    user.is_platform_admin === true &&
    user.mfa_verified === true &&
    hasAllPermissions(user.permissions, ['audit.read', 'store.manage'])
  );
}

export function isStepUpFresh(stepUpVerifiedUntil: string | null | undefined): boolean {
  if (!stepUpVerifiedUntil) return false;
  const ts = Date.parse(stepUpVerifiedUntil);
  return !Number.isNaN(ts) && ts > Date.now() + 10_000;
}

export function stepUpRemainingMinutes(stepUpVerifiedUntil: string | null | undefined): number {
  if (!stepUpVerifiedUntil) return 0;
  const diffMs = Date.parse(stepUpVerifiedUntil) - Date.now();
  if (Number.isNaN(diffMs) || diffMs <= 0) return 0;
  return Math.ceil(diffMs / 60_000);
}
