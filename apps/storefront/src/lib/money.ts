/**
 * Authoritative ISO 4217 Integer Minor-Unit Money Utilities for FERQORA Storefront.
 * ZERO IEEE-754 floating-point arithmetic is used for monetary formatting or discount math.
 * Display locale NEVER infers merchant legal market or mutates the authoritative transaction currency.
 */

import {
  getCurrencyMinorUnits,
  validateCurrencyCode,
  type CurrencyCode,
  type Money,
} from '@ferqora/sdk';

export function currencyMinorDigits(currency: CurrencyCode): number {
  return getCurrencyMinorUnits(currency);
}

function resolveLocaleSeparators(locale: string): { group: string; decimal: string } {
  try {
    const parts = new Intl.NumberFormat(locale, {
      useGrouping: true,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    }).formatToParts(1234567.89);
    const group = parts.find((p) => p.type === 'group')?.value ?? ',';
    const decimal = parts.find((p) => p.type === 'decimal')?.value ?? '.';
    return { group, decimal };
  } catch {
    return { group: ',', decimal: '.' };
  }
}

function groupDigits(digits: string, separator: string): string {
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, separator);
}

export interface StorefrontMoneyFormatOptions {
  /** When `true`, unambiguously displays the canonical ISO 4217 code alongside the symbol. */
  readonly showCurrencyCode?: boolean;
}

/**
 * Formats integer minor units strictly using BigInt integer arithmetic with zero
 * floating-point conversion errors and authoritative ISO 4217 minor-unit metadata.
 * Locale controls grouping/decimal separators ONLY — never changes `money.currency`.
 */
export function formatMoney(
  money: Money | null | undefined,
  locale = 'en-US',
  options?: StorefrontMoneyFormatOptions
): string {
  if (!money) return '—';
  if (!Number.isSafeInteger(money.amount_minor)) {
    throw new RangeError(
      `Monetary amount_minor must be a safe integer, got: ${String(money.amount_minor)}`
    );
  }
  const meta = validateCurrencyCode(money.currency);
  const digits = meta.minor_units ?? 2;
  const { group, decimal } = resolveLocaleSeparators(locale);

  const raw = BigInt(money.amount_minor);
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const factor = 10n ** BigInt(digits);
  const major = abs / factor;
  const minor = abs % factor;

  const groupedMajor = groupDigits(major.toString(), group);
  const fractional = digits > 0 ? `${decimal}${minor.toString().padStart(digits, '0')}` : '';
  const sign = negative ? '-' : '';

  let formatted: string;
  let alreadyHasCode = false;

  if (meta.code === 'VND') {
    const vndGroup = locale.toLowerCase().startsWith('vi') ? '.' : group;
    const vndMajor = groupDigits(major.toString(), vndGroup);
    formatted = `${sign}${vndMajor} ₫`;
  } else if (meta.code === 'KWD') {
    formatted = `${sign}KD ${groupedMajor}${fractional}`;
  } else if (meta.symbol !== meta.code) {
    formatted = `${sign}${meta.symbol}${groupedMajor}${fractional}`;
  } else {
    formatted = `${sign}${meta.code} ${groupedMajor}${fractional}`;
    alreadyHasCode = true;
  }

  if (options?.showCurrencyCode && !alreadyHasCode) {
    return `${formatted} ${meta.code}`;
  }
  return formatted;
}

/**
 * Unambiguous display + transaction currency formatting for checkout totals, order
 * summaries, and receipts (always displays the canonical ISO 4217 currency code).
 */
export function formatTransactionMoney(
  money: Money | null | undefined,
  locale = 'en-US'
): string {
  return formatMoney(money, locale, { showCurrencyCode: true });
}

/**
 * Computes exact integer percentage savings badge (e.g. "Save 12%") using pure BigInt
 * half-up division (zero IEEE-754 floating-point math).
 */
export function computeDiscountPercent(price: Money, compareAt?: Money | null): number | null {
  if (!compareAt || compareAt.currency !== price.currency) return null;
  if (!Number.isSafeInteger(price.amount_minor) || !Number.isSafeInteger(compareAt.amount_minor)) {
    return null;
  }
  if (compareAt.amount_minor <= price.amount_minor || compareAt.amount_minor <= 0) return null;
  const diff = BigInt(compareAt.amount_minor) - BigInt(price.amount_minor);
  const denom = BigInt(compareAt.amount_minor);
  // Exact half-up rounding of (diff * 100) / denom:
  const numerator = diff * 100n;
  const q = numerator / denom;
  const r = numerator % denom;
  const rounded = r >= denom - r ? q + 1n : q;
  const pct = Number(rounded);
  return pct > 0 ? pct : null;
}
