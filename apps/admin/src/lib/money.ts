/**
 * Authoritative ISO 4217 Integer Minor-Unit Money Utilities for FERQORA Admin.
 * ZERO IEEE-754 floating-point arithmetic is used for monetary formatting or parsing.
 * Currency metadata is sourced from `@ferqora/sdk` (authoritative SIX ISO 4217 dataset).
 */

import {
  formatMinorUnitsDecimal,
  getCurrencyMinorUnits,
  parseDecimalToMinorUnits,
  validateCurrencyCode,
} from '@ferqora/sdk';

export function currencyMinorExponent(currency: string): number {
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

function groupDigits(digits: string, sep: string): string {
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, sep);
}

function adminPrefix(code: string, symbol: string): string {
  // Preserve legacy Admin convention for KWD ("KWD 1.250") and code-prefixed currencies.
  if (code === 'KWD' || symbol === code) {
    return `${code} `;
  }
  return symbol;
}

export interface AdminFormatMoneyOptions {
  /** Explicit BCP-47 display locale (defaults to `'en-US'`). Never alters transaction currency. */
  readonly locale?: string;
  /** When `true`, explicitly appends canonical ISO 4217 currency code if not already prefixed. */
  readonly showCurrencyCode?: boolean;
}

/**
 * Formats an exact integer minor-unit amount without floating-point math.
 * Example: formatMoney(14500, 'USD') => '$145.00'
 * Example: formatMoney(250000, 'VND') => '₫250,000'
 * Example: formatMoney(1250, 'KWD') => 'KWD 1.250'
 * Example: formatMoney(125050, 'EUR', { locale: 'de-DE', showCurrencyCode: true }) => '€1.250,50 EUR'
 */
export function formatMoney(
  amountMinor: number,
  currency: string,
  options?: AdminFormatMoneyOptions
): string {
  if (!Number.isSafeInteger(amountMinor)) {
    throw new RangeError(`Monetary amount must be a safe integer minor unit, got: ${amountMinor}`);
  }
  const meta = validateCurrencyCode(currency);
  const exp = meta.minor_units ?? 2;
  const locale = options?.locale ?? 'en-US';
  const { group, decimal } = resolveLocaleSeparators(locale);

  const raw = BigInt(amountMinor);
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const sign = negative ? '-' : '';
  const prefix = adminPrefix(meta.code, meta.symbol);
  const prefixHasCode = prefix === `${meta.code} `;

  let body: string;
  if (exp === 0) {
    body = `${sign}${prefix}${groupDigits(abs.toString(), group)}`;
  } else {
    const factor = 10n ** BigInt(exp);
    const whole = abs / factor;
    const frac = (abs % factor).toString().padStart(exp, '0');
    body = `${sign}${prefix}${groupDigits(whole.toString(), group)}${decimal}${frac}`;
  }

  if (options?.showCurrencyCode && !prefixHasCode) {
    return `${body} ${meta.code}`;
  }
  return body;
}

/**
 * Formats money with an unambiguous canonical ISO 4217 currency code for financial ledgers.
 */
export function formatMoneyWithCode(
  amountMinor: number,
  currency: string,
  locale = 'en-US'
): string {
  return formatMoney(amountMinor, currency, { locale, showCurrencyCode: true });
}

/**
 * Parses a decimal user input string (e.g. "145.50" for USD, "250000" for VND, "1.250" for KWD)
 * into an exact integer minor unit using string/BigInt manipulation (zero IEEE-754 rounding).
 * Rejects excess fractional precision (returns `null` rather than truncating).
 */
export function parseMoneyToMinor(rawInput: string, currency: string): number | null {
  const cleaned = rawInput.trim().replace(/,/g, '');
  if (!cleaned) return null;
  try {
    return parseDecimalToMinorUnits(cleaned, currency, { allowNegative: false });
  } catch {
    return null;
  }
}

export function formatMinorInputValue(amountMinor: number, currency: string): string {
  const abs = Math.abs(Math.trunc(amountMinor));
  return formatMinorUnitsDecimal(abs, currency);
}

export function formatDateTime(iso: string | null | undefined, timeZone?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  try {
    return new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      timeZone: timeZone || 'UTC',
      timeZoneName: 'short',
    }).format(d);
  } catch {
    return d.toISOString();
  }
}
