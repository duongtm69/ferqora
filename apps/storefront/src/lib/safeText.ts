/**
 * Strips any HTML tags/entities into clean plain-text paragraphs so product descriptions
 * and theme text NEVER require dangerouslySetInnerHTML.
 */
export function htmlToPlainParagraphs(raw?: string | null): readonly string[] {
  if (!raw || !raw.trim()) return [];
  const withBreaks = raw
    .replace(/<\/(p|div|li|h[1-6]|br)>/gi, '\n')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, '');
  const decoded = withBreaks
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, ' ');
  return decoded
    .split(/\n+/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/**
 * Validates that an image URL is safe to render in `<img src>` (strictly `https://` or relative `/`).
 * Blocks `javascript:`, `vbscript:`, `data:`, and protocol-relative `//`.
 */
export function safeImageUrl(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed.startsWith('https://')) return trimmed;
  if (trimmed.startsWith('/') && !trimmed.startsWith('//')) return trimmed;
  return null;
}

/**
 * Validates internal navigation paths (must start with `/` and never `//` or `javascript:`).
 */
export function safeInternalPath(raw?: string | null, fallback = '/products'): string {
  if (!raw) return fallback;
  const trimmed = raw.trim();
  if (trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.includes('<')) {
    return trimmed;
  }
  return fallback;
}
