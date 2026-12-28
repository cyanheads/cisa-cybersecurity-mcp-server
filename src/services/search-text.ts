/**
 * @fileoverview The ceiling on caller-supplied free text before it reaches a
 * query engine.
 *
 * `cisa_search_ics_advisories` turns `q` into an FTS5 `MATCH` expression and
 * `vendor`/`product` into folded substring needles, and
 * `cisa_search_kev` tokenizes `nameContains` against every record in
 * the catalog snapshot, so the work a single call costs scales with the length of
 * the string it was handed. The input schemas set a minimum but no maximum — a maximum
 * belongs at the sink that does the work, where it holds for every caller of the
 * function rather than only for the one tool whose schema declares it.
 * @module services/search-text
 */

import { validationError } from '@cyanheads/mcp-ts-core/errors';

/**
 * Characters a free-text search value may carry. Generous against real queries —
 * a vendor, product, or title phrase is a handful of words — and small enough
 * that the tokenized work stays bounded.
 */
export const MAX_SEARCH_TEXT_LENGTH = 512;

/**
 * Reject a free-text search value longer than {@link MAX_SEARCH_TEXT_LENGTH}.
 * Loud rather than truncating: a silently shortened query answers a narrower
 * question than the one asked, and the caller would have no way to tell.
 */
export function assertSearchTextLength(value: string, field: string): void {
  if (value.length <= MAX_SEARCH_TEXT_LENGTH) return;
  throw validationError(
    `${field} is ${value.length} characters; the limit is ${MAX_SEARCH_TEXT_LENGTH} characters. Reduce it to the terms you want to match and call this tool again.`,
    {
      reason: 'search_text_too_long',
      field,
      length: value.length,
      limit: MAX_SEARCH_TEXT_LENGTH,
      recovery: {
        hint: `Shorten ${field} to at most ${MAX_SEARCH_TEXT_LENGTH} characters, then call this tool again.`,
      },
    },
  );
}

/** Pure ASCII-letter words of three or more letters eligible for singular/plural pairing. */
const PURE_ASCII_WORD = /^[A-Za-z]{3,}$/;

/**
 * Technical terms and common words whose trailing `-s` is not a plural of the
 * shorter form (or whose singular is an unrelated term). Neither side pairs with the other.
 */
const UNPAIRED_NUMBER_WORDS = new Set([
  'http',
  'https',
  'new',
  'news',
  'window',
  'windows',
  'bio',
  'bios',
  'rto',
  'rtos',
  'dtl',
  'dtls',
  'fip',
  'fips',
  'doe',
  'does',
  'thu',
  'thus',
]);

const isAsciiVowel = (code: number): boolean =>
  code === 97 || code === 101 || code === 105 || code === 111 || code === 117;

/**
 * Pair a pure ASCII-letter word (`>= 3` letters) with its regular English
 * singular or plural form, returning canonically sorted distinct lowercase forms.
 *
 * Identifiers, digits, punctuation, non-ASCII words, and tokens shorter than
 * three letters return `[token]` unchanged. Three-letter words ending in `-s`
 * (`UPS`, `DCS`, `SIS`, `XSS`, `DoS`, `iOS`, `PoS`, `CAS`, `BAS`) and terms in
 * {@link UNPAIRED_NUMBER_WORDS} stay single-form (`[lower]`) so acronyms are
 * neither shortened nor falsely paired with unrelated `-ses` words (`cases`,
 * `poses`, `bases`, `doses`). Strictly linear in `token.length`.
 */
export function wordNumberVariants(token: string): readonly string[] {
  if (!PURE_ASCII_WORD.test(token)) return [token];
  const lower = token.toLowerCase();
  if (UNPAIRED_NUMBER_WORDS.has(lower)) return [lower];
  if (lower.length === 3 && lower.endsWith('s')) return [lower];

  let other: string;
  if (lower.endsWith('ss')) {
    other = `${lower}es`;
  } else if (
    lower.length >= 4 &&
    lower.endsWith('ies') &&
    !isAsciiVowel(lower.charCodeAt(lower.length - 4))
  ) {
    other = `${lower.slice(0, -3)}y`;
  } else if (
    lower.length >= 5 &&
    (lower.endsWith('sses') ||
      lower.endsWith('xes') ||
      lower.endsWith('ches') ||
      lower.endsWith('shes'))
  ) {
    other = lower.slice(0, -2);
  } else if (lower.length >= 4 && lower.endsWith('s')) {
    other = lower.slice(0, -1);
  } else if (lower.endsWith('y') && !isAsciiVowel(lower.charCodeAt(lower.length - 2))) {
    other = `${lower.slice(0, -1)}ies`;
  } else if (lower.endsWith('x') || lower.endsWith('ch') || lower.endsWith('sh')) {
    other = `${lower}es`;
  } else {
    other = `${lower}s`;
  }

  if (UNPAIRED_NUMBER_WORDS.has(other)) return [lower];
  return lower < other ? [lower, other] : [other, lower];
}
