/**
 * @fileoverview Literal vendor and product matching and zero-hit diagnostics.
 * @module services/label-search
 */

import { validationError } from '@cyanheads/mcp-ts-core/errors';

/**
 * Keep punctuation and non-Latin text. Remove existing marks before NFKD to
 * avoid canonical reordering of arbitrarily long runs of combining characters.
 * The second pass removes marks introduced by decomposition.
 */
export function foldLabel(value: string): string {
  return value
    .replace(/\p{M}/gu, '')
    .normalize('NFKD')
    .toLowerCase()
    .replace(/\p{M}/gu, '')
    .replace(/ς/g, 'σ')
    .replace(/\p{Dash}/gu, '-')
    .replace(/[‘’‚‛]/g, "'")
    .replace(/[“”„‟]/g, '"')
    .replace(/\p{Zs}/gu, ' ');
}

/** An empty substring would select every definition, including unrelated models. */
export function labelNeedle(
  value: string,
  field: 'vendor' | 'product' | 'vendorProject' | 'productQuery',
): string {
  const needle = foldLabel(value);
  if (!needle.trim()) {
    throw validationError(`${field} is empty after folding accents and spaces.`, {
      reason: 'empty_search_text',
      field,
      recovery: {
        hint: `Use a label with at least two visible characters in ${field} or omit that filter.`,
      },
    });
  }
  return needle;
}

/** Rank original spellings by shared whole tokens, then record count, then label. */
export function rankLabels(
  value: string,
  counts: ReadonlyMap<string, number>,
  tokens: (value: string) => string[],
) {
  const wanted = new Set(tokens(foldLabel(value)));
  if (!wanted.size) return [];
  const labels = [];
  for (const [label, count] of counts) {
    const shared = new Set(tokens(foldLabel(label))).intersection(wanted).size;
    if (shared) labels.push({ label, count, shared });
  }
  return labels.sort(
    (a, b) => b.shared - a.shared || b.count - a.count || a.label.localeCompare(b.label, 'en'),
  );
}
