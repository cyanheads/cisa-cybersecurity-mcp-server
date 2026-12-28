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

/** Maximum ranked label suggestions returned per zero-hit filter. */
export const MAX_LABEL_SUGGESTIONS = 10;

/** One ranked label suggestion with its scope count and shared-token count. */
export interface RankedLabel {
  count: number;
  label: string;
  shared: number;
}

/** Top-ranked label suggestions plus the total matching candidate count before capping. */
export interface RankedLabels {
  labels: RankedLabel[];
  total: number;
}

/**
 * Rank original spellings by shared whole tokens, then record count, then label.
 * Returns at most {@link MAX_LABEL_SUGGESTIONS} labels alongside the total matching count.
 */
export function rankLabels(
  value: string,
  counts: ReadonlyMap<string, number>,
  tokens: (value: string) => string[],
): RankedLabels {
  const wanted = new Set(tokens(foldLabel(value)));
  if (!wanted.size) return { labels: [], total: 0 };
  const labels: RankedLabel[] = [];
  for (const [label, count] of counts) {
    const shared = new Set(tokens(foldLabel(label))).intersection(wanted).size;
    if (shared) labels.push({ label, count, shared });
  }
  labels.sort(
    (a, b) => b.shared - a.shared || b.count - a.count || a.label.localeCompare(b.label, 'en'),
  );
  return { labels: labels.slice(0, MAX_LABEL_SUGGESTIONS), total: labels.length };
}

/**
 * Overflow sentence when matching label candidates exceed the returned cap.
 * Returns `undefined` when every matching label was already listed.
 */
export function labelOverflowNotice(
  shown: number,
  total: number,
  field: 'vendor' | 'vendorProject' | 'product',
): string | undefined {
  const more = total - shown;
  if (more <= 0) return undefined;
  const count = more.toLocaleString('en-US');
  const hint = field === 'product' ? ' (a model or family word)' : '';
  return more === 1
    ? `1 more label shares a word; search a shorter part of the name${hint} to match it.`
    : `${count} more labels share a word; search a shorter part of the name${hint} to match them.`;
}
