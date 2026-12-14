/**
 * @fileoverview Markdown for enrichment values shared across read tools.
 * @module mcp-server/schemas/render-enrichment
 */

import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import type { KevSnapshot } from '@/services/kev-catalog/types.js';

/** Catalog provenance shared by KEV lookups and searches. */
export function renderKevCatalog(
  catalog: Pick<KevSnapshot, 'catalogVersion' | 'dateReleased' | 'count' | 'fetchedAt'>,
): string {
  return `**Catalog:** ${escapeMarkdownInline(catalog.catalogVersion)} (released ${escapeMarkdownInline(catalog.dateReleased)}, ${catalog.count} entries, fetched ${catalog.fetchedAt})`;
}

/** Keep every line inside the notice blockquote. */
export function renderNotice(notice: string): string {
  return `> ${escapeMarkdownInline(notice).replaceAll('\n', '\n> ')}`;
}

/** Filter values are caller text, even when interpolated into a zero-hit result. */
export function renderAppliedFilters(filters: Record<string, string>): string {
  const entries = Object.entries(filters).map(
    ([key, value]) => `${key}=${escapeMarkdownInline(value)}`,
  );
  return `**Applied filters:** ${entries.join(', ') || 'none'}`;
}
