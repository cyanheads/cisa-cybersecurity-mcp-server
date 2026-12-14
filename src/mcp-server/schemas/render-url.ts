/**
 * @fileoverview Markdown projection for URLs that serve as their own labels.
 * @module mcp-server/schemas/render-url
 */

import { escapeMarkdownInline, markdownLink } from '@cyanheads/mcp-ts-core/utils';

/** Preserve label whitespace, trim destinations, and print non-web references exactly once. */
export function renderUrl(value: string): string {
  const destination = value.trim();
  const protocol = URL.parse(destination)?.protocol;
  return (protocol === 'http:' || protocol === 'https:') && !/[\r\n]/.test(destination)
    ? markdownLink(value, destination)
    : escapeMarkdownInline(value);
}
