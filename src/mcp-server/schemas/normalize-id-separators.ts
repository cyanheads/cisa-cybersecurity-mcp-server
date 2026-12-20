/**
 * @fileoverview Separator aliases for caller-supplied identifiers only.
 * @module mcp-server/schemas/normalize-id-separators
 */

/** Leave existing hyphens intact so doubled separators still fail the canonical pattern. */
export function normalizeIdSeparators(id: string): string {
  return id.replace(/[ _]+/g, '-');
}
