/**
 * @fileoverview Shared KEV revision and removal history metadata schema and
 * Markdown renderer for KEV tools, `cisa://kev/{cveId}`, and `cisa_list_reference`
 * (`topic: "sources"`).
 * @module mcp-server/schemas/kev-history
 */

import { z } from '@cyanheads/mcp-ts-core';
import { KEV_HISTORY_START, type KevHistoryMeta } from '@/services/kev-catalog/types.js';

/** Coverage window and staleness of the KEV revision and removal history. */
export const KevHistorySchema = z
  .object({
    start: z
      .literal(KEV_HISTORY_START)
      .describe(
        'Earliest UTC commit date covered by the KEV revision and removal history, YYYY-MM-DD.',
      ),
    through: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}$/)
      .describe('Latest UTC commit date processed from cisagov/kev-data, YYYY-MM-DD.'),
    stale: z
      .boolean()
      .describe(
        'True when the latest background history refresh failed or has more commits remaining to process.',
      ),
  })
  .describe('Coverage window and refresh status for the KEV revision and removal log.');

/** Render every `kevHistory` field and explain stale history coverage. */
export function renderKevHistory(history: KevHistoryMeta): string {
  const caveat = history.stale
    ? ' The latest history refresh did not complete; revisions and removals reflect the held history window.'
    : '';
  return `**KEV history:** ${history.start} through ${history.through}, stale: ${history.stale ? 'yes' : 'no'}.${caveat}`;
}
