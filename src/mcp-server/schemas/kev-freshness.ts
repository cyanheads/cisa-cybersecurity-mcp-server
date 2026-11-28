/** @fileoverview Shared KEV freshness contract and text rendering. */

import { z } from '@cyanheads/mcp-ts-core';
import type { KevFreshness } from '@/services/kev-catalog/types.js';

/** Freshness of the KEV catalog used for a result or reported by source status. */
export const KevFreshnessSchema = z
  .object({
    lastAttemptedAt: z.iso
      .datetime()
      .nullable()
      .describe(
        'Start time of the latest completed, non-cancelled catalog check, or null before any check completes.',
      ),
    lastVerifiedAt: z.iso
      .datetime()
      .nullable()
      .describe(
        'Last successful verification by a valid feed response or conditional 304, or null before the first verified snapshot.',
      ),
    stale: z
      .boolean()
      .describe(
        'True when the last check failed and the server is using a previously verified snapshot.',
      ),
  })
  .describe('Verification status for the KEV snapshot.');

/** Render every freshness field and explain the scope of stale membership results. */
export function renderKevFreshness(freshness: KevFreshness): string {
  const caveat = freshness.stale
    ? ' The latest check failed. Membership reflects the held snapshot. Check cisa_list_reference with topic sources before relying on it as current.'
    : '';
  return `**KEV freshness:** last attempted ${freshness.lastAttemptedAt ?? 'never'}, last verified ${freshness.lastVerifiedAt ?? 'never'}, stale: ${freshness.stale ? 'yes' : 'no'}.${caveat}`;
}
