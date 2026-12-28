/**
 * @fileoverview `cisa://kev/{cveId}` — one KEV catalog entry, in the same shape a
 * `cisa_check_cve_status` result carries. Fully covered by that tool, so a
 * tool-only client loses nothing.
 * @module mcp-server/resources/definitions/kev-entry.resource
 */

import { resource, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { KevFreshnessSchema } from '@/mcp-server/schemas/kev-freshness.js';
import { KevHistorySchema } from '@/mcp-server/schemas/kev-history.js';
import {
  CveIdInputSchema,
  KevRecordSchema,
  toKevRecordOutput,
  toRemovedKevOutput,
} from '@/mcp-server/schemas/kev-record.js';
import { getKevCatalog } from '@/services/kev-catalog/kev-catalog-service.js';
import { getKevHistory } from '@/services/kev-catalog/kev-history-service.js';

/** Entries surfaced by `list()` and the maximum completion suggestions. */
const LIST_LIMIT = 30;
const COMPLETION_LIMIT = 100;
const TITLE = 'KEV catalog entry';

export const kevEntryResource = resource('cisa://kev/{cveId}', {
  name: 'kev-entry',
  title: TITLE,
  description:
    'One entry from the CISA Known Exploited Vulnerabilities catalog, addressed by CVE ID, with its federal remediation deadline, directive, ransomware and forensic-triage flags, references from the entry notes, post-addition revisions since 2025-01-27, catalog freshness, and history coverage. Entries removed from the catalog return inKev false with removedOn, lastDueDate, and prior revisions rather than not found. Listing returns the 30 most recently added entries.',
  mimeType: 'application/json',
  /* Verification can change on any refresh, independently of the entry. */
  cacheHint: { ttlMs: 0, cacheScope: 'private' },

  params: z.object({
    cveId: CveIdInputSchema.describe(
      'The CVE identifier to look up, e.g. CVE-2025-39964. Case and surrounding whitespace are normalized. Spaces (%20) or underscores can replace hyphens.',
    ),
  }),

  output: KevRecordSchema.extend({
    kevFreshness: KevFreshnessSchema,
    kevHistory: KevHistorySchema,
  }).describe(
    'One KEV entry (current or removed since 2025-01-27) with catalog verification and history coverage status.',
  ),

  errors: [
    {
      reason: 'kev_entry_not_found',
      code: JsonRpcErrorCode.NotFound,
      when: 'A valid CVE ID is absent from the held KEV catalog snapshot and has no recorded removal in the tracked KEV history.',
      retryable: false,
      recovery:
        'Call cisa_check_cve_status for batch membership or cisa_get_ssvc for additional evidence about the CVE.',
    },
    {
      reason: 'catalog_unavailable',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'No KEV catalog snapshot is held and the fetch from cisa.gov failed.',
      retryable: true,
      thrownBy: 'service',
      recovery:
        'Call cisa_list_reference with topic sources to check the catalog state, then retry this resource read.',
    },
  ],

  async handler(params, ctx) {
    const catalog = getKevCatalog();
    const { snapshot, kevFreshness } = await catalog.view(ctx);
    const history = getKevHistory();
    const kevHistory = history.meta();
    const { cveId } = params;
    const record = snapshot.byId.get(cveId);
    if (record) {
      return {
        ...toKevRecordOutput(record, catalog.asOf(), history.revisionsFor(cveId)),
        kevFreshness,
        kevHistory,
      };
    }
    const removed = history.removedEntry(cveId);
    if (removed) {
      return {
        ...toRemovedKevOutput(removed, history.revisionsFor(cveId)),
        kevFreshness,
        kevHistory,
      };
    }
    throw ctx.fail(
      'kev_entry_not_found',
      `${cveId} is absent from the held KEV snapshot and has no recorded removal since ${kevHistory.start}. Absence is not a statement about severity — KEV lists only vulnerabilities CISA has confirmed are exploited in the wild.${kevFreshness.stale ? ' The latest catalog check failed. This snapshot cannot confirm current absence.' : ''}`,
      { cveId, kevFreshness, kevHistory },
    );
  },

  list: () => {
    const snapshot = getKevCatalog().currentSnapshot();
    const recent = snapshot ? snapshot.byDateAdded.slice(-LIST_LIMIT).reverse() : [];
    return {
      resources: recent.map((record) => ({
        uri: `cisa://kev/${record.cveId}`,
        name: `${record.cveId} — ${record.vulnerabilityName}`,
        mimeType: 'application/json',
      })),
    };
  },

  complete: {
    cveId: (partial) => {
      const snapshot = getKevCatalog().currentSnapshot();
      if (!snapshot) return [];
      const prefix = partial.trim().toUpperCase();
      const matches: string[] = [];
      for (const cveId of snapshot.byId.keys()) {
        if (cveId.startsWith(prefix)) matches.push(cveId);
        if (matches.length >= COMPLETION_LIMIT) break;
      }
      return matches;
    },
  },
});
