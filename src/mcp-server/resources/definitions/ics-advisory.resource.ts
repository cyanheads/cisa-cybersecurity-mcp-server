/**
 * @fileoverview `cisa://advisory/{advisoryId}` — one flattened ICS advisory,
 * carrying the identical outline-on-overflow treatment `cisa_get_advisory`
 * applies on a no-`sections` call.
 *
 * Nothing about reading an advisory through a resource template makes a 1.38 MB,
 * 585-product document cheaper to hand back whole, and a resource client has no
 * section or product selectors to opt out with — so a caller who lands on the
 * outline arm follows up with `cisa_get_advisory` to name the sections, or the
 * vulnerability CVE IDs, it needs. The outline lists both.
 * @module mcp-server/resources/definitions/ics-advisory.resource
 */

import { resource, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { outlineOnOverflow } from '@cyanheads/mcp-ts-core/utils';
import {
  ADVISORY_OUTLINE_BUDGET,
  AdvisoryDocumentOutputShape,
  AdvisoryIdInputSchema,
  advisoryKevCves,
  cvesNarrowingHint,
  extractAdvisorySections,
  indexFreshnessNote,
} from '@/mcp-server/schemas/advisory.js';
import { KevFreshnessSchema } from '@/mcp-server/schemas/kev-freshness.js';
import { getCsafMirror } from '@/services/csaf-mirror/csaf-mirror-service.js';
import { getKevCatalog } from '@/services/kev-catalog/kev-catalog-service.js';

/** Entries surfaced by `list()` and the maximum completion suggestions. */
const LIST_LIMIT = 30;
const COMPLETION_LIMIT = 100;
const TITLE = 'ICS advisory (CSAF)';
const KEV_UNLOADED_NOTICE =
  'KEV membership was not evaluated: the KEV catalog snapshot has not loaded yet, so advisory.kevCves is omitted. Retry in a few seconds, or pass CVE IDs to cisa_check_cve_status.';

export const icsAdvisoryResource = resource('cisa://advisory/{advisoryId}', {
  name: 'ics-advisory',
  title: TITLE,
  description:
    'One CISA industrial control system advisory, flattened from CSAF 2.0 — affected products with version ranges, per-CVE CVSS and CWE, remediations, document notes, sectors, revision history, local index sync metadata, and best-effort KEV membership when the KEV snapshot is loaded. Large advisories return a section outline instead of the whole document; follow up with cisa_get_advisory to request named sections, CVEs, or vulnerabilityDetail "summary". Listing returns the 30 most recently revised advisories.',
  mimeType: 'application/json',
  /* Index sync metadata and KEV membership/freshness can change on any refresh. */
  cacheHint: { ttlMs: 0, cacheScope: 'private' },

  params: z.object({
    advisoryId: AdvisoryIdInputSchema.describe(
      'The advisory identifier, e.g. ICSA-26-260-07. Case, surrounding whitespace, and a trailing .json are normalized. Spaces (%20) or underscores can replace hyphens.',
    ),
  }),

  output: z.object({
    ...AdvisoryDocumentOutputShape,
    kevFreshness: KevFreshnessSchema.optional(),
    kevNotice: z
      .string()
      .optional()
      .describe(
        'Present when the KEV catalog snapshot is not loaded and advisory.kevCves could not be evaluated.',
      ),
  }),

  errors: [
    {
      reason: 'advisory_not_found',
      code: JsonRpcErrorCode.NotFound,
      when: 'The advisory identifier is absent from the ready index.',
      recovery:
        'Call cisa_search_ics_advisories to find an advisory ID; cisa_list_reference with topic sources reports index freshness.',
    },
    {
      reason: 'mirror_busy',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'A transient SQLite lock prevents the advisory index from opening.',
      retryable: true,
      recovery:
        'Retry this resource read shortly; another process temporarily holds the advisory index lock. Call cisa_list_reference with topic sources to check its state.',
    },
    {
      reason: 'mirror_not_ready',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'The advisory index has neither completed a full sync nor finished a partial first sync with usable records.',
      retryable: true,
      recovery:
        'Call cisa_list_reference with topic sources to check the index progress, then read this resource again.',
    },
    {
      reason: 'mirror_unavailable',
      code: JsonRpcErrorCode.ConfigurationError,
      when: 'The advisory index cannot be opened at its configured location.',
      retryable: false,
      recovery:
        'The server operator must set CISA_CSAF_MIRROR_PATH to a writable path and restart. Retrying will not help, but the cisa://kev resource and the KEV, SSVC, and alert tools still work.',
    },
  ],

  async handler(params, ctx) {
    const mirror = getCsafMirror();
    const availability = await mirror.availability();
    if (availability.status === 'busy') {
      throw ctx.fail('mirror_busy', 'The ICS advisory index is temporarily busy.', {
        recovery: {
          hint: 'Retry this resource read shortly; another process temporarily holds the advisory index lock. Call cisa_list_reference with topic sources to check its state.',
        },
      });
    }
    if (availability.status === 'unavailable') {
      throw ctx.fail(
        'mirror_unavailable',
        `The ICS advisory index cannot be opened (${availability.reason.replaceAll('_', ' ')}).`,
        {
          recovery: {
            hint: 'The server operator must set CISA_CSAF_MIRROR_PATH to a writable path and restart. Retrying will not help, but the cisa://kev resource and the KEV, SSVC, and alert tools still work.',
          },
        },
      );
    }
    if (availability.status === 'not_ready') {
      throw ctx.fail('mirror_not_ready', 'The ICS advisory index is still building.', {
        recovery: {
          hint: 'Call cisa_list_reference with topic sources to check the index progress, then read this resource again.',
        },
      });
    }

    const { advisoryId } = params;
    const { doc, siblingIds, indexCheckpoint, indexLastSyncedAt } =
      await mirror.getAdvisorySnapshot(advisoryId);
    if (!doc) {
      const siblingHint = siblingIds.length
        ? ` Indexed IDs with the same base: ${siblingIds.join(', ')}.`
        : '';
      throw ctx.fail(
        'advisory_not_found',
        `No advisory with ID ${advisoryId} is in the index. ${indexFreshnessNote(advisoryId, { checkpoint: indexCheckpoint, lastCompletedAt: indexLastSyncedAt })} Call cisa_search_ics_advisories to find the right ID.${siblingHint}`,
        {
          advisoryId,
          indexCheckpoint,
          indexLastSyncedAt,
        },
      );
    }

    const kevView = getKevCatalog().currentView();
    const advisory = kevView
      ? { ...doc.advisory, kevCves: advisoryKevCves(doc, kevView.snapshot.byId) }
      : doc.advisory;
    const kevMeta = kevView
      ? { kevFreshness: kevView.kevFreshness }
      : { kevNotice: KEV_UNLOADED_NOTICE };
    const indexMeta = { indexCheckpoint, indexLastSyncedAt };
    const siblings = siblingIds.length ? { siblingIds } : {};
    const result = outlineOnOverflow(doc as unknown as Record<string, unknown>, {
      budget: ADVISORY_OUTLINE_BUDGET,
      extract: () => extractAdvisorySections(doc),
    });
    if (result.kind === 'outline') {
      /*
       * The framework notice tells the caller to re-call "this tool" with
       * `sections`, which a resource read cannot do — route to the tool by name.
       */
      const { notice: _notice, ...outline } = result;
      const smallest = [...outline.sections].sort((a, b) => a.bytes - b.bytes)[0];
      const example = smallest
        ? ` — e.g. sections: ["${smallest.name}"] (${smallest.bytes} bytes)`
        : '';
      const hint = cvesNarrowingHint(outline.sections, ADVISORY_OUTLINE_BUDGET);
      return {
        ...outline,
        ...siblings,
        ...indexMeta,
        ...kevMeta,
        advisory,
        outlineNotice: `Advisory too large to inline against a ${ADVISORY_OUTLINE_BUDGET}-byte budget; this is its section outline. Call cisa_get_advisory with advisoryId "${advisoryId}" and sections naming the sections you need${example}. A selection returns whatever it names, so sum the listed sizes before requesting several.${hint ? ` ${hint}` : ''}`,
      };
    }
    return { ...result, ...siblings, ...indexMeta, ...kevMeta, advisory };
  },

  /* Listing and completion degrade to empty on an unopenable index: a throw here
   * would fail the whole resources/list, KEV entries included. */
  list: async () => {
    const mirror = getCsafMirror();
    if ((await mirror.availability()).status !== 'ready') return { resources: [] };
    const recent = await mirror.recentlyRevised(LIST_LIMIT);
    return {
      resources: recent.map((entry) => ({
        uri: `cisa://advisory/${entry.advisoryId}`,
        name: `${entry.advisoryId} — ${entry.title}`,
        mimeType: 'application/json',
      })),
    };
  },

  complete: {
    advisoryId: async (partial) => {
      const mirror = getCsafMirror();
      if ((await mirror.availability()).status !== 'ready') return [];
      return mirror.completeAdvisoryIds(partial, COMPLETION_LIMIT);
    },
  },
});
