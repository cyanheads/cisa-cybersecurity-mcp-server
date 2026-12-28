/**
 * @fileoverview `cisa_get_advisory` — read one ICS advisory in full, or a section
 * outline when the document overflows the inline budget.
 *
 * At the 2026-09-17 index checkpoint, 783 of 3,926 advisories exceeded the 24 KB
 * budget, 102 exceeded 100 KB, and the largest was 1.38 MB with 544 vulnerability
 * entries and 585 products. Returning
 * those whole burns the caller's context; truncating them either hides data or
 * desyncs `content[]` from `structuredContent`. The outline is a complete, honest
 * listing of what is available plus a re-call contract, and the re-call is
 * stateless — the index lookup is deterministic, so the handler re-reads the row
 * and projects it.
 *
 * `vulnerabilities` is one section, and on the largest advisories it alone is
 * several hundred kilobytes. `cves` is the sub-section selector for it: the
 * outline lists the section's CVE IDs, and a re-call names the ones it wants.
 * @module mcp-server/tools/definitions/get-advisory.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { formatOutline, outlineOnOverflow, selectSections } from '@cyanheads/mcp-ts-core/utils';
import {
  ADVISORY_OUTLINE_BUDGET,
  ADVISORY_SECTIONS,
  AdvisoryDocumentOutputShape,
  AdvisoryIdInputSchema,
  AdvisoryVulnerabilitySchema,
  AdvisoryVulnerabilitySummarySchema,
  advisoryCves,
  advisoryKevCves,
  cvesNarrowingHint,
  extractAdvisorySections,
  indexFreshnessNote,
  isAdvisoryVulnerabilitySummary,
  presentSections,
  renderAdvisoryAcknowledgments,
  renderAdvisoryHeader,
  renderAdvisoryIndexMetadata,
  renderAdvisoryNotes,
  renderAdvisoryProducts,
  renderAdvisoryReferences,
  renderAdvisoryRevisions,
  renderAdvisorySummary,
  renderAdvisoryVulnerabilities,
  renderAdvisoryVulnerabilitySummaries,
  renderOutlineCves,
  summarizeAdvisoryVulnerabilities,
} from '@/mcp-server/schemas/advisory.js';
import { KevFreshnessSchema, renderKevFreshness } from '@/mcp-server/schemas/kev-freshness.js';
import { CveIdInputSchema } from '@/mcp-server/schemas/kev-record.js';
import { renderNotice } from '@/mcp-server/schemas/render-enrichment.js';
import { scopeEvidence, selectProducts } from '@/mcp-server/tools/advisory-selection.js';
import { getCsafMirror } from '@/services/csaf-mirror/csaf-mirror-service.js';
import type { NormalizedAdvisory } from '@/services/csaf-mirror/types.js';
import { getKevCatalog } from '@/services/kev-catalog/kev-catalog-service.js';

const KEV_UNLOADED_NOTICE =
  'KEV membership was not evaluated: the KEV catalog snapshot has not loaded yet, so advisory.kevCves (and inKev on vulnerability summaries) is omitted. Retry in a few seconds, or pass CVE IDs to cisa_check_cve_status.';

const LIMITED_PRODUCTS =
  'This older index copy is incomplete. Selection covers only stored definitions. Request sections ["advisory"] with just the advisory ID to get the source CSAF link, or retry after a full re-ingest.';

const MISS_GUIDANCE =
  'No advisory with that ID is in the index. IDs look like ICSA-26-260-07 or ICSMA-26-253-02, with an optional revision suffix. Call cisa_search_ics_advisories to find the right ID, or cisa_list_reference with topic advisory_id_formats for the format.';

export const getAdvisoryTool = tool('cisa_get_advisory', {
  title: 'cisa_get_advisory',
  description:
    'Read one CISA industrial control system advisory with product definitions, relationship references, per-CVE CVSS scores, vectors and CWE, vendor remediations, flags, threats, document notes, sectors and revision history. Large advisories return a section outline with estimated byte sizes and CVE IDs. Re-call with sections, cves for named vulnerabilities, or vulnerabilityDetail "summary" for a compact per-CVE triage view (max score, severity, KEV status, remediation categories). Select definitions with a literal productQuery or exact case-sensitive productIds from product status, scores, remediations, flags or threats; when returning vulnerabilities, either selector narrows that evidence to matching products. Relationships do not expand components. Every response reports local index sync timestamps, and every hit includes source URLs, attribution, any indexed sibling IDs, and best-effort KEV membership when the KEV snapshot is loaded. Find advisory IDs with cisa_search_ics_advisories.',
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },

  inputAliases: {
    cveIds: 'cves',
    cve: 'cves',
    cveId: 'cves',
    product: 'productQuery',
  },

  input: z.object({
    advisoryId: AdvisoryIdInputSchema.describe(
      'Advisory ID, e.g. ICSA-26-260-07 or ICSMA-26-253-02, optionally followed by one revision letter or a numeric -N. Ignores case, surrounding whitespace and a trailing .json. Spaces or underscores can replace hyphens.',
    ),
    sections: z
      .array(z.enum(ADVISORY_SECTIONS).describe('One section name, as the outline reports it.'))
      .optional()
      .describe(
        'Sections to return. Omit or pass [] for the sections implied by your selectors, or without selectors for the whole advisory or its outline.',
      ),
    cves: z
      .array(
        CveIdInputSchema.describe(
          'One CVE identifier the advisory covers, e.g. CVE-2023-3935. Ignores case and surrounding whitespace. Spaces or underscores can replace hyphens.',
        ),
      )
      .optional()
      .describe(
        'Narrow the vulnerabilities section to these CVE IDs; the outline lists the ones the advisory holds. Alone, it selects the vulnerabilities section; with sections, that list must include "vulnerabilities".',
      ),
    productIds: z
      .array(
        z
          .string()
          .trim()
          .min(1)
          .describe('Exact case-sensitive CSAF product ID; surrounding whitespace is trimmed.'),
      )
      .optional()
      .describe(
        'Select exact IDs from vulnerability status, scores, remediations, flags or threats. Selects products and, with cves or vulnerabilityDetail "summary", vulnerabilities. Explicit sections must include products. All IDs must exist before productQuery narrows the selection.',
      ),
    productQuery: z
      .string()
      .trim()
      .min(2)
      .optional()
      .describe(
        'Literal substring of product names, families, full definition names or identification helper string values. Matching folds case, accents, Unicode compatibility forms, dashes, curly quotes and spaces. Requires two characters after trimming. Intersects with productIds. Selects products and, with cves or vulnerabilityDetail "summary", vulnerabilities. Explicit sections must include products.',
      ),
    vulnerabilityDetail: z
      .enum(['full', 'summary'])
      .default('full')
      .describe(
        'full returns complete vulnerability entries with scores, vectors, remediations, flags, threats, product status, and notes. summary returns one compact triage object per CVE (cve, cweId, title, maxScore, maxSeverity, severityDerived, inKev, remediationCategories) and selects the vulnerabilities section; with explicit sections, that list must include "vulnerabilities".',
      ),
  }),

  output: z.object({
    found: z.boolean().describe('Whether an advisory with that ID is in the index.'),
    ...AdvisoryDocumentOutputShape,
    vulnerabilities: z
      .union([
        z
          .array(AdvisoryVulnerabilitySchema)
          .describe(
            'Full vulnerability entries with scores, remediations, flags, threats, product status, and notes.',
          ),
        z
          .array(AdvisoryVulnerabilitySummarySchema)
          .describe(
            'Compact per-CVE vulnerability triage summaries returned under vulnerabilityDetail "summary".',
          ),
      ])
      .optional()
      .describe(
        'Vulnerabilities the advisory covers: full entries under vulnerabilityDetail "full", or compact triage summaries under vulnerabilityDetail "summary".',
      ),
    productScoped: z
      .literal(true)
      .optional()
      .describe('Present when vulnerability evidence is limited to selected products.'),
    productScopeNotice: z
      .string()
      .optional()
      .describe('Evidence excluded by product selection and how to retrieve it.'),
    guidance: z
      .string()
      .optional()
      .describe(
        'On a miss, indexed IDs with the same base, index freshness and whether the advisory may be newer. On a product selection from a capped copy, coverage limits and how to check the source.',
      ),
  }),

  enrichment: {
    kevFreshness: KevFreshnessSchema.optional(),
    notice: z
      .string()
      .optional()
      .describe('Guidance when KEV membership could not be evaluated on a hit.'),
  },

  enrichmentTrailer: {
    kevFreshness: { render: renderKevFreshness },
    notice: { render: renderNotice },
  },

  errors: [
    {
      reason: 'product_ids_need_products_section',
      code: JsonRpcErrorCode.ValidationError,
      when: 'productIds is nonempty but explicit sections omits products.',
      recovery:
        'Add "products" to sections and include "vulnerabilities" if using cves or vulnerabilityDetail "summary", or omit sections to select both targets automatically when combined.',
    },
    {
      reason: 'product_query_needs_products_section',
      code: JsonRpcErrorCode.ValidationError,
      when: 'productQuery is set but explicit sections omits products.',
      recovery:
        'Add "products" to sections and include "vulnerabilities" if using cves or vulnerabilityDetail "summary", or omit sections to select both targets automatically when combined.',
    },
    {
      reason: 'empty_search_text',
      code: JsonRpcErrorCode.ValidationError,
      when: 'productQuery is empty after folding accents and spaces.',
      recovery: 'Use at least two visible characters in productQuery or omit the filter.',
      thrownBy: 'service',
      retryable: false,
    },
    {
      reason: 'no_matching_product',
      code: JsonRpcErrorCode.ValidationError,
      when: 'No stored definition matches productQuery within the selected product IDs or advisory.',
      recovery:
        'Broaden productQuery or remove productIds. To inspect all definitions, request sections ["products"] without productQuery, productIds or cves.',
    },
    {
      reason: 'unknown_product_id',
      code: JsonRpcErrorCode.ValidationError,
      when: 'productIds names an ID with no stored definition in this advisory.',
      recovery:
        'Use exact case-sensitive IDs from vulnerability product status, scores, remediations, flags, or threats, or request sections ["products"] without productIds, productQuery or cves to see all defined products. Upstream references may lack definitions.',
    },
    {
      reason: 'mirror_busy',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'A transient SQLite lock prevents the advisory index from opening.',
      retryable: true,
      recovery:
        'Retry this lookup shortly; another process temporarily holds the advisory index lock. Call cisa_list_reference with topic sources to check its state.',
    },
    {
      reason: 'mirror_not_ready',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'The advisory index has neither completed a full sync nor finished a partial first sync with usable records.',
      retryable: true,
      recovery:
        'The ICS advisory index is still building; call cisa_list_reference with topic sources to check its progress, then retry this lookup.',
    },
    {
      reason: 'mirror_unavailable',
      code: JsonRpcErrorCode.ConfigurationError,
      when: 'The advisory index store cannot be opened: its location is not writable, is read-only, runs through a missing directory or a file, or holds a file that is not a SQLite database.',
      recovery:
        'The ICS advisory index cannot be opened at its configured location; the server operator must set CISA_CSAF_MIRROR_PATH to a writable path and restart. Retrying will not help, but cisa_check_cve_status, cisa_search_kev, cisa_get_ssvc, and cisa_get_alerts still work.',
    },
    {
      reason: 'unknown_section',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A requested section is one this advisory does not carry.',
      recovery:
        'Request a section listed in the error message, or omit sections to read the advisory.',
    },
    {
      reason: 'cves_need_vulnerabilities_section',
      code: JsonRpcErrorCode.ValidationError,
      when: 'cves is set but sections does not include "vulnerabilities", so there is nothing for cves to narrow.',
      recovery:
        'Add "vulnerabilities" to sections, or omit sections to select vulnerabilities and any requested products.',
    },
    {
      reason: 'vulnerability_detail_needs_vulnerabilities_section',
      code: JsonRpcErrorCode.ValidationError,
      when: 'vulnerabilityDetail is "summary" but explicit sections does not include "vulnerabilities".',
      recovery:
        'Add "vulnerabilities" to sections, omit sections to select vulnerabilities (and products if filtering by product), or set vulnerabilityDetail to "full".',
    },
    {
      reason: 'unknown_cve',
      code: JsonRpcErrorCode.ValidationError,
      when: 'A cves entry names a CVE this advisory does not cover.',
      recovery:
        'Call this tool without cves, productIds, productQuery or sections to see which CVE IDs the advisory holds — the outline lists them — then pass only those. To find the advisory that covers a CVE, call cisa_search_ics_advisories with cve.',
    },
  ],

  async handler(input, ctx) {
    const cves = input.cves?.length ? new Set(input.cves) : undefined;
    const productIds = input.productIds?.length ? new Set(input.productIds) : undefined;
    const selectingProducts = !!(productIds || input.productQuery);
    const summarizeVulnerabilities = input.vulnerabilityDetail === 'summary';
    const requested =
      input.sections && input.sections.length > 0
        ? input.sections
        : cves || selectingProducts || summarizeVulnerabilities
          ? [
              ...(selectingProducts ? ['products' as const] : []),
              ...(cves || summarizeVulnerabilities ? ['vulnerabilities' as const] : []),
            ]
          : undefined;
    if (productIds && requested && !requested.includes('products')) {
      throw ctx.fail(
        'product_ids_need_products_section',
        `productIds narrows products, but sections requests only ${requested.join(', ')}.`,
      );
    }
    if (input.productQuery && requested && !requested.includes('products')) {
      throw ctx.fail(
        'product_query_needs_products_section',
        `productQuery narrows products, but sections requests only ${requested.join(', ')}.`,
      );
    }
    if (cves && requested && !requested.includes('vulnerabilities')) {
      throw ctx.fail(
        'cves_need_vulnerabilities_section',
        `cves narrows the vulnerabilities section, but sections requests only ${requested.join(', ')}.`,
      );
    }
    if (summarizeVulnerabilities && requested && !requested.includes('vulnerabilities')) {
      throw ctx.fail(
        'vulnerability_detail_needs_vulnerabilities_section',
        `vulnerabilityDetail "summary" shapes the vulnerabilities section, but sections requests only ${requested.join(', ')}.`,
      );
    }

    const mirror = getCsafMirror();
    const availability = await mirror.availability();
    if (availability.status === 'busy') {
      throw ctx.fail('mirror_busy', 'The ICS advisory index is temporarily busy.');
    }
    if (availability.status === 'unavailable') {
      throw ctx.fail(
        'mirror_unavailable',
        `The ICS advisory index cannot be opened (${availability.reason.replaceAll('_', ' ')}).`,
      );
    }
    if (availability.status === 'not_ready') {
      throw ctx.fail(
        'mirror_not_ready',
        'The ICS advisory index has no completed sync with usable records.',
      );
    }

    const { advisoryId } = input;
    const { doc, siblingIds, indexCheckpoint, indexLastSyncedAt } =
      await mirror.getAdvisorySnapshot(advisoryId);
    if (!doc) {
      const siblingHint = siblingIds.length
        ? ` Indexed IDs with the same base: ${siblingIds.join(', ')}.`
        : '';
      ctx.log.info('Advisory not in the index', { advisoryId });
      return {
        found: false,
        guidance: `${MISS_GUIDANCE} ${indexFreshnessNote(advisoryId, { checkpoint: indexCheckpoint, lastCompletedAt: indexLastSyncedAt })}${siblingHint}`,
        indexCheckpoint,
        indexLastSyncedAt,
      };
    }

    const limited = selectingProducts && doc.products.truncated;
    const hit = {
      found: true,
      indexCheckpoint,
      indexLastSyncedAt,
      ...(siblingIds.length && { siblingIds }),
      ...(limited && { guidance: LIMITED_PRODUCTS }),
    };
    const readKev = () => {
      const kevView = getKevCatalog().currentView();
      if (!kevView) {
        ctx.enrich.notice(KEV_UNLOADED_NOTICE);
        return { advisory: doc.advisory, kevById: undefined };
      }
      ctx.enrich({ kevFreshness: kevView.kevFreshness });
      return {
        advisory: { ...doc.advisory, kevCves: advisoryKevCves(doc, kevView.snapshot.byId) },
        kevById: kevView.snapshot.byId,
      };
    };

    if (requested) {
      const available = presentSections(doc);
      const missing = requested.filter((section) => !available.includes(section));
      if (missing.length > 0) {
        throw ctx.fail(
          'unknown_section',
          `${advisoryId} carries no ${missing.join(', ')} section. It carries: ${available.join(', ')}.`,
        );
      }
      const selected = selectSections(doc as unknown as Record<string, unknown>, [...requested], {
        alwaysKeep: ['advisory'],
      }) as Partial<NormalizedAdvisory>;
      const recovery = limited ? { recovery: { hint: LIMITED_PRODUCTS } } : undefined;
      if (productIds) {
        const defined = new Set(
          doc.products.vendors.flatMap((vendor) =>
            vendor.products.flatMap((product) =>
              product.versions.map((version) => version.productId),
            ),
          ),
        );
        const unknown = productIds.difference(defined);
        if (unknown.size)
          throw ctx.fail(
            'unknown_product_id',
            `${advisoryId} has no ${limited ? 'stored ' : ''}definition for ${[...unknown].join(', ')}.`,
            recovery,
          );
      }
      if (cves) {
        const covered = new Set(advisoryCves(doc));
        const unknown = cves.difference(covered);
        if (unknown.size) {
          throw ctx.fail(
            'unknown_cve',
            `${advisoryId} does not cover ${[...unknown].join(', ')}; its vulnerabilities section holds ${covered.size} CVE${covered.size === 1 ? '' : 's'}.`,
          );
        }
        selected.vulnerabilities = doc.vulnerabilities.filter((entry) => cves.has(entry.cve));
      }
      if (selectingProducts) {
        const { products, ids } = selectProducts(doc.products, productIds, input.productQuery);
        if (!ids.size)
          throw ctx.fail(
            'no_matching_product',
            `No selected ${limited ? 'stored ' : ''}product definition in ${advisoryId} matches productQuery.`,
            recovery,
          );
        selected.products = products;
        if (selected.vulnerabilities) {
          const { advisory, kevById } = readKev();
          const scoped = scopeEvidence(selected.vulnerabilities, ids);
          return {
            ...hit,
            kind: 'full' as const,
            ...selected,
            advisory,
            vulnerabilities: summarizeVulnerabilities
              ? summarizeAdvisoryVulnerabilities(scoped, kevById)
              : scoped,
            productScoped: true as const,
            productScopeNotice:
              'Only matching product IDs appear in status, scores, remediations, flags and threats. Rows without a matching ID are excluded. Missing references and unresolved groups leave applicability unknown. To see all evidence, omit productIds and productQuery and keep cves or request sections ["vulnerabilities"].',
          };
        }
      }
      const { advisory, kevById } = readKev();
      return {
        ...hit,
        kind: 'full' as const,
        ...selected,
        advisory,
        ...(selected.vulnerabilities !== undefined
          ? {
              vulnerabilities: summarizeVulnerabilities
                ? summarizeAdvisoryVulnerabilities(selected.vulnerabilities, kevById)
                : selected.vulnerabilities,
            }
          : {}),
      };
    }

    const result = outlineOnOverflow(doc as unknown as Record<string, unknown>, {
      budget: ADVISORY_OUTLINE_BUDGET,
      extract: () => extractAdvisorySections(doc),
    });

    const { advisory } = readKev();
    ctx.log.info('Read advisory from the index', { advisoryId, kind: result.kind });
    if (result.kind === 'outline') {
      /* `outlineNotice` rather than `notice`: a bare `notice` key reads as
       * agent-facing enrichment, and this one is the outline arm's own payload. */
      const { notice, ...outline } = result;
      const hint = cvesNarrowingHint(outline.sections, ADVISORY_OUTLINE_BUDGET);
      return {
        ...hit,
        ...outline,
        advisory,
        outlineNotice: hint ? `${notice} ${hint}` : notice,
      };
    }
    return { ...hit, ...result, advisory };
  },

  format: (result) => {
    const lines: string[] = [];
    const indexLine = renderAdvisoryIndexMetadata(result);
    if (!result.found) {
      lines.push('**Advisory not found in the index.**', indexLine);
      if (result.guidance) lines.push(result.guidance);
      return [{ type: 'text', text: lines.join('\n') }];
    }

    if (result.guidance) lines.push(result.guidance);
    lines.push(`**Advisory found:** ${result.found ? 'yes' : 'no'}`);
    if (result.kind) lines.push(`**Result kind:** ${result.kind}`, '');
    if (result.advisory) {
      lines.push(...renderAdvisoryHeader(result.advisory, result));
    } else {
      lines.push(indexLine);
    }
    if (result.siblingIds)
      lines.push(`**Other indexed IDs with the same base:** ${result.siblingIds.join(', ')}`);
    if (result.productScoped) lines.push('**productScoped: true**');
    if (result.productScopeNotice) lines.push(result.productScopeNotice);
    if (result.summary) lines.push(...renderAdvisorySummary(result.summary));
    if (result.notes) lines.push(...renderAdvisoryNotes(result.notes));
    if (result.products) lines.push(...renderAdvisoryProducts(result.products));
    if (result.vulnerabilities) {
      const first = result.vulnerabilities[0];
      lines.push(
        ...(first && isAdvisoryVulnerabilitySummary(first)
          ? renderAdvisoryVulnerabilitySummaries(
              result.vulnerabilities as Parameters<typeof renderAdvisoryVulnerabilitySummaries>[0],
            )
          : renderAdvisoryVulnerabilities(
              result.vulnerabilities as Parameters<typeof renderAdvisoryVulnerabilities>[0],
            )),
      );
    }
    if (result.revisionHistory) lines.push(...renderAdvisoryRevisions(result.revisionHistory));
    if (result.references) lines.push(...renderAdvisoryReferences(result.references));
    if (result.acknowledgments)
      lines.push(...renderAdvisoryAcknowledgments(result.acknowledgments));

    const blocks = [{ type: 'text' as const, text: lines.join('\n') }];
    if (result.sections) {
      blocks.push(
        ...(formatOutline({
          kind: 'outline',
          sections: result.sections,
          notice: result.outlineNotice ?? '',
        }) as Array<{ type: 'text'; text: string }>),
      );
      const cveLines = renderOutlineCves(result.sections);
      if (cveLines.length > 0) blocks.push({ type: 'text', text: cveLines.join('\n') });
    }
    return blocks;
  },
});
