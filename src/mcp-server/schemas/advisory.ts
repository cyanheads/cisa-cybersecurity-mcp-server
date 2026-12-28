/**
 * @fileoverview The advisory-ID input schema, plus the output schemas and
 * markdown renderers for a single ICS advisory, shared by `cisa_get_advisory`
 * and the `cisa://advisory/{advisoryId}` resource.
 *
 * The section schemas mirror the top-level keys of the stored
 * normalized advisory, which is also what the section outline enumerates — so the
 * outline's section names are exactly the names a caller passes back in
 * `sections`.
 * @module mcp-server/schemas/advisory
 */

import { z } from '@cyanheads/mcp-ts-core';
import { escapeMarkdownInline, OUTLINE_VARIANT } from '@cyanheads/mcp-ts-core/utils';
import { normalizeIdSeparators } from '@/mcp-server/schemas/normalize-id-separators.js';
import { renderUrl } from '@/mcp-server/schemas/render-url.js';
import { CVE_ID_REGEX } from '@/reference/vulnerability-identifiers.js';
import {
  ADVISORY_ID_PATTERN,
  advisoryIdDate,
  advisoryWebUrl,
  normalizeAdvisoryId,
} from '@/services/csaf-mirror/normalize.js';
import type {
  AdvisoryVulnerability,
  NormalizedAdvisory,
  VendorAdvisorySchema,
} from '@/services/csaf-mirror/types.js';

/**
 * An advisory ID as callers type it. {@link normalizeAdvisoryId} runs before
 * the pattern check — surrounding whitespace, a trailing `.json`, and case are
 * normalized — so the lowercase filename form resolves while the advertised
 * pattern stays the canonical, flag-free one.
 */
export const AdvisoryIdInputSchema = z
  .string()
  .overwrite(normalizeAdvisoryId)
  .overwrite(normalizeIdSeparators)
  .regex(ADVISORY_ID_PATTERN, 'Expected an advisory ID like ICSA-26-260-07 or ICSMA-19-253-02.');

/** The addressable sections of an advisory, largest-first in the outline. */
export const ADVISORY_SECTIONS = [
  'advisory',
  'summary',
  'notes',
  'products',
  'vulnerabilities',
  'revisionHistory',
  'references',
  'acknowledgments',
] as const;

/**
 * Estimated size budget (serialized UTF-16 code units) above which the outline replaces the document. A helper
 * argument rather than an env var: a deploy-tunable threshold would drift the
 * response *shape* across environments. Shared so the tool and the resource
 * overflow at exactly the same point.
 */
export const ADVISORY_OUTLINE_BUDGET = 24_000;

export const AdvisoryHeaderSchema = z
  .object({
    advisoryId: z.string().regex(ADVISORY_ID_PATTERN).describe('The advisory identifier.'),
    title: z.string().describe('The advisory title.'),
    series: z.enum(['ICSA', 'ICSMA']).describe('Advisory series.'),
    status: z.string().describe('CSAF tracking status, e.g. final or interim.'),
    csafVersion: z.string().describe('CSAF schema version the document declares.'),
    published: z
      .string()
      .describe(
        "CISA's release date derived from the advisory ID (YYYY-MM-DD), falling back to initialReleaseDate only if the ID day is out of range. Can be later than revised (for example on republished vendor advisories such as ICSA-25-182-02 and some older CISA advisories).",
      ),
    initialReleaseDate: z
      .string()
      .describe(
        'CSAF tracking.initial_release_date verbatim, ISO 8601. On republished vendor advisories this is often the originating vendor date, and on some older CISA advisories it differs from published.',
      ),
    revised: z
      .string()
      .describe(
        'CSAF tracking.current_release_date, ISO 8601. Can precede published when an advisory was revised before CISA published it (for example ICSA-25-182-02).',
      ),
    revision: z.string().describe('Document revision number.'),
    publisherCategory: z
      .string()
      .describe('coordinator for CISA-authored, other for a republished vendor advisory.'),
    publisherName: z.string().describe('Publisher name as the document records it.'),
    url: z.string().describe('Absolute URL of the cisa.gov web version of the advisory.'),
    csafUrl: z.string().describe('Absolute URL of the raw CSAF JSON document.'),
    attribution: z
      .string()
      .describe('Who authored the text and under what terms it may be redistributed.'),
    kevCves: z
      .array(z.string().regex(CVE_ID_REGEX).describe('One CVE identifier.'))
      .optional()
      .describe(
        'Every CVE this advisory covers that is in the CISA KEV catalog, in ascending order. Empty when none match; absent when the KEV snapshot is not loaded.',
      ),
  })
  .describe('Advisory identity, dates, and source attribution.');

export const AdvisorySummarySchema = z
  .object({
    riskEvaluation: z.string().optional().describe('The risk-evaluation note, when present.'),
    exploitability: z.string().optional().describe('The exploitability note, when present.'),
    summaryText: z.string().optional().describe('The advisory summary or overview note.'),
    sectors: z
      .array(z.string().describe('One canonical sector name.'))
      .describe('Normalized sector names. Empty when the advisory carries no sector note.'),
    sectorsRaw: z.string().optional().describe('The sector note verbatim, when present.'),
    countriesDeployed: z.string().optional().describe('The countries/areas-deployed note.'),
    headquarters: z.string().optional().describe('The company-headquarters-location note.'),
  })
  .describe('Narrative notes and sector classification.');

export const AdvisoryProductsSchema = z
  .object({
    vendorCount: z.number().int().describe('Distinct vendors in the product tree.'),
    selected: z
      .boolean()
      .optional()
      .describe(
        'True when productIds or productQuery selects definitions. Totals describe the whole advisory.',
      ),
    productCount: z.number().int().describe('Flattened product entries in the whole product tree.'),
    vendors: z
      .array(
        z
          .object({
            name: z.string().describe('Vendor label as the advisory spells it.'),
            products: z
              .array(
                z
                  .object({
                    name: z.string().describe('Product name.'),
                    family: z
                      .string()
                      .optional()
                      .describe('Product family, when the tree names one.'),
                    versions: z
                      .array(
                        z
                          .object({
                            name: z
                              .string()
                              .optional()
                              .describe('Exact full product name supplied upstream.'),
                            identificationHelper: z
                              .string()
                              .optional()
                              .describe(
                                'Lossless JSON text of upstream CSAF product identification metadata, when supplied.',
                              ),
                            relationshipCategory: z
                              .string()
                              .optional()
                              .describe('CSAF relationship category supplied upstream.'),
                            productReference: z
                              .string()
                              .optional()
                              .describe(
                                'First relationship component ID; not automatically expanded.',
                              ),
                            relatesToProductReference: z
                              .string()
                              .optional()
                              .describe(
                                'Second relationship component ID; not automatically expanded.',
                              ),
                            kind: z
                              .string()
                              .describe(
                                'CSAF branch category, or full_product_name or relationship for definitions outside branches.',
                              ),
                            value: z
                              .string()
                              .describe(
                                'Version/range expression for a branch row, or full name for a standalone or relationship definition.',
                              ),
                            productId: z
                              .string()
                              .describe(
                                'Exact opaque CSAF product ID referenced by vulnerability entries; case-sensitive and not restricted to CSAFPID tokens.',
                              ),
                          })
                          .describe('One branch, standalone, or relationship product definition.'),
                      )
                      .describe('Product definitions grouped under this product label.'),
                  })
                  .describe('One product under the vendor.'),
              )
              .describe('Products under this vendor.'),
          })
          .describe('One vendor and its products.'),
      )
      .describe('Vendors flattened out of the CSAF product tree.'),
    truncated: z
      .boolean()
      .optional()
      .describe(
        'True only on a copy stored by an older index build that capped product rows. Coverage remains incomplete until re-ingest. Absent otherwise.',
      ),
    shownProducts: z
      .number()
      .int()
      .describe('Number of product definitions returned after selection or legacy truncation.'),
  })
  .describe('Affected products, flattened from the CSAF product tree.');

export const AdvisoryReferenceSchema = z
  .object({
    category: z.string().describe('CSAF reference category, e.g. self or external.'),
    summary: z.string().optional().describe('Reference summary, when present.'),
    url: z.string().describe('The reference URL.'),
  })
  .describe('One CSAF reference.');

const AdvisoryNoteSchema = z
  .object({
    category: z.string().describe('CSAF note category.'),
    title: z.string().optional().describe('Note title, when present.'),
    text: z.string().describe('Note text.'),
  })
  .describe('One CSAF note.');

export const AdvisoryVulnerabilitySchema = z
  .object({
    cve: z.string().regex(CVE_ID_REGEX).describe('The CVE identifier.'),
    cweId: z.string().optional().describe('CWE identifier, when the entry carries one.'),
    cweName: z.string().optional().describe('CWE name, when the entry carries one.'),
    title: z.string().optional().describe('Vulnerability title, when the entry carries one.'),
    references: z
      .array(AdvisoryReferenceSchema)
      .optional()
      .describe('Vulnerability references in source order. Absent on rows awaiting re-ingest.'),
    cvssV4Vector: z
      .string()
      .optional()
      .describe('The unambiguous CVSS v4 vector from a FIRST calculator reference, when present.'),
    publishedScoreCount: z
      .number()
      .int()
      .optional()
      .describe(
        'Number of CVSS scores for this entry before product selection. Present on product-scoped reads.',
      ),
    scores: z
      .array(
        z
          .object({
            version: z.string().describe('CVSS version of this score.'),
            baseScore: z.number().describe('CVSS base score, 0.0 through 10.0.'),
            baseSeverity: z.string().describe('Severity band for the score.'),
            severityDerived: z
              .boolean()
              .describe('True when the band was derived here rather than published upstream.'),
            vectorString: z.string().describe('The full CVSS vector string.'),
            productIds: z
              .array(z.string().describe('One CSAFPID token.'))
              .describe('Products this score applies to.'),
          })
          .describe('One CVSS score.'),
      )
      .describe(
        'CVSS scores. When productScoped is true, only scores matching selected products appear.',
      ),
    remediations: z
      .array(
        z
          .object({
            category: z
              .string()
              .describe(
                'CSAF remediation category: mitigation, vendor_fix, workaround, none_available, or no_fix_planned.',
              ),
            details: z.string().describe('The remediation instructions, verbatim.'),
            groupIds: z
              .array(z.string().describe('One verbatim CSAF group reference.'))
              .optional()
              .describe('Upstream group references, including unresolved groups.'),
            url: z.string().optional().describe('Vendor link for the remediation, when present.'),
            productIds: z
              .array(z.string().describe('One CSAFPID token.'))
              .describe('Products this remediation applies to.'),
            restartRequired: z
              .string()
              .optional()
              .describe('Restart category the remediation requires, when stated.'),
          })
          .describe('One remediation entry.'),
      )
      .describe('Remediations for this vulnerability.'),
    flags: z
      .array(
        z
          .object({
            label: z.string().describe('CSAF flag label, verbatim.'),
            productIds: z
              .array(z.string().describe('One exact product ID.'))
              .describe('Direct product IDs and resolved group members.'),
            groupIds: z
              .array(z.string().describe('One verbatim group reference.'))
              .optional()
              .describe('Upstream group references, including unresolved groups.'),
          })
          .describe('One scoped vulnerability flag.'),
      )
      .optional()
      .describe('Vulnerability flags; absent on rows awaiting re-ingest.'),
    threats: z
      .array(
        z
          .object({
            category: z.string().describe('CSAF threat category, verbatim.'),
            details: z.string().describe('Threat details, verbatim.'),
            productIds: z
              .array(z.string().describe('One exact product ID.'))
              .describe('Direct product IDs and resolved group members.'),
            groupIds: z
              .array(z.string().describe('One verbatim group reference.'))
              .optional()
              .describe('Upstream group references, including unresolved groups.'),
          })
          .describe('One scoped vulnerability threat.'),
      )
      .optional()
      .describe('Vulnerability threats; absent on rows awaiting re-ingest.'),
    productStatus: z
      .object({
        known_affected: z
          .array(z.string().describe('One CSAFPID token.'))
          .describe('Products known to be affected.'),
        fixed: z
          .array(z.string().describe('One CSAFPID token.'))
          .describe('Products already fixed.'),
        known_not_affected: z
          .array(z.string().describe('One CSAFPID token.'))
          .describe('Products known not to be affected.'),
        recommended: z
          .array(z.string().describe('One CSAFPID token.'))
          .describe('Products recommended by the publisher.'),
      })
      .describe('Per-product status buckets, as CSAF names them.'),
    notes: z
      .array(AdvisoryNoteSchema)
      .describe(
        'Notes attached to the vulnerability. CVSS v4 appears here as prose — it is never parsed into a score field.',
      ),
  })
  .describe('One vulnerability the advisory covers.');

/** Compact per-CVE triage view returned by `cisa_get_advisory` under `vulnerabilityDetail: "summary"`. */
export const AdvisoryVulnerabilitySummarySchema = z
  .object({
    cve: z.string().regex(CVE_ID_REGEX).describe('The CVE identifier.'),
    cweId: z.string().optional().describe('CWE identifier, when the entry carries one.'),
    title: z.string().optional().describe('Vulnerability title, when the entry carries one.'),
    maxScore: z
      .number()
      .optional()
      .describe(
        'Highest CVSS base score for this entry (within selected products when productScoped is true). Absent when unscored.',
      ),
    maxSeverity: z
      .string()
      .optional()
      .describe('Severity band for maxScore. Absent when unscored.'),
    severityDerived: z
      .boolean()
      .optional()
      .describe(
        'True when maxSeverity was derived here (for example from a CVSS v2 score) rather than published upstream. Absent otherwise.',
      ),
    inKev: z
      .boolean()
      .optional()
      .describe(
        'Whether this CVE is in the loaded CISA KEV catalog snapshot. Absent when the KEV snapshot is not loaded.',
      ),
    remediationCategories: z
      .array(z.string().describe('One CSAF remediation category.'))
      .describe(
        'Distinct CSAF remediation categories for this entry, in document order. Empty when none apply.',
      ),
  })
  .describe('Compact triage summary of one vulnerability the advisory covers.');

/** The inferred shape of {@link AdvisoryVulnerabilitySummarySchema}. */
export type AdvisoryVulnerabilitySummary = z.infer<typeof AdvisoryVulnerabilitySummarySchema>;

export const AdvisoryRevisionSchema = z
  .object({
    number: z.string().describe('Revision number.'),
    date: z.string().describe('Revision date, ISO 8601.'),
    summary: z.string().describe('What changed in this revision.'),
    legacyVersion: z
      .string()
      .optional()
      .describe('Legacy version label, when the entry carries one.'),
  })
  .describe('One revision-history entry.');

export const AdvisoryAcknowledgmentSchema = z
  .object({
    organization: z.string().optional().describe('Acknowledged organization, when named.'),
    names: z
      .array(z.string().describe('One acknowledged person.'))
      .describe('Acknowledged people.'),
    summary: z.string().optional().describe('What the acknowledgment records.'),
  })
  .describe('One acknowledgment entry.');

/**
 * One outline entry. The framework's element schema is strip-mode and carries
 * only `name` and `bytes`, so reusing it verbatim would silently drop `cves` from
 * both surfaces; this extends it instead.
 */
export const AdvisoryOutlineSectionSchema = OUTLINE_VARIANT.shape.sections.element
  .extend({
    bytes: OUTLINE_VARIANT.shape.sections.element.shape.bytes.describe(
      'Estimated byte size measured in UTF-16 code units of serialized JSON. The encoded response size can differ.',
    ),
    cves: z
      .array(z.string().describe('One CVE identifier.'))
      .optional()
      .describe(
        'On the vulnerabilities section only: the CVE IDs it holds, in document order. Pass any of them in cves to cisa_get_advisory to read just those entries.',
      ),
  })
  .describe('One section this advisory carries, with its estimated byte size.');

type OutlineSection = z.infer<typeof AdvisoryOutlineSectionSchema>;

/**
 * The document-or-outline output fields shared by `cisa_get_advisory` and the
 * `cisa://advisory/{advisoryId}` resource. The tool adds `found`/`guidance` for
 * its miss arm; the resource throws on a miss, so it uses the shape as-is.
 */
export const AdvisoryDocumentOutputShape = {
  indexCheckpoint: z
    .string()
    .nullable()
    .describe(
      'Newest CSAF current_release_date revision timestamp held by the local advisory index, ISO 8601, or null if none.',
    ),
  indexLastSyncedAt: z
    .string()
    .nullable()
    .describe(
      'When the local advisory index last completed a full sync, ISO 8601, or null if never (for example on a readable partial first seed).',
    ),
  siblingIds: z
    .array(
      z
        .string()
        .regex(ADVISORY_ID_PATTERN)
        .describe('Another indexed advisory ID with the same base.'),
    )
    .optional()
    .describe('Other indexed IDs sharing this base, in ID order. Omitted when there are none.'),
  kind: z
    .enum(['full', 'outline'])
    .optional()
    .describe('full when the document is returned; outline when only the section listing is.'),
  advisory: AdvisoryHeaderSchema.optional().describe(
    'Advisory identity, dates, and attribution. Always kept, including on a section selection.',
  ),
  summary: AdvisorySummarySchema.optional().describe('Narrative notes and sector classification.'),
  notes: z.array(AdvisoryNoteSchema).optional().describe('Document-level notes, in source order.'),
  products: AdvisoryProductsSchema.optional().describe('Affected products and version ranges.'),
  vulnerabilities: z
    .array(AdvisoryVulnerabilitySchema)
    .optional()
    .describe(
      'Vulnerabilities the advisory covers, with scores, remediations, and product status.',
    ),
  revisionHistory: z
    .array(AdvisoryRevisionSchema)
    .optional()
    .describe('Revision history, oldest first as published.'),
  references: z.array(AdvisoryReferenceSchema).optional().describe('Document-level references.'),
  acknowledgments: z
    .array(AdvisoryAcknowledgmentSchema)
    .optional()
    .describe('Acknowledgment entries.'),
  sections: z
    .array(AdvisoryOutlineSectionSchema)
    .optional()
    .describe(
      'Outline arm — sections in descending order of estimated byte size, with CVE IDs on vulnerabilities.',
    ),
  outlineNotice: OUTLINE_VARIANT.shape.notice
    .optional()
    .describe('Outline arm — how to call cisa_get_advisory for specific sections.'),
} as const;

/** `true` when a section carries nothing a caller could read. */
export function isEmptySection(value: unknown): boolean {
  if (value === null || value === undefined) return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === 'object') return Object.keys(value).length === 0;
  return false;
}

/** The section names an advisory actually carries, in declaration order. */
export function presentSections(doc: NormalizedAdvisory): (typeof ADVISORY_SECTIONS)[number][] {
  return ADVISORY_SECTIONS.filter((section) => !isEmptySection(doc[section]));
}

/** The distinct CVE IDs an advisory's vulnerabilities section holds, in document order. */
export function advisoryCves(doc: NormalizedAdvisory): string[] {
  return [...new Set(doc.vulnerabilities.map((vulnerability) => vulnerability.cve))];
}

/** Distinct CVEs this advisory covers that are present in the loaded KEV catalog, in ascending order. */
export function advisoryKevCves(
  doc: NormalizedAdvisory,
  kevById: ReadonlyMap<string, unknown>,
): string[] {
  return advisoryCves(doc)
    .filter((cve) => kevById.has(cve))
    .sort();
}

/** Project full (or product-scoped) vulnerability entries into compact triage summaries. */
export function summarizeAdvisoryVulnerabilities(
  vulnerabilities: readonly AdvisoryVulnerability[],
  kevById?: ReadonlyMap<string, unknown>,
): AdvisoryVulnerabilitySummary[] {
  return vulnerabilities.map((entry) => {
    let best: AdvisoryVulnerability['scores'][number] | undefined;
    for (const score of entry.scores) {
      if (
        !best ||
        score.baseScore > best.baseScore ||
        (score.baseScore === best.baseScore && best.severityDerived && !score.severityDerived)
      ) {
        best = score;
      }
    }
    const remediationCategories = [
      ...new Set(entry.remediations.map((remediation) => remediation.category)),
    ];
    return {
      cve: entry.cve,
      ...(entry.cweId !== undefined ? { cweId: entry.cweId } : {}),
      ...(entry.title !== undefined ? { title: entry.title } : {}),
      ...(best !== undefined
        ? {
            maxScore: best.baseScore,
            maxSeverity: best.baseSeverity,
            ...(best.severityDerived ? { severityDerived: true } : {}),
          }
        : {}),
      ...(kevById !== undefined ? { inKev: kevById.has(entry.cve) } : {}),
      remediationCategories,
    };
  });
}

/** Distinguish a summary entry from a full vulnerability entry in union output rendering. */
export function isAdvisoryVulnerabilitySummary(
  entry: Vulnerability | AdvisoryVulnerabilitySummary,
): entry is AdvisoryVulnerabilitySummary {
  return 'remediationCategories' in entry;
}

/** CVE count above which an advisory outline also points callers at `vulnerabilityDetail: "summary"`. */
const SUMMARY_CVE_THRESHOLD = 20;

/**
 * The outline extractor the tool and the resource share: one entry per section
 * the advisory actually carries — the same set `unknown_section` validates
 * against — sized by its serialized length. The vulnerabilities entry also lists
 * its CVE IDs, because a caller cannot choose a `cves` subset without them.
 */
export function extractAdvisorySections(doc: NormalizedAdvisory): OutlineSection[] {
  return presentSections(doc).map((section) => ({
    name: section,
    bytes: JSON.stringify(doc[section]).length,
    ...(section === 'vulnerabilities' ? { cves: advisoryCves(doc) } : {}),
  }));
}

/**
 * Guidance an outline notice adds for the vulnerabilities section: `cves`
 * narrowing when the section alone overflows `budget`, plus `vulnerabilityDetail: "summary"`
 * when the advisory covers more than 20 CVEs. Empty otherwise.
 */
export function cvesNarrowingHint(sections: readonly OutlineSection[], budget: number): string {
  const vulnerabilities = sections.find((section) => section.name === 'vulnerabilities');
  if (!vulnerabilities) return '';
  const parts: string[] = [];
  if (vulnerabilities.bytes > budget) {
    parts.push(
      `The vulnerabilities section alone is ${vulnerabilities.bytes} bytes; pass cves with IDs from its listed CVEs to cisa_get_advisory to read only those entries.`,
    );
  }
  const cveCount = vulnerabilities.cves?.length ?? 0;
  if (cveCount > SUMMARY_CVE_THRESHOLD) {
    parts.push(
      `With ${cveCount} CVEs, pass vulnerabilityDetail: "summary" to cisa_get_advisory to scan severity, KEV status, and remediation categories before requesting full entries with cves.`,
    );
  }
  return parts.join(' ');
}

/**
 * What a miss says about how current the index is: its checkpoint and last
 * completed sync, and — when the ID's own date is later than that sync's UTC
 * date and not later than today — that the advisory may be newer than the
 * index. Keyed on the last sync, not the checkpoint: the checkpoint is a
 * revision timestamp that trails the sync, so an ID dated between the two was
 * published before a sync that did not find it. A same-day ID gets no note.
 */
export function indexFreshnessNote(
  advisoryId: string,
  index: { checkpoint: string | null; lastCompletedAt: string | null },
  now: Date = new Date(),
): string {
  const text = `The index holds advisories revised through ${index.checkpoint ?? 'none'} and last completed a sync at ${index.lastCompletedAt ?? 'never'}.`;
  const idDate = advisoryIdDate(advisoryId);
  const synced = index.lastCompletedAt ? new Date(index.lastCompletedAt) : undefined;
  if (!idDate || !synced || Number.isNaN(synced.getTime())) return text;
  const syncDay = synced.toISOString().slice(0, 10);
  const today = now.toISOString().slice(0, 10);
  if (idDate <= syncDay || idDate > today) return text;
  return `${text} ${advisoryId} is dated ${idDate} by its ID, after that sync, so it may be newer than the index; an index refresh picks it up, and cisa.gov publishes it at ${advisoryWebUrl(advisoryId)}.`;
}

// ── Renderers ───────────────────────────────────────────────────────────────

type Header = z.infer<typeof AdvisoryHeaderSchema>;
type Summary = z.infer<typeof AdvisorySummarySchema>;
type Note = z.infer<typeof AdvisoryNoteSchema>;
type Products = z.infer<typeof AdvisoryProductsSchema>;
type Vulnerability = z.infer<typeof AdvisoryVulnerabilitySchema>;
type Revision = z.infer<typeof AdvisoryRevisionSchema>;
type Reference = z.infer<typeof AdvisoryReferenceSchema>;
type Acknowledgment = z.infer<typeof AdvisoryAcknowledgmentSchema>;

/** Project nested advisory fields to literal Markdown, retaining usable URL destinations. */
function literalFields<T>(value: T, key = ''): T {
  if (typeof value === 'string') {
    if (key === 'productId' || key === 'vectorString' || key === 'cvssV4Vector') {
      let longest = 0;
      let run = 0;
      for (const char of value) {
        run = char === '`' ? run + 1 : 0;
        longest = Math.max(longest, run);
      }
      const fence = '`'.repeat(longest + 1);
      const padding = longest ? ' ' : '';
      return `${fence}${padding}${value}${padding}${fence}` as T;
    }
    return (
      key === 'url' || key === 'csafUrl' ? renderUrl(value) : escapeMarkdownInline(value)
    ) as T;
  }
  if (Array.isArray(value)) return value.map((item) => literalFields(item)) as T;
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([name, field]) => [name, literalFields(field, name)]),
    ) as T;
  }
  return value;
}

/**
 * Render the CVE IDs an outline's vulnerabilities entry lists — the part of the
 * outline the framework's `formatOutline` does not know about.
 */
export function renderOutlineCves(sections: readonly OutlineSection[]): string[] {
  const cves = sections.find((section) => section.cves)?.cves;
  return cves
    ? [`**CVE IDs in the vulnerabilities section (${cves.length}):** ${cves.join(', ')}`]
    : [];
}

/** Render the local index checkpoint and last-sync timestamp on one Markdown-escaped line. */
export function renderAdvisoryIndexMetadata(index: {
  indexCheckpoint: string | null;
  indexLastSyncedAt: string | null;
}): string {
  return `**Index checkpoint:** ${escapeMarkdownInline(index.indexCheckpoint ?? 'none')} · **Index last synced:** ${escapeMarkdownInline(index.indexLastSyncedAt ?? 'never')}`;
}

/** Render the advisory header block. */
export function renderAdvisoryHeader(
  advisory: Header,
  index?: { indexCheckpoint: string | null; indexLastSyncedAt: string | null },
): string[] {
  advisory = literalFields(advisory);
  return [
    `# ${advisory.advisoryId} — ${advisory.title}`,
    `**Series:** ${advisory.series} · **Status:** ${advisory.status} · **CSAF version:** ${advisory.csafVersion}`,
    `**Published:** ${advisory.published} · **Initial release date (CSAF):** ${advisory.initialReleaseDate} · **Revised:** ${advisory.revised} · **Revision:** ${advisory.revision}`,
    `**Publisher:** ${advisory.publisherName} (category ${advisory.publisherCategory})`,
    ...(advisory.kevCves !== undefined
      ? [
          `**In KEV (${advisory.kevCves.length}):** ${
            advisory.kevCves.length > 0 ? advisory.kevCves.join(', ') : 'none of its CVEs'
          }`,
        ]
      : []),
    `**Web:** ${advisory.url} · **CSAF:** ${advisory.csafUrl}`,
    ...(index ? [renderAdvisoryIndexMetadata(index)] : []),
    `**Attribution:** ${advisory.attribution}`,
    '',
  ];
}

/** Render the summary block. */
export function renderAdvisorySummary(summary: Summary): string[] {
  summary = literalFields(summary);
  const lines = ['## Summary'];
  if (summary.summaryText) lines.push(summary.summaryText);
  if (summary.riskEvaluation) lines.push(`**Risk evaluation:** ${summary.riskEvaluation}`);
  if (summary.exploitability) lines.push(`**Exploitability:** ${summary.exploitability}`);
  lines.push(
    `**Sectors:** ${summary.sectors.length > 0 ? summary.sectors.join(', ') : 'no sector note'}`,
  );
  if (summary.sectorsRaw) lines.push(`**Sector note (verbatim):** ${summary.sectorsRaw}`);
  if (summary.countriesDeployed) lines.push(`**Countries deployed:** ${summary.countriesDeployed}`);
  if (summary.headquarters) lines.push(`**Headquarters:** ${summary.headquarters}`);
  lines.push('');
  return lines;
}

/** Render the products block. */
export function renderAdvisoryProducts(products: Products): string[] {
  products = literalFields(products);
  const lines = [
    '## Affected products',
    `**Vendors:** ${products.vendorCount} · **Products:** ${products.productCount} · **Shown:** ${products.shownProducts}`,
    `**Truncated:** ${
      products.truncated
        ? 'yes — an older index capped the stored product rows. Coverage remains incomplete until re-ingest.'
        : 'no'
    }`,
  ];
  if (products.selected)
    lines.push(
      '**Selected:** matching product definitions only. Totals describe the whole advisory.',
    );
  for (const vendor of products.vendors) {
    lines.push(`### ${vendor.name}`);
    for (const product of vendor.products) {
      lines.push(`- **${product.name}**${product.family ? ` (family: ${product.family})` : ''}`);
      for (const version of product.versions) {
        lines.push(`  - [${version.kind}] ${version.value} → ${version.productId}`);
        if (version.name) lines.push(`    **Full name:** ${version.name}`);
        if (version.relationshipCategory)
          lines.push(
            `    **Relationship:** ${version.relationshipCategory} · ${version.productReference} → ${version.relatesToProductReference}`,
          );
        if (version.identificationHelper)
          lines.push(`    **Identification metadata (JSON):** ${version.identificationHelper}`);
      }
    }
  }
  lines.push('');
  return lines;
}

/** Render document notes as literal prose, preserving line breaks and whitespace. */
export function renderAdvisoryNotes(notes: Note[]): string[] {
  const lines = ['## Document notes', ''];
  for (const { category, title, text } of notes) {
    lines.push(`**Category:** ${escapeMarkdownInline(category)}`, '');
    if (title !== undefined) lines.push(`**Title:** ${escapeNoteText(title)}`, '');
    lines.push(`**Text:** ${escapeNoteText(text)}`, '');
  }
  return lines;
}

/** Preserve CR as literal text and LF as a hard break where the paragraph continues. */
function escapeNoteText(text: string): string {
  const endsWithLf = text.endsWith('\n');
  const body = endsWithLf ? text.slice(0, -1) : text;
  const escaped = body
    .split('\n')
    .map((line) => line.split('\r').map(escapeMarkdownInline).join('&#13;'))
    .join('\\\n');
  return endsWithLf ? `${escaped}&#10;` : escaped;
}

/** Render the vulnerabilities block. */
export function renderAdvisoryVulnerabilities(vulnerabilities: Vulnerability[]): string[] {
  const lines = ['## Vulnerabilities'];
  for (const { references, ...fields } of vulnerabilities) {
    const vulnerability = literalFields(fields);
    lines.push(`### ${vulnerability.cve}${vulnerability.title ? ` — ${vulnerability.title}` : ''}`);
    if (vulnerability.cweId || vulnerability.cweName) {
      lines.push(
        `**CWE:** ${vulnerability.cweId ?? 'unknown'} ${vulnerability.cweName ?? ''}`.trim(),
      );
    }
    if (vulnerability.publishedScoreCount !== undefined)
      lines.push(`**Published scores before selection:** ${vulnerability.publishedScoreCount}`);
    if (vulnerability.scores.length === 0) {
      lines.push(
        vulnerability.publishedScoreCount
          ? '**Scores:** none matching the selected products'
          : '**Scores:** none published for this entry',
      );
    } else {
      for (const score of vulnerability.scores) {
        lines.push(
          `**CVSS v${score.version}:** ${score.baseScore} ${score.baseSeverity}${
            score.severityDerived ? ' (band derived)' : ''
          } ${score.vectorString} → ${score.productIds.join(', ') || 'no product ids'}`,
        );
      }
    }
    if (vulnerability.cvssV4Vector) {
      lines.push(`**CVSS v4 vector:** ${vulnerability.cvssV4Vector}`);
    }
    if (references?.length === 0) lines.push('**Vulnerability references:** none listed');
    for (const { category, summary, url } of references ?? []) {
      lines.push(
        `**Reference (${escapeMarkdownInline(category)}):** ${renderReferenceLink(summary, url)}`,
      );
    }
    for (const remediation of vulnerability.remediations) {
      lines.push(
        `**Remediation (${remediation.category}):** ${remediation.details}${
          remediation.url ? ` — ${remediation.url}` : ''
        }${remediation.restartRequired ? ` (restart: ${remediation.restartRequired})` : ''} → ${
          remediation.productIds.join(', ') || 'no product ids'
        }${remediation.groupIds ? ` (groups: ${remediation.groupIds.join(', ')})` : ''}`,
      );
    }
    for (const flag of vulnerability.flags ?? []) {
      lines.push(
        `**Flag (${flag.label}):** ${flag.productIds.join(', ') || 'no product ids'}${flag.groupIds ? ` (groups: ${flag.groupIds.join(', ')})` : ''}`,
      );
    }
    for (const threat of vulnerability.threats ?? []) {
      lines.push(
        `**Threat (${threat.category}):** ${threat.details} → ${threat.productIds.join(', ') || 'no product ids'}${threat.groupIds ? ` (groups: ${threat.groupIds.join(', ')})` : ''}`,
      );
    }
    const status = vulnerability.productStatus;
    lines.push(
      `**Product status:** known_affected ${status.known_affected.join(', ') || 'none'}; fixed ${
        status.fixed.join(', ') || 'none'
      }; known_not_affected ${status.known_not_affected.join(', ') || 'none'}; recommended ${
        status.recommended.join(', ') || 'none'
      }`,
    );
    for (const note of vulnerability.notes) {
      lines.push(`**Note (${note.category}${note.title ? `, ${note.title}` : ''}):** ${note.text}`);
    }
    lines.push('');
  }
  return lines;
}

/** Render compact per-CVE vulnerability triage summaries. */
export function renderAdvisoryVulnerabilitySummaries(
  vulnerabilities: AdvisoryVulnerabilitySummary[],
): string[] {
  const lines = ['## Vulnerabilities (summary)'];
  for (const entry of vulnerabilities) {
    const item = literalFields(entry);
    const details: string[] = [];
    if (item.maxScore !== undefined || item.maxSeverity !== undefined) {
      const scoreText = [
        item.maxScore !== undefined ? String(item.maxScore) : undefined,
        item.maxSeverity,
      ]
        .filter(Boolean)
        .join(' ');
      details.push(`**CVSS:** ${scoreText}${item.severityDerived ? ' (band derived)' : ''}`);
    } else {
      details.push('**CVSS:** unscored');
    }
    if (item.cweId) details.push(`**CWE:** ${item.cweId}`);
    if (item.inKev !== undefined) details.push(`**In KEV:** ${item.inKev ? 'yes' : 'no'}`);
    details.push(
      `**Remediations:** ${item.remediationCategories.length > 0 ? item.remediationCategories.join(', ') : 'none'}`,
    );
    lines.push(`- **${item.cve}**${item.title ? ` — ${item.title}` : ''} · ${details.join(' · ')}`);
  }
  lines.push('');
  return lines;
}

/** Render the revision-history block. */
export function renderAdvisoryRevisions(revisions: Revision[]): string[] {
  revisions = literalFields(revisions);
  const lines = ['## Revision history'];
  for (const revision of revisions) {
    lines.push(
      `- **${revision.number}** (${revision.date})${
        revision.legacyVersion ? ` [${revision.legacyVersion}]` : ''
      } — ${revision.summary}`,
    );
  }
  lines.push('');
  return lines;
}

function renderReferenceLink(summary: string | undefined, url: string): string {
  const label = summary === undefined ? '' : `${escapeMarkdownInline(summary)}: `;
  return `${label}${renderUrl(url)}`;
}

/** Render the references block. */
export function renderAdvisoryReferences(references: Reference[]): string[] {
  const lines = ['## References'];
  for (const { category, summary, url } of references) {
    lines.push(`- [${escapeMarkdownInline(category)}] ${renderReferenceLink(summary, url)}`);
  }
  lines.push('');
  return lines;
}

/** Render originating vendor references as literal summaries and usable links. */
export function renderVendorAdvisories(
  references: z.infer<typeof VendorAdvisorySchema>[],
): string[] {
  return references.map(
    ({ summary, url }) => `**Vendor advisory:** ${renderReferenceLink(summary, url)}`,
  );
}

/** Render the acknowledgments block. */
export function renderAdvisoryAcknowledgments(acknowledgments: Acknowledgment[]): string[] {
  acknowledgments = literalFields(acknowledgments);
  const lines = ['## Acknowledgments'];
  for (const entry of acknowledgments) {
    lines.push(
      `- ${entry.organization ?? 'Unattributed'}${
        entry.names.length > 0 ? ` (${entry.names.join(', ')})` : ''
      }${entry.summary ? ` — ${entry.summary}` : ''}`,
    );
  }
  lines.push('');
  return lines;
}
