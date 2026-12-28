/**
 * @fileoverview `cisa_get_ssvc` — the SSVC decision points CISA publishes per CVE,
 * plus the BOD 26-04 remediation timeline they imply for a caller-stated asset
 * exposure.
 *
 * Three of the four Table 1 decision points come from CISA: Automatable and
 * Technical Impact from Vulnrichment, In the KEV from this server's own catalog
 * snapshot. The fourth, Publicly Exposed, is a property of the caller's estate
 * and CISA cannot publish it — so it is an input, and `unknown` returns both arms
 * rather than a guess.
 *
 * Compare the computed timeline with the assigned KEV deadline and triage
 * requirement when the exposure is stated and the KEV entry cites BOD 26-04.
 * @module mcp-server/tools/definitions/get-ssvc.tool
 */

import { tool, z } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import {
  applyReadLimit,
  READ_INPUT_HARD_CEILING,
  READ_INPUT_LIMITS,
} from '@/mcp-server/read-limits.js';
import { KevFreshnessSchema, renderKevFreshness } from '@/mcp-server/schemas/kev-freshness.js';
import { CveIdInputSchema, ISO_DATE_REGEX } from '@/mcp-server/schemas/kev-record.js';
import { renderUrl } from '@/mcp-server/schemas/render-url.js';
import { BOD_2604_BASIS, BOD_2604_CAVEAT, resolveBod2604Timeline } from '@/reference/bod-2604.js';
import { CVE_ID_REGEX } from '@/reference/vulnerability-identifiers.js';
import { getKevCatalog } from '@/services/kev-catalog/kev-catalog-service.js';
import { daysBetween } from '@/services/kev-catalog/parse.js';
import { SSVC_OUTCOMES } from '@/services/vulnrichment/types.js';
import { getVulnrichment } from '@/services/vulnrichment/vulnrichment-service.js';

/** The exposure arms returned when the caller cannot state one. */
const BOTH_ARMS = ['publicly_exposed', 'not_publicly_exposed'] as const;

export const getSsvcTool = tool('cisa_get_ssvc', {
  title: 'cisa_get_ssvc',
  description:
    "Fetch the SSVC decision points CISA publishes per CVE as a CVE Authorized Data Publisher — Exploitation, Automatable, and Technical Impact — along with the CVSS score and CWE CISA contributes where present, and compute the BOD 26-04 remediation timeline those values imply for the asset exposure you supply. The computed timeline applies CISA's published decision table to CISA's published decision points and your stated exposure; it is not a compliance determination and it is not CISA's own due-date assignment, which is reported separately when the CVE is in KEV and can differ. Not every CVE is enriched — a miss or rejected CVE returns found false with guidance (and cveState/rejectedReason when present) rather than an error. Call cisa_list_reference with topic ssvc_values for the decision-point vocabulary.",
  annotations: { readOnlyHint: true, idempotentHint: true },

  inputAliases: {
    cves: 'cveIds',
    cve: 'cveIds',
    cveId: 'cveIds',
  },

  input: z.object({
    cveIds: z
      .array(
        CveIdInputSchema.describe(
          'One CVE identifier, e.g. CVE-2025-39964. Ignores case and surrounding whitespace. Spaces or underscores can replace hyphens.',
        ),
      )
      .min(1)
      .max(READ_INPUT_HARD_CEILING)
      .describe(
        'CVE identifiers to look up, up to 1,000 accepted and 50 processed per call. Oversized batches return normalized unprocessedIds for a follow-up call unless normalization is disabled. Each uncached CVE needs its own live enrichment lookup rather than a cached batch check.',
      ),
    assetExposure: z
      .enum(['publicly_exposed', 'not_publicly_exposed', 'unknown'])
      .default('unknown')
      .describe(
        'Whether the affected asset is reachable by unauthenticated or untrusted entities over public networks. The one BOD 26-04 decision point CISA cannot publish. "unknown" returns both arms so the spread is visible without guessing.',
      ),
  }),

  output: z.object({
    unprocessedIds: z
      .array(z.string().regex(CVE_ID_REGEX))
      .optional()
      .describe('Normalized CVE IDs not processed; send these in a follow-up call.'),
    results: z
      .array(
        z
          .object({
            cveId: z
              .string()
              .regex(CVE_ID_REGEX)
              .describe('The CVE identifier that was looked up.'),
            found: z
              .boolean()
              .describe(
                'Whether CISA has published SSVC decision points for this CVE; outcome explains a false value.',
              ),
            outcome: z
              .enum(SSVC_OUTCOMES)
              .describe('The lookup outcome, distinguishing confirmed absence from fetch failure.'),
            cveState: z
              .string()
              .optional()
              .describe(
                'CVE metadata state from the fetched Vulnrichment record as published, e.g. PUBLISHED or REJECTED. Omitted when no record was fetched or the record carries no state.',
              ),
            rejectedReason: z
              .string()
              .optional()
              .describe(
                'Plain-text rejection reason from containers.cna.rejectedReasons when cveState is REJECTED. Prefers English entries; distinct non-empty values are joined with blank lines.',
              ),
            exploitation: z
              .string()
              .optional()
              .describe(
                'The SSVC Exploitation value (none, poc, or active). Values outside that set are passed through verbatim.',
              ),
            automatable: z
              .string()
              .optional()
              .describe(
                'The SSVC Automatable value (yes or no). Unsupported values are passed through verbatim.',
              ),
            technicalImpact: z
              .string()
              .optional()
              .describe(
                'The SSVC Technical Impact value (partial or total). Unsupported values are passed through verbatim.',
              ),
            ssvcVersion: z
              .string()
              .optional()
              .describe('SSVC schema version CISA published against.'),
            ssvcTimestamp: z
              .string()
              .optional()
              .describe('When CISA published these decision points, ISO 8601.'),
            ssvcRole: z
              .string()
              .optional()
              .describe('The SSVC role CISA recorded, e.g. CISA Coordinator.'),
            cvss: z
              .object({
                version: z.string().describe('CVSS version of the contributed score.'),
                baseScore: z.number().describe('CVSS base score, 0.0 through 10.0.'),
                baseSeverity: z.string().describe('Qualitative severity band as published.'),
                vectorString: z.string().describe('The full CVSS vector string.'),
              })
              .optional()
              .describe('The CVSS score CISA contributed through its ADP container, when present.'),
            cwes: z
              .array(
                z
                  .object({
                    cweId: z
                      .string()
                      .regex(/^CWE-[0-9]+$/)
                      .describe('CWE identifier.'),
                    description: z.string().describe('CWE name as published.'),
                  })
                  .describe('One CWE from the CISA-authored container.'),
              )
              .describe('CWEs CISA contributed. Empty when none were published.'),
            inKev: z
              .boolean()
              .describe("Whether the CVE is in this server's KEV catalog snapshot."),
            bod2604: z
              .object({
                timelines: z
                  .array(
                    z
                      .object({
                        assetExposure: z
                          .enum(['publicly_exposed', 'not_publicly_exposed'])
                          .describe('The exposure arm this timeline applies to.'),
                        tableRow: z
                          .number()
                          .int()
                          .describe('BOD 26-04 Table 1 row number, 1 to 16.'),
                        timelineLabel: z
                          .string()
                          .describe("The agency timeline in the directive's own wording."),
                        remediationTimelineDays: z
                          .number()
                          .int()
                          .nullable()
                          .describe('Calendar days allowed, or null for "Fix on system upgrade".'),
                        forensicTriageRequired: z
                          .boolean()
                          .describe('Whether a forensic triage of the asset is also required.'),
                      })
                      .describe('One computed remediation timeline.'),
                  )
                  .describe(
                    'One timeline per exposure arm — one when the caller stated an exposure, both when it is unknown.',
                  ),
                basis: z.string().describe('The decision table the timeline was resolved against.'),
                caveat: z
                  .string()
                  .describe('What the computation is and is not. Fixed text on every result.'),
              })
              .optional()
              .describe('The BOD 26-04 timeline implied by supported published decision points.'),
            kevAssigned: z
              .object({
                dateAdded: z
                  .string()
                  .regex(ISO_DATE_REGEX)
                  .describe('Date CISA added the CVE to the KEV catalog.'),
                dueDate: z
                  .string()
                  .regex(ISO_DATE_REGEX)
                  .describe('Federal remediation deadline CISA assigned.'),
                daysFromAdd: z.number().int().describe('Calendar days from dateAdded to dueDate.'),
                forensicTriage: z
                  .enum(['Yes', 'No'])
                  .describe('Whether the KEV entry is in the three-day forensic-triage tier.'),
                directive: z
                  .enum(['BOD 26-04', 'BOD 22-01'])
                  .nullable()
                  .describe('The directive the KEV entry cites, or null when it cites neither.'),
              })
              .optional()
              .describe("CISA's own assignment for this CVE, reported alongside the computation."),
            assignmentAgrees: z
              .boolean()
              .optional()
              .describe(
                "Whether CISA's assigned day count and forensic-triage requirement both match the computed timeline. Requires a comparable timeline, stated exposure, and a KEV entry citing BOD 26-04.",
              ),
            sourceUrl: z
              .string()
              .describe('The Vulnrichment record URL this result was read from.'),
            guidance: z
              .string()
              .optional()
              .describe(
                'Guidance for a miss, a rejected CVE without SSVC, a failed lookup, unsupported decision points, or a KEV entry that does not cite BOD 26-04 when a comparison would otherwise apply.',
              ),
          })
          .describe('One SSVC lookup result.'),
      )
      .describe('One result per processed CVE, in the order supplied.'),
    foundCount: z.number().int().describe('How many CVEs carry published SSVC decision points.'),
    notFoundCount: z
      .number()
      .int()
      .describe('How many processed CVEs have confirmed absence of SSVC decision points.'),
    failedCount: z
      .number()
      .int()
      .describe('How many processed CVE lookups failed; absence is unknown.'),
  }),

  enrichment: {
    kevFreshness: KevFreshnessSchema,
    echo: z
      .object({
        assetExposure: z.string().describe('The asset exposure the server applied.'),
        requested: z.number().int().describe('How many CVE IDs were requested.'),
      })
      .describe('The request as the server parsed it.'),
    notice: z
      .string()
      .optional()
      .describe(
        'Guidance for unprocessed IDs, failed lookups, unenriched CVEs when none carry SSVC, or a decision timestamp that predates KEV.',
      ),
  },

  enrichmentTrailer: {
    kevFreshness: { render: renderKevFreshness },
    echo: {
      render: (echo) =>
        `**Request:** ${echo.requested} CVE(s), assetExposure ${echo.assetExposure}`,
    },
  },

  errors: [
    {
      reason: 'read_limit_exceeded',
      code: JsonRpcErrorCode.ValidationError,
      when: 'The batch exceeds the per-call cap and input normalization is disabled.',
      retryable: false,
      thrownBy: 'service',
      recovery: `Send at most ${READ_INPUT_LIMITS.cisa_get_ssvc.cap} CVE IDs per call.`,
    },
    {
      reason: 'catalog_unavailable',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'No KEV catalog snapshot is held and the fetch from cisa.gov failed.',
      retryable: true,
      thrownBy: 'service',
      recovery:
        'Retry in a few seconds or call cisa_list_reference with topic sources to check the KEV catalog state.',
    },
    {
      reason: 'enrichment_source_unavailable',
      code: JsonRpcErrorCode.ServiceUnavailable,
      when: 'Every processed per-CVE fetch failed, including rejected HTTP responses.',
      retryable: true,
      recovery:
        'The CISA enrichment source is unreachable; retry in a few minutes, or call cisa_check_cve_status which serves from a cached catalog and needs no network.',
    },
  ],

  async handler(input, ctx) {
    const count = applyReadLimit('cisa_get_ssvc', input.cveIds.length, ctx);
    const cveIds = input.cveIds.slice(0, count);
    const unprocessedIds = input.cveIds.slice(count);
    const notices: string[] = [];
    if (unprocessedIds.length > 0)
      notices.push(
        `Requested ${input.cveIds.length} CVE IDs; processed ${count}. Send unprocessedIds in a follow-up call.`,
      );
    const catalog = getKevCatalog();
    const { snapshot, kevFreshness } = await catalog.view(ctx);
    const records = await getVulnrichment().fetchMany(cveIds, ctx);

    if (records.length > 0 && records.every((record) => record.outcome === 'fetch_failed')) {
      throw ctx.fail(
        'enrichment_source_unavailable',
        `All ${records.length} Vulnrichment fetches failed.`,
      );
    }

    const exposures: ReadonlyArray<(typeof BOTH_ARMS)[number]> =
      input.assetExposure === 'unknown' ? BOTH_ARMS : [input.assetExposure];
    let lagging = 0;
    const results = records.map((record) => {
      const kev = snapshot.byId.get(record.cveId);
      const inKev = kev !== undefined;
      const found = record.outcome === 'ssvc';
      const { automatable, technicalImpact } = record;
      const knownAutomatable = automatable === 'yes' || automatable === 'no';
      const knownImpact = technicalImpact === 'partial' || technicalImpact === 'total';

      const bod2604 =
        found && knownAutomatable && knownImpact
          ? {
              timelines: exposures.map((assetExposure) => {
                const row = resolveBod2604Timeline({
                  publiclyExposed: assetExposure === 'publicly_exposed',
                  inKev,
                  automatable: automatable === 'yes',
                  technicalImpact,
                });
                return {
                  assetExposure,
                  tableRow: row.row,
                  timelineLabel: row.timelineLabel,
                  remediationTimelineDays: row.remediationTimelineDays,
                  forensicTriageRequired: row.forensicTriageRequired,
                };
              }),
              basis: BOD_2604_BASIS,
              caveat: BOD_2604_CAVEAT,
            }
          : undefined;

      const kevAssigned = kev
        ? {
            dateAdded: kev.dateAdded,
            dueDate: kev.dueDate,
            daysFromAdd: daysBetween(kev.dateAdded, kev.dueDate),
            forensicTriage: kev.forensicTriage,
            directive: kev.directive,
          }
        : undefined;

      const timeline = input.assetExposure === 'unknown' ? undefined : bod2604?.timelines[0];
      const assignmentAgrees =
        timeline && kevAssigned?.directive === 'BOD 26-04'
          ? timeline.remediationTimelineDays === kevAssigned.daysFromAdd &&
            timeline.forensicTriageRequired === (kevAssigned.forensicTriage === 'Yes')
          : undefined;

      let guidance = record.guidance;
      if (found && !bod2604) {
        const unsupported = knownAutomatable
          ? 'Technical Impact value'
          : knownImpact
            ? 'Automatable value'
            : 'Automatable and Technical Impact values';
        guidance = `No BOD 26-04 timeline was computed because CISA published unsupported SSVC ${unsupported}.`;
      }
      if (timeline && kevAssigned && kevAssigned.directive !== 'BOD 26-04') {
        const comparisonGuidance =
          'The KEV entry does not cite BOD 26-04. Agreement was not assessed.';
        guidance = guidance ? `${guidance} ${comparisonGuidance}` : comparisonGuidance;
      }

      if (kev && record.ssvcTimestamp && record.ssvcTimestamp.slice(0, 10) < kev.dateAdded) {
        lagging += 1;
      }

      return {
        cveId: record.cveId,
        found,
        outcome: record.outcome,
        ...(record.cveState ? { cveState: record.cveState } : {}),
        ...(record.rejectedReason ? { rejectedReason: record.rejectedReason } : {}),
        ...(record.exploitation ? { exploitation: record.exploitation } : {}),
        ...(record.automatable ? { automatable: record.automatable } : {}),
        ...(record.technicalImpact ? { technicalImpact: record.technicalImpact } : {}),
        ...(record.ssvcVersion ? { ssvcVersion: record.ssvcVersion } : {}),
        ...(record.ssvcTimestamp ? { ssvcTimestamp: record.ssvcTimestamp } : {}),
        ...(record.ssvcRole ? { ssvcRole: record.ssvcRole } : {}),
        ...(record.cvss ? { cvss: record.cvss } : {}),
        cwes: record.cwes,
        inKev,
        ...(bod2604 ? { bod2604 } : {}),
        ...(kevAssigned ? { kevAssigned } : {}),
        ...(assignmentAgrees !== undefined ? { assignmentAgrees } : {}),
        sourceUrl: record.sourceUrl,
        ...(guidance ? { guidance } : {}),
      };
    });

    const foundCount = results.filter((result) => result.found).length;
    const failedCount = results.filter((result) => result.outcome === 'fetch_failed').length;
    const notFoundCount = results.length - foundCount - failedCount;
    const rejectedCount = results.filter(
      (result) =>
        !result.found && result.outcome !== 'fetch_failed' && result.cveState === 'REJECTED',
    ).length;
    const unenrichedCount = notFoundCount - rejectedCount;
    ctx.log.info('Resolved SSVC decision points', { requested: cveIds.length, found: foundCount });

    ctx.enrich({
      kevFreshness,
      echo: { assetExposure: input.assetExposure, requested: input.cveIds.length },
    });

    if (failedCount > 0)
      notices.push(
        `${failedCount} lookup(s) failed; SSVC availability for those CVEs is unknown. Retry those IDs in a follow-up call.`,
      );
    if (foundCount === 0 && failedCount === 0 && unenrichedCount > 0) {
      if (rejectedCount > 0) {
        notices.push(
          `None of the processed CVEs carry published SSVC decision points: ${rejectedCount} ${rejectedCount === 1 ? 'is' : 'are'} REJECTED and ${unenrichedCount} ${unenrichedCount === 1 ? 'has' : 'have'} no published SSVC enrichment. Coverage is incomplete — not every published CVE, including some in the KEV catalog, has a Vulnrichment record. Call cisa_check_cve_status for KEV status, which carries its own remediation deadline independent of SSVC.`,
        );
      } else {
        notices.push(
          'None of the processed CVEs carry published SSVC decision points. Coverage is incomplete — not every CVE, including some in the KEV catalog, has a Vulnrichment record. Call cisa_check_cve_status for KEV status, which carries its own remediation deadline independent of SSVC.',
        );
      }
    }
    if (lagging > 0) {
      notices.push(
        `SSVC decision points for ${lagging} of the CVEs were published before CISA added them to KEV and may not reflect current exploitation status.`,
      );
    }

    if (notices.length > 0) ctx.enrich.notice(notices.join(' '));
    return {
      results,
      foundCount,
      notFoundCount,
      failedCount,
      ...(unprocessedIds.length > 0 ? { unprocessedIds } : {}),
    };
  },

  format: (result) => {
    const lines: string[] = [
      `**${result.foundCount} of ${result.results.length} CVEs carry published SSVC decision points** (${result.notFoundCount} without, ${result.failedCount} failed lookup(s)).`,
      '',
    ];

    for (const entry of result.results) {
      lines.push(`### ${entry.cveId}`);
      lines.push(`**Outcome:** ${entry.outcome}`);
      if (entry.cveState) lines.push(`**CVE state:** ${escapeMarkdownInline(entry.cveState)}`);
      lines.push(
        `**SSVC decision points found:** ${entry.found ? 'yes' : 'no'} · **In KEV:** ${entry.inKev ? 'yes' : 'no'}`,
      );
      if (entry.rejectedReason) {
        lines.push(`**Rejection reason:** ${escapeMarkdownInline(entry.rejectedReason)}`);
      }
      if (entry.exploitation || entry.automatable || entry.technicalImpact) {
        lines.push(
          `**Decision points:** Exploitation ${escapeMarkdownInline(entry.exploitation ?? 'not published')} · Automatable ${escapeMarkdownInline(
            entry.automatable ?? 'not published',
          )} · Technical Impact ${escapeMarkdownInline(entry.technicalImpact ?? 'not published')}`,
        );
      }
      if (entry.ssvcVersion || entry.ssvcTimestamp || entry.ssvcRole) {
        lines.push(
          `**Published:** version ${escapeMarkdownInline(entry.ssvcVersion ?? 'unknown')}, ${escapeMarkdownInline(
            entry.ssvcTimestamp ?? 'unknown timestamp',
          )}, role ${escapeMarkdownInline(entry.ssvcRole ?? 'unknown')}`,
        );
      }
      if (entry.cvss) {
        lines.push(
          `**CISA CVSS:** ${entry.cvss.baseScore} ${escapeMarkdownInline(entry.cvss.baseSeverity)} (v${escapeMarkdownInline(entry.cvss.version)}) \`${entry.cvss.vectorString}\``,
        );
      }
      lines.push(
        `**CWEs:** ${
          entry.cwes.length > 0
            ? entry.cwes
                .map(({ cweId, description }) =>
                  description.startsWith(`${cweId} `) || description === cweId
                    ? escapeMarkdownInline(description)
                    : `${cweId} — ${escapeMarkdownInline(description)}`,
                )
                .join('; ')
            : 'none published'
        }`,
      );
      if (entry.bod2604) {
        lines.push('**BOD 26-04 computed timeline:**');
        for (const timeline of entry.bod2604.timelines) {
          lines.push(
            `- ${timeline.assetExposure}: row ${timeline.tableRow} — ${timeline.timelineLabel} (${
              timeline.remediationTimelineDays === null
                ? 'no fixed day count'
                : `${timeline.remediationTimelineDays} days`
            }, forensic triage ${timeline.forensicTriageRequired ? 'required' : 'not required'})`,
          );
        }
        lines.push(`  Basis: ${entry.bod2604.basis}`);
        lines.push(`  ${entry.bod2604.caveat}`);
      }
      if (entry.kevAssigned) {
        lines.push(
          `**CISA's assigned KEV deadline:** added ${entry.kevAssigned.dateAdded}, due ${entry.kevAssigned.dueDate} (${entry.kevAssigned.daysFromAdd} days), forensic triage ${entry.kevAssigned.forensicTriage}, directive ${entry.kevAssigned.directive ?? 'none'}`,
        );
      }
      if (entry.assignmentAgrees !== undefined) {
        lines.push(
          `**Assignment agrees with the computed timeline:** ${entry.assignmentAgrees ? 'yes' : 'no'}`,
        );
      }
      if (entry.guidance) lines.push(`**Guidance:** ${escapeMarkdownInline(entry.guidance)}`);
      lines.push(`**Source:** ${renderUrl(entry.sourceUrl)}`);
      lines.push('');
    }

    if (result.unprocessedIds)
      lines.push(`**Unprocessed IDs:** ${result.unprocessedIds.join(', ')}`);
    return [{ type: 'text', text: lines.join('\n') }];
  },
});
