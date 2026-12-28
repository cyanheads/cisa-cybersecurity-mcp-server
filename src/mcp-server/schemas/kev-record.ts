/**
 * @fileoverview The KEV record output schema shared by `cisa_check_cve_status`,
 * `cisa_search_kev`, and the `cisa://kev/{cveId}` resource, plus the full and
 * summary projections and the markdown renderer both tools use.
 *
 * One shape across all three surfaces is the point: a caller that learns to read
 * a KEV record from a batch check reads the identical object out of a search hit
 * and a resource read. Error contracts stay inline per tool — this is the payload
 * schema, not the failure surface.
 * @module mcp-server/schemas/kev-record
 */

import { z } from '@cyanheads/mcp-ts-core';
import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import { normalizeIdSeparators } from '@/mcp-server/schemas/normalize-id-separators.js';
import { renderUrl } from '@/mcp-server/schemas/render-url.js';
import { CVE_ID_REGEX, CWE_ID_REGEX } from '@/reference/vulnerability-identifiers.js';
import { daysBetween } from '@/services/kev-catalog/parse.js';
import {
  KEV_REVISION_FIELDS,
  type KevRecord,
  type KevRemovedEntry,
  type KevRevision,
} from '@/services/kev-catalog/types.js';

const identifier = z.string().trim().toUpperCase().overwrite(normalizeIdSeparators);

/** Normalize caller spellings before checking the canonical CVE pattern. */
export const CveIdInputSchema = identifier.regex(
  CVE_ID_REGEX,
  'Expected a CVE ID like CVE-2021-44228.',
);

/** Only a year prefix can end with a separator. */
export const CveIdPrefixInputSchema = identifier
  .overwrite((id) => (id.endsWith('-') ? id.slice(0, -1) : id))
  .regex(/^CVE-[0-9]{4}$/, 'Expected a CVE year prefix like CVE-2026.');

/** Normalize caller spellings before checking the canonical CWE pattern. */
export const CweIdInputSchema = identifier.regex(CWE_ID_REGEX, 'Expected a CWE ID like CWE-79.');

/** An ISO calendar date, `YYYY-MM-DD`. */
export const ISO_DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

/** A real calendar date for input filters; output date schemas retain their published shape. */
export const CalendarDateInputSchema = z.iso.date({
  error: 'Use a real calendar date in YYYY-MM-DD format, e.g. 2024-02-29.',
});

/** One reference URL parsed out of a KEV entry's `notes` field. */
export const KevReferenceSchema = z
  .object({
    kind: z
      .enum(['nvd', 'cisa', 'bod_guidance', 'forensic_triage', 'vendor', 'other'])
      .describe(
        'What the link points at: the NVD detail record, a cisa.gov page, BOD 26-04 guidance, the forensic-triage requirements, a vendor page, or an unclassifiable URL.',
      ),
    label: z
      .string()
      .optional()
      .describe("CISA's own label for the segment, when the notes entry carried one."),
    url: z.string().describe('Absolute reference URL, verbatim from the notes field.'),
  })
  .describe('One reference URL parsed from the entry notes.');

/** One recorded post-addition change to a KEV entry. */
export const KevRevisionSchema = z
  .object({
    catalogVersion: z
      .string()
      .describe('Catalog version string of the snapshot where the change appeared.'),
    changedOn: z
      .string()
      .regex(ISO_DATE_REGEX)
      .describe('UTC commit date when the revision appeared in cisagov/kev-data, YYYY-MM-DD.'),
    field: z.enum(KEV_REVISION_FIELDS).describe('Which tracked field changed.'),
    from: z.string().describe('Previous trimmed value before this revision.'),
    to: z.string().describe('New trimmed value recorded by this revision.'),
  })
  .describe('One recorded post-addition revision to a KEV entry.');

/** The inferred output shape of {@link KevRevisionSchema}. */
export type KevRevisionOutput = z.infer<typeof KevRevisionSchema>;

/** One CVE currently removed from the KEV catalog during the tracked history window. */
export const KevRemovedEntrySchema = z
  .object({
    cveId: z.string().regex(CVE_ID_REGEX).describe('The removed CVE identifier.'),
    removedOn: z
      .string()
      .regex(ISO_DATE_REGEX)
      .describe('UTC commit date when the entry left the KEV catalog, YYYY-MM-DD.'),
    lastDueDate: z
      .string()
      .regex(ISO_DATE_REGEX)
      .describe('Federal remediation due date the entry last carried before removal, YYYY-MM-DD.'),
  })
  .describe('One CVE removed from the KEV catalog during the tracked history window.');

/** The inferred output shape of {@link KevRemovedEntrySchema}. */
export type KevRemovedEntryOutput = z.infer<typeof KevRemovedEntrySchema>;

/** A KEV entry as every KEV surface on this server returns it. */
export const KevRecordSchema = z
  .object({
    cveId: z.string().regex(CVE_ID_REGEX).describe('The CVE identifier that was looked up.'),
    inKev: z
      .boolean()
      .describe('Whether the CVE is in the KEV catalog. False is a normal result, not an error.'),
    removedOn: z
      .string()
      .regex(ISO_DATE_REGEX)
      .optional()
      .describe(
        'UTC commit date when a formerly listed entry was removed from the KEV catalog, YYYY-MM-DD. Present only on removed entries (inKev false).',
      ),
    lastDueDate: z
      .string()
      .regex(ISO_DATE_REGEX)
      .optional()
      .describe(
        'Federal remediation due date a removed entry last carried before leaving the catalog, YYYY-MM-DD. Present only on removed entries (inKev false).',
      ),
    dateAdded: z
      .string()
      .regex(ISO_DATE_REGEX)
      .optional()
      .describe('Date CISA added the entry to the catalog, YYYY-MM-DD.'),
    dueDate: z
      .string()
      .regex(ISO_DATE_REGEX)
      .optional()
      .describe('Federal remediation deadline CISA assigned, YYYY-MM-DD.'),
    daysUntilDue: z
      .number()
      .int()
      .optional()
      .describe('Whole days from the echoed asOf date to the due date; negative once overdue.'),
    overdue: z
      .boolean()
      .optional()
      .describe('True when the due date is strictly before the echoed asOf date.'),
    directive: z
      .enum(['BOD 26-04', 'BOD 22-01'])
      .nullable()
      .optional()
      .describe(
        'The binding operational directive the entry cites, or null when it cites neither — most entries name none, and none is never inferred from age.',
      ),
    requiredAction: z
      .string()
      .optional()
      .describe(
        'CISA\'s required-action text for the entry, verbatim. Absent under detail "summary".',
      ),
    vulnerabilityName: z
      .string()
      .optional()
      .describe('CISA\'s short name for the vulnerability. Absent under detail "summary".'),
    shortDescription: z
      .string()
      .optional()
      .describe('CISA\'s one-paragraph description. Absent under detail "summary".'),
    vendorProject: z
      .string()
      .optional()
      .describe("CISA's own vendor label — free text, not a CPE vendor component."),
    product: z.string().optional().describe("CISA's own product label — free text, not a CPE."),
    knownRansomwareCampaignUse: z
      .enum(['Known', 'Unknown'])
      .optional()
      .describe(
        'Whether CISA has linked the vulnerability to a ransomware campaign. Unknown means no link on record, not that none exists.',
      ),
    forensicTriage: z
      .enum(['Yes', 'No'])
      .optional()
      .describe('Whether the entry falls in the BOD 26-04 three-day forensic-triage tier.'),
    cwes: z
      .array(z.string().regex(CWE_ID_REGEX).describe('One CWE identifier.'))
      .optional()
      .describe(
        'Associated CWEs. Empty on some entries, and a CWE filter excludes those. Absent under detail "summary".',
      ),
    references: z
      .array(KevReferenceSchema)
      .optional()
      .describe(
        'Every reference URL in the notes field, in notes order, each classified by kind. Absent under detail "summary".',
      ),
    notesCommentary: z
      .string()
      .optional()
      .describe(
        'The prose segments of the notes field, verbatim with any URLs they contain; present when the notes carry prose. Absent under detail "summary".',
      ),
    kevUrl: z
      .string()
      .optional()
      .describe(
        'Absolute URL of the KEV catalog page for this CVE. Absent under detail "summary".',
      ),
    revisions: z
      .array(KevRevisionSchema)
      .optional()
      .describe(
        'Recorded post-addition changes to dueDate, requiredAction, knownRansomwareCampaignUse, forensicTriage, or catalogMembership since 2025-01-27, oldest first. Omitted when empty. Absent under detail "summary".',
      ),
  })
  .describe(
    'One KEV catalog entry, a removed entry carrying inKev false with removedOn and lastDueDate (plus prior revisions under full), or a not-in-KEV result carrying only cveId and inKev. Under detail "summary" in cisa_check_cve_status or cisa_search_kev, an in-KEV entry carries only cveId, inKev, the dates and deadline status, directive, vendor and product labels, and the ransomware and forensic-triage flags, while a removed entry keeps removedOn and lastDueDate and omits revisions.',
  );

/** The inferred output shape of {@link KevRecordSchema}. */
export type KevRecordOutput = z.infer<typeof KevRecordSchema>;

/** Wire disclosure shared by the KEV summary projections. */
export const KEV_SUMMARY_NOTE =
  'summary — in-KEV results omit requiredAction, vulnerabilityName, shortDescription, cwes, references, notesCommentary, kevUrl, and revisions (removed entries keep removedOn and lastDueDate but omit revisions). Call again with detail "full" to restore them.';

/** Project a domain record into the output shape, resolving the date-dependent fields. */
export function toKevRecordOutput(
  record: KevRecord,
  asOf: string,
  revisions?: readonly KevRevision[],
): KevRecordOutput {
  const daysUntilDue = daysBetween(asOf, record.dueDate);
  return {
    cveId: record.cveId,
    inKev: true,
    dateAdded: record.dateAdded,
    dueDate: record.dueDate,
    daysUntilDue,
    overdue: record.dueDate < asOf,
    directive: record.directive,
    requiredAction: record.requiredAction,
    vulnerabilityName: record.vulnerabilityName,
    shortDescription: record.shortDescription,
    vendorProject: record.vendorProject,
    product: record.product,
    knownRansomwareCampaignUse: record.knownRansomwareCampaignUse,
    forensicTriage: record.forensicTriage,
    cwes: record.cwes,
    references: record.references,
    ...(record.notesCommentary ? { notesCommentary: record.notesCommentary } : {}),
    kevUrl: record.kevUrl,
    ...(revisions && revisions.length > 0 ? { revisions: [...revisions] } : {}),
  };
}

/**
 * The triage view KEV search and status checks return under `detail: "summary"`:
 * identity, deadline and overdue status, directive, CISA's labels, and the two
 * tier flags, in full-record order. It drops the prose, CWEs, references,
 * revisions, and the catalog URL, which is derivable from the CVE ID.
 */
export function toKevRecordSummary(record: KevRecord, asOf: string): KevRecordOutput {
  return {
    cveId: record.cveId,
    inKev: true,
    dateAdded: record.dateAdded,
    dueDate: record.dueDate,
    daysUntilDue: daysBetween(asOf, record.dueDate),
    overdue: record.dueDate < asOf,
    directive: record.directive,
    vendorProject: record.vendorProject,
    product: record.product,
    knownRansomwareCampaignUse: record.knownRansomwareCampaignUse,
    forensicTriage: record.forensicTriage,
  };
}

/** A previously listed CVE removed from the KEV catalog during tracked history. */
export function toRemovedKevOutput(
  removed: KevRemovedEntry,
  revisions?: readonly KevRevision[],
): KevRecordOutput {
  return {
    cveId: removed.cveId,
    inKev: false,
    removedOn: removed.removedOn,
    lastDueDate: removed.lastDueDate,
    ...(revisions && revisions.length > 0 ? { revisions: [...revisions] } : {}),
  };
}

/** A not-in-KEV result — a normal answer, not an error. */
export function toMissingKevOutput(cveId: string): KevRecordOutput {
  return { cveId, inKev: false };
}

function renderKevRevisions(revisions: readonly KevRevisionOutput[]): string[] {
  const lines: string[] = ['**Revisions:**'];
  for (const revision of revisions) {
    lines.push(
      `- ${revision.changedOn} (${escapeMarkdownInline(revision.catalogVersion)}) \`${revision.field}\`: ${escapeMarkdownInline(revision.from)} → ${escapeMarkdownInline(revision.to)}`,
    );
  }
  return lines;
}

/** Render one removed KEV entry in `cisa_search_kev`'s change-window list. */
export function renderKevRemovedEntry(entry: KevRemovedEntryOutput): string {
  return `- ${entry.cveId} — removed ${entry.removedOn} (last due date: ${entry.lastDueDate})`;
}

/** Render one KEV record as markdown, covering every field the schema carries. */
export function renderKevRecord(record: KevRecordOutput): string[] {
  const lines: string[] = [`### ${record.cveId}`];
  if (!record.inKev) {
    if (record.removedOn) {
      lines.push(
        `**In KEV:** no — removed from the catalog on ${record.removedOn} (last due date: ${record.lastDueDate ?? 'unknown'}).`,
      );
      if (record.revisions && record.revisions.length > 0) {
        lines.push(...renderKevRevisions(record.revisions));
      }
      return lines;
    }
    lines.push('**In KEV:** no — absent from the held snapshot.');
    return lines;
  }

  lines.push(
    `**In KEV:** yes${record.vulnerabilityName ? ` — ${escapeMarkdownInline(record.vulnerabilityName)}` : ''}`,
  );
  if (record.vendorProject || record.product) {
    lines.push(
      `**Vendor / product:** ${escapeMarkdownInline(record.vendorProject ?? 'unknown')} / ${escapeMarkdownInline(record.product ?? 'unknown')}`,
    );
  }
  if (record.dateAdded || record.dueDate) {
    lines.push(
      `**Added:** ${record.dateAdded ?? 'unknown'} · **Due:** ${record.dueDate ?? 'unknown'}`,
    );
  }
  if (record.daysUntilDue !== undefined || record.overdue !== undefined) {
    const status = record.overdue
      ? `overdue by ${Math.abs(record.daysUntilDue ?? 0)} day(s)`
      : `${record.daysUntilDue ?? 0} day(s) remaining`;
    lines.push(
      `**Deadline status:** ${status} (overdue: ${record.overdue ? 'yes' : 'no'}, daysUntilDue: ${record.daysUntilDue ?? 0})`,
    );
  }
  if (record.directive !== undefined) {
    lines.push(`**Directive cited:** ${record.directive ?? 'none'}`);
  }
  if (record.knownRansomwareCampaignUse) {
    lines.push(`**Ransomware campaign use:** ${record.knownRansomwareCampaignUse}`);
  }
  if (record.forensicTriage) {
    lines.push(`**Forensic triage tier:** ${record.forensicTriage}`);
  }
  if (record.shortDescription) lines.push(escapeMarkdownInline(record.shortDescription));
  if (record.requiredAction)
    lines.push(`**Required action:** ${escapeMarkdownInline(record.requiredAction)}`);
  if (record.cwes) {
    lines.push(`**CWEs:** ${record.cwes.length > 0 ? record.cwes.join(', ') : 'none listed'}`);
  }
  if (record.notesCommentary)
    lines.push(`**Notes:** ${escapeMarkdownInline(record.notesCommentary)}`);
  if (record.references && record.references.length > 0) {
    lines.push('**References:**');
    for (const reference of record.references) {
      lines.push(
        `- [${reference.kind}] ${reference.label ? `${escapeMarkdownInline(reference.label)}: ` : ''}${renderUrl(reference.url)}`,
      );
    }
  }
  if (record.kevUrl) lines.push(`**KEV catalog entry:** ${renderUrl(record.kevUrl)}`);
  if (record.removedOn || record.lastDueDate) {
    lines.push(
      `**Removed:** ${record.removedOn ?? 'unknown'} · **Last due date:** ${record.lastDueDate ?? 'unknown'}`,
    );
  }
  if (record.revisions && record.revisions.length > 0) {
    lines.push(...renderKevRevisions(record.revisions));
  }
  return lines;
}
