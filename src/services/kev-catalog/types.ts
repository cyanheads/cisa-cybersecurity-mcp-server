/**
 * @fileoverview Domain types for the KEV catalog snapshot — the normalized
 * record shape every KEV surface returns, the parsed `notes` references, and the
 * in-memory snapshot with its derived indexes.
 * @module services/kev-catalog/types
 */

/** Classification of a URL parsed out of a KEV entry's `notes` field. */
export type KevReferenceKind =
  'nvd' | 'cisa' | 'bod_guidance' | 'forensic_triage' | 'vendor' | 'other';

/** One reference URL parsed from `notes`, with its label when the segment carried one. */
export interface KevReference {
  kind: KevReferenceKind;
  label?: string;
  url: string;
}

/**
 * The binding operational directive a KEV entry cites, or `null` when it cites
 * none. Most entries name neither (1,277 of 1,716 at catalog 2026.09.18) — `null`
 * is the honest value for those and is never inferred from an entry's age.
 */
export type KevDirective = 'BOD 26-04' | 'BOD 22-01' | null;

/** A KEV entry, normalized once at snapshot time. */
export interface KevRecord {
  cveId: string;
  cwes: string[];
  dateAdded: string;
  directive: KevDirective;
  dueDate: string;
  forensicTriage: 'Yes' | 'No';
  kevUrl: string;
  knownRansomwareCampaignUse: 'Known' | 'Unknown';
  notesCommentary?: string;
  product: string;
  references: KevReference[];
  requiredAction: string;
  shortDescription: string;
  vendorProject: string;
  vulnerabilityName: string;
}

/** The parsed KEV feed envelope plus the records and derived indexes. */
export interface KevSnapshot {
  byDateAdded: KevRecord[];
  byDueDate: KevRecord[];
  byId: Map<string, KevRecord>;
  catalogVersion: string;
  count: number;
  dateReleased: string;
  fetchedAt: string;
  lastModified?: string;
  records: KevRecord[];
}

/** Outcome of the last completed, non-cancelled catalog check. */
export interface KevFreshness {
  readonly lastAttemptedAt: string | null;
  readonly lastVerifiedAt: string | null;
  readonly stale: boolean;
}

/** One snapshot and the freshness state associated with it when read. */
export interface KevCatalogView {
  kevFreshness: KevFreshness;
  snapshot: KevSnapshot;
}

/** Earliest UTC commit date covered by the bundled `cisagov/kev-data` change log. */
export const KEV_HISTORY_START = '2025-01-27' as const;

/** Tracked fields emitted in KEV revision records. */
export const KEV_REVISION_FIELDS = [
  'dueDate',
  'requiredAction',
  'knownRansomwareCampaignUse',
  'forensicTriage',
  'catalogMembership',
] as const;

/** One field name carried by a {@link KevRevision}. */
export type KevRevisionField = (typeof KEV_REVISION_FIELDS)[number];

/** One recorded post-addition change to a KEV entry. */
export interface KevRevision {
  catalogVersion: string;
  changedOn: string;
  field: KevRevisionField;
  from: string;
  to: string;
}

/** One CVE currently removed from the KEV catalog during the tracked history window. */
export interface KevRemovedEntry {
  cveId: string;
  lastDueDate: string;
  removedOn: string;
}

/** Coverage window and refresh status of the KEV revision and removal log. */
export interface KevHistoryMeta {
  stale: boolean;
  start: typeof KEV_HISTORY_START;
  through: string;
}

/** Full in-process status of the KEV history service for `cisa_list_reference` (`sources`). */
export interface KevHistoryState extends KevHistoryMeta {
  lastAttemptedAt: string | null;
  lastCommitSha: string;
  lastVerifiedAt: string | null;
  removedCount: number;
  revisionCount: number;
}

/** Build-time generated KEV revision and removal dataset bundled in `src/reference/kev-history-data.ts`. */
export interface BundledKevHistoryData {
  readonly baselineCommitDate: string;
  readonly baselineSha: string;
  readonly lastCommitDate: string;
  readonly lastCommitSha: string;
  readonly removed: ReadonlyArray<KevRemovedEntry>;
  readonly revisions: Readonly<Record<string, ReadonlyArray<KevRevision>>>;
  readonly start: typeof KEV_HISTORY_START;
  readonly through: string;
}

/** What `cisa_list_reference` topic `sources` reports about the KEV tier. */
export interface KevCatalogState {
  catalogVersion: string | null;
  count: number | null;
  dateReleased: string | null;
  kevFreshness: KevFreshness;
  kevHistory: KevHistoryMeta;
  lastCheckedAt: string | null;
  lastModified: string | null;
  refreshCron: string;
}
