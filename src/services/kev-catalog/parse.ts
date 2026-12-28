/**
 * @fileoverview Pure normalization for KEV feed records — the `notes` parser,
 * the reference classifier, and the raw-record-to-domain-record mapper. No I/O,
 * no clock: every time-dependent value (`overdue`, `daysUntilDue`) is computed at
 * query time against an explicit `asOf` date, not baked into the snapshot.
 * @module services/kev-catalog/parse
 */

import type {
  KevDirective,
  KevRecord,
  KevReference,
  KevReferenceKind,
  KevRemovedEntry,
  KevRevision,
} from './types.js';

/** Canonical catalog entry URL for a CVE — the same link CISA's own enrichment cites. */
export function kevCatalogUrl(cveId: string): string {
  return `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${cveId}`;
}

/** Labels CISA uses on `notes` segments, mapped to the reference kind they imply. */
const LABEL_KINDS: ReadonlyArray<readonly [RegExp, KevReferenceKind]> = [
  [/^bod\s/i, 'bod_guidance'],
  [/^forensics?\s+triage/i, 'forensic_triage'],
  [/^cisa\s/i, 'cisa'],
];

/**
 * Classify a reference URL. A recognized segment label wins — it states CISA's
 * own intent for the link — and anything else falls back to the host: the NVD
 * detail path, any cisa.gov host, otherwise a vendor link. A string that does not
 * parse as a URL is `other`.
 */
export function classifyReference(url: string, label?: string): KevReferenceKind {
  if (label) {
    for (const [pattern, kind] of LABEL_KINDS) {
      if (pattern.test(label)) return kind;
    }
  }
  let host: string;
  let pathname: string;
  try {
    const parsed = new URL(url);
    host = parsed.hostname.toLowerCase();
    pathname = parsed.pathname;
  } catch {
    return 'other';
  }
  if (host === 'nvd.nist.gov' && pathname.startsWith('/vuln/detail/')) return 'nvd';
  if (host === 'cisa.gov' || host.endsWith('.cisa.gov')) return 'cisa';
  return 'vendor';
}

/** A leading `<Label>:` on a `notes` segment, with the rest of the segment after it. */
const LABELED_SEGMENT = /^([^:]{1,60}):\s*(https?:\/\/\S+)$/;

/** Text that opens with a URL scheme. */
const URL_START = /^https?:\/\//i;

/** A URL scheme anywhere in the text. */
const URL_SCHEME = /https?:\/\//i;

/** One URL inside a segment: from its scheme to the next whitespace. */
const URL_TOKEN = /https?:\/\/\S+/gi;

/** A comma that opens the next URL of a comma-joined run. */
const COMMA_BEFORE_URL = /,(?=https?:\/\/)/i;

/** Punctuation that closes the sentence or list around a URL rather than the URL itself. */
const TRAILING_PUNCTUATION = new Set([',', '.', '"']);

/** Parsed shape of a KEV entry's `notes` field. */
export interface ParsedKevNotes {
  commentary?: string;
  references: KevReference[];
}

/** The final whitespace-free run of `text` — empty when it ends in whitespace. */
function finalRun(text: string): string {
  let start = text.length;
  while (start > 0 && !/\s/.test(text.charAt(start - 1))) start--;
  return text.slice(start);
}

/**
 * Split `notes` on `;`, except where the `;` belongs to a URL. A piece that
 * follows a URL with no space between them and does not open a URL of its own
 * continues that URL (`…glibc.git;a=commitdiff;h=…`); `url;https://…` and `;;`
 * still split.
 *
 * Whether the last segment ends in a URL is carried from piece to piece rather
 * than re-read from the growing segment, so a long `;`-joined run stays linear.
 */
function splitSegments(notes: string): string[] {
  const segments: string[] = [];
  let endsInUrl = false;
  for (const piece of notes.split(';')) {
    if (endsInUrl && /^\S/.test(piece) && !URL_START.test(piece)) {
      segments[segments.length - 1] += `;${piece}`;
      /* With no whitespace in the piece, the URL run just grew and still ends the segment. */
      if (/\s/.test(piece)) endsInUrl = URL_SCHEME.test(finalRun(piece));
    } else {
      segments.push(piece);
      endsInUrl = URL_SCHEME.test(finalRun(piece));
    }
  }
  return segments;
}

/**
 * Strip what closes the sentence around a URL: trailing `,` `.` `"`, and a `)`
 * with no matching `(` inside the URL. A balanced `)` is part of the path, as in
 * `…-(cve-2020-14472)`. One pass from the end, against a paren balance counted
 * once, so a long closing run stays linear.
 */
function trimUrl(token: string): string {
  let unmatchedClosing = 0;
  for (const char of token) {
    if (char === ')') unmatchedClosing++;
    else if (char === '(') unmatchedClosing--;
  }
  let end = token.length;
  while (end > 0) {
    const char = token.charAt(end - 1);
    if (TRAILING_PUNCTUATION.has(char)) {
      end--;
    } else if (char === ')' && unmatchedClosing > 0) {
      unmatchedClosing--;
      end--;
    } else {
      break;
    }
  }
  return token.slice(0, end);
}

/**
 * Every URL in a segment, in order. A comma run (`url, url` or `url,url`)
 * splits into its URLs; a comma inside a URL that is not followed by another
 * URL stays part of it.
 */
function extractUrls(segment: string): string[] {
  return (segment.match(URL_TOKEN) ?? [])
    .flatMap((token) => token.split(COMMA_BEFORE_URL))
    .map(trimUrl);
}

/**
 * Split a KEV `notes` value into references and free prose. Segments are
 * `;`-delimited. A segment shaped `<Label>: <url>` yields one labeled reference,
 * the label kept verbatim so a caller sees CISA's own wording. From any other
 * segment every URL becomes an unlabeled reference classified by host — URLs
 * come comma-joined and embedded in prose (`please see: <url>`, `(<url>)`,
 * `<url> and <url>`) as well as alone. A segment holding anything besides URLs,
 * commas, and whitespace is also kept whole as commentary, URLs included, so the
 * prose around them still reads.
 */
export function parseKevNotes(notes: string): ParsedKevNotes {
  const references: KevReference[] = [];
  const prose: string[] = [];

  for (const raw of splitSegments(notes)) {
    const segment = raw.trim();
    if (segment === '') continue;

    const labeled = LABELED_SEGMENT.exec(segment);
    const labeledUrls = labeled?.[2] ? extractUrls(labeled[2]) : [];
    const [labeledUrl] = labeledUrls;
    if (labeled?.[1] && labeledUrl && labeledUrls.length === 1 && !/^https?$/i.test(labeled[1])) {
      const label = labeled[1].trim();
      references.push({ kind: classifyReference(labeledUrl, label), label, url: labeledUrl });
      continue;
    }

    for (const url of extractUrls(segment)) {
      references.push({ kind: classifyReference(url), url });
    }
    if (segment.replace(URL_TOKEN, '').replace(/[\s,]/g, '') !== '') prose.push(segment);
  }

  const commentary = prose.join('; ').trim();
  return { references, ...(commentary ? { commentary } : {}) };
}

/**
 * Read the directive a KEV entry cites from its `requiredAction` and `notes`.
 * BOD 26-04 wins when both appear (it supersedes and revokes 22-01); neither
 * present yields `null` rather than an inference from the entry's age.
 */
export function readDirective(requiredAction: string, notes: string): KevDirective {
  const haystack = `${requiredAction}\n${notes}`;
  if (/\bBOD\s*26-04\b/i.test(haystack)) return 'BOD 26-04';
  if (/\bBOD\s*22-01\b/i.test(haystack)) return 'BOD 22-01';
  return null;
}

/**
 * The shapes every KEV surface advertises for the three fields it is addressed
 * and sorted by. Defined here rather than imported from the output schema, which
 * imports this module.
 */
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,19}$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const CWE_ID = /^CWE-[0-9]+$/;

/** One raw record from the KEV feed, typed as the published schema describes it. */
export interface RawKevRecord {
  cveID?: unknown;
  cwes?: unknown;
  dateAdded?: unknown;
  dueDate?: unknown;
  forensicTriage?: unknown;
  knownRansomwareCampaignUse?: unknown;
  notes?: unknown;
  product?: unknown;
  requiredAction?: unknown;
  shortDescription?: unknown;
  vendorProject?: unknown;
  vulnerabilityName?: unknown;
}

function str(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

/**
 * Map one raw feed record to the normalized domain record. Returns `null` for an
 * entry this server cannot serve: no CVE ID in the pattern every surface
 * addresses it by, or no `dateAdded` / `dueDate` in the calendar-date shape the
 * deadline fields are declared as.
 *
 * The feed is upstream text, and these three fields are published under exactly
 * these patterns on the surfaces that return them — so one entry that drifts off
 * shape would fail validation for the whole page it lands on, taking a search
 * down rather than itself. All three are required by the published KEV schema
 * and present on every record in the live catalog. The snapshot loader rejects
 * the entire feed when normalization fails, preserving membership from the last
 * valid snapshot rather than treating an unusable record as absent.
 */
export function toKevRecord(raw: RawKevRecord): KevRecord | null {
  const cveId = str(raw.cveID).toUpperCase();
  if (!CVE_ID.test(cveId)) return null;

  const dateAdded = str(raw.dateAdded);
  const dueDate = str(raw.dueDate);
  if (!ISO_DATE.test(dateAdded) || !ISO_DATE.test(dueDate)) return null;

  const notes = str(raw.notes);
  const requiredAction = str(raw.requiredAction);
  const parsed = parseKevNotes(notes);

  return {
    cveId,
    vendorProject: str(raw.vendorProject),
    product: str(raw.product),
    vulnerabilityName: str(raw.vulnerabilityName),
    dateAdded,
    shortDescription: str(raw.shortDescription),
    requiredAction,
    dueDate,
    knownRansomwareCampaignUse:
      str(raw.knownRansomwareCampaignUse) === 'Known' ? 'Known' : 'Unknown',
    forensicTriage: str(raw.forensicTriage) === 'Yes' ? 'Yes' : 'No',
    /* `cwes` is optional upstream and published under this pattern; a member off
     * it is dropped rather than carried into a result page it would invalidate. */
    cwes: Array.isArray(raw.cwes)
      ? raw.cwes.filter((cwe): cwe is string => typeof cwe === 'string' && CWE_ID.test(cwe))
      : [],
    references: parsed.references,
    ...(parsed.commentary ? { notesCommentary: parsed.commentary } : {}),
    directive: readDirective(requiredAction, notes),
    kevUrl: kevCatalogUrl(cveId),
  };
}

/** Whole days from `from` to `to`, both `YYYY-MM-DD`. Negative when `to` is earlier. */
export function daysBetween(from: string, to: string): number {
  const start = Date.parse(`${from}T00:00:00Z`);
  const end = Date.parse(`${to}T00:00:00Z`);
  if (Number.isNaN(start) || Number.isNaN(end)) return 0;
  return Math.round((end - start) / 86_400_000);
}

/**
 * The four KEV fields tracked for post-addition revisions in `cisagov/kev-data`,
 * compared as raw non-empty trimmed strings so column backfills (`undefined` →
 * value) and trailing-whitespace cleanups never emit spurious revisions.
 */
export const KEV_TRACKED_SNAPSHOT_FIELDS = [
  'dueDate',
  'requiredAction',
  'knownRansomwareCampaignUse',
  'forensicTriage',
] as const;

/** One KEV entry reduced to its raw non-empty trimmed tracked fields. */
export interface KevHistoryEntry {
  dueDate?: string;
  forensicTriage?: string;
  knownRansomwareCampaignUse?: string;
  requiredAction?: string;
}

/** One parseable `known_exploited_vulnerabilities.json` snapshot for history diffing. */
export interface ParsedKevHistorySnapshot {
  catalogVersion: string;
  entries: Map<string, KevHistoryEntry>;
}

/** Diff between two consecutive parseable KEV history snapshots. */
export interface KevHistoryDiff {
  readded: string[];
  removed: KevRemovedEntry[];
  revisions: Array<{ cveId: string; revision: KevRevision }>;
}

/** Compact tuple for persisting a single baseline entry: `[dueDate, actionIndex, ransomware, forensicTriage]`. */
export type CompactHistoryTuple = [string | null, number, string | null, string | null];

/** Interned on-disk representation of a KEV history baseline snapshot (~102 KB vs ~350 KB naive). */
export interface CompactKevHistoryBaseline {
  actions: string[];
  entries: Record<string, CompactHistoryTuple>;
}

function rawNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Parse a raw `known_exploited_vulnerabilities.json` snapshot for history
 * diffing without applying `toKevRecord()` defaults (which coerce an absent
 * `forensicTriage` to `'No'` and would manufacture false revisions on the
 * `2026-09-01` column backfill). Returns `null` when the JSON is truncated,
 * malformed, or has an inconsistent envelope or duplicate/invalid CVE ID.
 */
export function parseRawKevHistorySnapshot(rawText: string): ParsedKevHistorySnapshot | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return null;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const envelope = parsed as {
    catalogVersion?: unknown;
    count?: unknown;
    vulnerabilities?: unknown;
  };
  const catalogVersion = rawNonEmptyString(envelope.catalogVersion);
  if (!catalogVersion || !Array.isArray(envelope.vulnerabilities)) return null;
  if (
    envelope.count !== undefined &&
    (!Number.isSafeInteger(envelope.count) || envelope.count !== envelope.vulnerabilities.length)
  ) {
    return null;
  }

  const entries = new Map<string, KevHistoryEntry>();
  for (const item of envelope.vulnerabilities) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
    const raw = item as RawKevRecord;
    const cveId = rawNonEmptyString(raw.cveID)?.toUpperCase();
    if (!cveId || !CVE_ID.test(cveId) || entries.has(cveId)) return null;

    const entry: KevHistoryEntry = {};
    const dueDate = rawNonEmptyString(raw.dueDate);
    if (dueDate !== undefined) {
      if (!ISO_DATE.test(dueDate)) return null;
      entry.dueDate = dueDate;
    }
    const requiredAction = rawNonEmptyString(raw.requiredAction);
    if (requiredAction !== undefined) entry.requiredAction = requiredAction;
    const ransomware = rawNonEmptyString(raw.knownRansomwareCampaignUse);
    if (ransomware !== undefined) entry.knownRansomwareCampaignUse = ransomware;
    const forensicTriage = rawNonEmptyString(raw.forensicTriage);
    if (forensicTriage !== undefined) entry.forensicTriage = forensicTriage;
    entries.set(cveId, entry);
  }

  return { catalogVersion, entries };
}

/**
 * Diff two consecutive parseable snapshots (`prev` → `curr`) and emit removals,
 * re-additions of previously removed entries, and raw non-empty trimmed field
 * revisions in deterministic CVE and field order.
 */
export function diffKevHistorySnapshots(
  prev: ReadonlyMap<string, KevHistoryEntry>,
  curr: ReadonlyMap<string, KevHistoryEntry>,
  currentlyRemoved: ReadonlyMap<string, KevRemovedEntry>,
  catalogVersion: string,
  changedOn: string,
): KevHistoryDiff {
  const removed: KevRemovedEntry[] = [];
  const readded: string[] = [];
  const revisions: Array<{ cveId: string; revision: KevRevision }> = [];

  for (const cveId of [...prev.keys()].sort()) {
    if (curr.has(cveId)) continue;
    const oldEntry = prev.get(cveId);
    if (!oldEntry) continue;
    removed.push({ cveId, removedOn: changedOn, lastDueDate: oldEntry.dueDate ?? '' });
    revisions.push({
      cveId,
      revision: {
        catalogVersion,
        changedOn,
        field: 'catalogMembership',
        from: 'listed',
        to: 'removed',
      },
    });
  }

  for (const cveId of [...curr.keys()].sort()) {
    const oldEntry = prev.get(cveId);
    if (!oldEntry) {
      if (currentlyRemoved.has(cveId)) {
        readded.push(cveId);
        revisions.push({
          cveId,
          revision: {
            catalogVersion,
            changedOn,
            field: 'catalogMembership',
            from: 'removed',
            to: 'listed',
          },
        });
      }
      continue;
    }

    const newEntry = curr.get(cveId);
    if (!newEntry) continue;
    for (const field of KEV_TRACKED_SNAPSHOT_FIELDS) {
      const from = oldEntry[field];
      const to = newEntry[field];
      if (from !== undefined && to !== undefined && from !== to) {
        revisions.push({
          cveId,
          revision: { catalogVersion, changedOn, field, from, to },
        });
      }
    }
  }

  return { readded, removed, revisions };
}

/** Intern `requiredAction` strings and pack a baseline snapshot for disk caching. */
export function compactHistoryBaseline(
  entries: ReadonlyMap<string, KevHistoryEntry>,
): CompactKevHistoryBaseline {
  const actions: string[] = [];
  const actionIndex = new Map<string, number>();
  const packed: Record<string, CompactHistoryTuple> = Object.create(null);

  for (const cveId of [...entries.keys()].sort()) {
    const entry = entries.get(cveId);
    if (!entry) continue;
    let idx = -1;
    if (entry.requiredAction !== undefined) {
      const existing = actionIndex.get(entry.requiredAction);
      if (existing !== undefined) {
        idx = existing;
      } else {
        idx = actions.length;
        actions.push(entry.requiredAction);
        actionIndex.set(entry.requiredAction, idx);
      }
    }
    packed[cveId] = [
      entry.dueDate ?? null,
      idx,
      entry.knownRansomwareCampaignUse ?? null,
      entry.forensicTriage ?? null,
    ];
  }

  return { actions, entries: packed };
}

/** Expand a compact cached baseline back into a lossless `Map<cveId, KevHistoryEntry>`. */
export function expandHistoryBaseline(
  compact: CompactKevHistoryBaseline,
): Map<string, KevHistoryEntry> {
  const entries = new Map<string, KevHistoryEntry>();
  for (const [cveId, tuple] of Object.entries(compact.entries)) {
    const [dueDate, actionIdx, ransomware, forensicTriage] = tuple;
    const entry: KevHistoryEntry = {};
    if (dueDate !== null) entry.dueDate = dueDate;
    if (actionIdx >= 0) {
      const action = compact.actions[actionIdx];
      if (action !== undefined) entry.requiredAction = action;
    }
    if (ransomware !== null) entry.knownRansomwareCampaignUse = ransomware;
    if (forensicTriage !== null) entry.forensicTriage = forensicTriage;
    entries.set(cveId, entry);
  }
  return entries;
}
