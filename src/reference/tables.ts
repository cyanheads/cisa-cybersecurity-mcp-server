/**
 * @fileoverview The static reference blocks `cisa_list_reference` serves — the
 * field definitions and enumerated values for the other tools. Pure data: no
 * network call, no service dependency, so the tool stays callable while another
 * tool is failing and can be the routing target of every recovery hint.
 * @module reference/tables
 */

import { KEV_HISTORY_START, KEV_REVISION_FIELDS } from '@/services/kev-catalog/types.js';
import { SEVERITY_BANDS } from './cvss.js';
import { SECTOR_FILTER_VALUES } from './sectors.js';

/** Topics `cisa_list_reference` accepts. */
export const REFERENCE_TOPICS = [
  'directives',
  'kev_fields',
  'ssvc_values',
  'sectors',
  'advisory_id_formats',
  'severity_bands',
  'sources',
] as const;

/** One reference topic name. */
export type ReferenceTopic = (typeof REFERENCE_TOPICS)[number];

/** One decoded term within a topic. */
export interface ReferenceEntry {
  description: string;
  key: string;
  label: string;
  values?: string[];
}

/** A topic's static header and entries. */
export interface ReferenceBlock {
  entries: ReferenceEntry[];
  summary: string;
  title: string;
}

/** Static content per topic. The `sources` topic's entries describe the live arm below them. */
export const REFERENCE_BLOCKS: Record<ReferenceTopic, ReferenceBlock> = {
  directives: {
    title: 'BOD 26-04 remediation timelines',
    summary:
      'Binding Operational Directive 26-04 sets federal remediation deadlines from four decision points: whether the asset is publicly exposed, whether the CVE is in the KEV catalog, whether exploitation is automatable, and the technical impact of a successful exploit. The sixteen combinations and their timelines are returned in timelineTable. BOD 26-04 supersedes and revokes BOD 22-01 and BOD 19-02.',
    entries: [
      {
        key: 'publiclyExposed',
        label: 'Publicly Exposed',
        description:
          "The only decision point CISA cannot publish — it is a property of the caller's estate. Supply it as assetExposure on cisa_get_ssvc.",
        values: ['publicly_exposed', 'not_publicly_exposed', 'unknown'],
      },
      {
        key: 'inKev',
        label: 'In the KEV',
        description:
          "Read from this server's KEV catalog snapshot, never from the caller. Check it directly with cisa_check_cve_status.",
        values: ['true', 'false'],
      },
      {
        key: 'automatable',
        label: 'Automatable by Adversary',
        description:
          'The SSVC Automatable decision point CISA publishes per CVE through Vulnrichment. Fetch it with cisa_get_ssvc.',
        values: ['yes', 'no'],
      },
      {
        key: 'technicalImpact',
        label: 'Technical Impact',
        description:
          'The SSVC Technical Impact decision point CISA publishes per CVE through Vulnrichment. Fetch it with cisa_get_ssvc.',
        values: ['partial', 'total'],
      },
      {
        key: 'timelineLabel',
        label: 'Agency timeline',
        description:
          'The directive\'s own wording for the deadline a row implies. "3 days & forensic triage" means remediate or mitigate within three days and carry out a forensic triage of the asset. "Fix on system upgrade" is a condition, not a day count, so remediationTimelineDays is null for those rows.',
        values: [
          '3 days & forensic triage',
          '3 days',
          '14 days',
          '60 days',
          'Fix on system upgrade',
        ],
      },
      {
        key: 'assignedDueDate',
        label: 'Assigned KEV due date vs. computed timeline',
        description:
          'Table 1 does not reproduce the dueDate CISA assigns a KEV entry. The assignment reflects values at the time of addition and judgment this server cannot observe, so the computed timeline and the assigned due date are reported as two separate facts and never reconciled.',
      },
    ],
  },
  kev_fields: {
    title: 'KEV catalog record fields',
    summary:
      "Definitions for KEV catalog fields and the values of enumerated fields. Vendor and product filters match substrings of CISA's published labels. Search with cisa_search_kev for suggestions from the current snapshot.",
    entries: [
      {
        key: 'cveID',
        label: 'CVE ID',
        description: 'The CVE identifier, matching ^CVE-[0-9]{4}-[0-9]{4,19}$.',
      },
      {
        key: 'vendorProject',
        label: 'Vendor / project',
        description:
          "CISA's own vendor label. Free text, not a CPE vendor component, and not normalized against any registry.",
      },
      {
        key: 'product',
        label: 'Product',
        description: "CISA's own product label. Free text, like vendorProject.",
      },
      {
        key: 'dateAdded',
        label: 'Date added',
        description: `The date CISA added the entry, YYYY-MM-DD. The upstream KEV JSON feed itself carries no per-record modified timestamp; this server tracks post-addition revisions and removals separately from cisagov/kev-data (CC0-1.0) since ${KEV_HISTORY_START} and surfaces them via revisions, removedOn, lastDueDate, and changedFrom/changedTo.`,
      },
      {
        key: 'dueDate',
        label: 'Due date',
        description:
          'The federal remediation deadline CISA assigned, YYYY-MM-DD. Historical gaps from dateAdded vary. BOD 26-04 sets a 3- or 14-day timeline for vulnerabilities in KEV, depending on its Table 1 decision points.',
      },
      {
        key: 'knownRansomwareCampaignUse',
        label: 'Known ransomware campaign use',
        description:
          'Whether CISA has linked the vulnerability to a ransomware campaign. "Unknown" means CISA has no such link on record, not that no link exists.',
        values: ['Known', 'Unknown'],
      },
      {
        key: 'forensicTriage',
        label: 'Forensic triage',
        description: 'Whether the entry falls in the BOD 26-04 three-day forensic-triage tier.',
        values: ['Yes', 'No'],
      },
      {
        key: 'cwes',
        label: 'CWEs',
        description:
          'Associated CWE identifiers, matching ^CWE-[0-9]+$. Empty on some entries — a CWE filter excludes those regardless of relevance.',
      },
      {
        key: 'notes',
        label: 'Notes',
        description:
          'A semicolon-delimited field carrying reference URLs, alone, comma-joined, or inside prose. This server parses every URL into a references array, in notes order (each classified nvd, cisa, bod_guidance, forensic_triage, vendor, or other), and keeps the prose segments verbatim as notesCommentary. Every entry carries an NVD detail URL.',
      },
      {
        key: 'directive',
        label: 'Directive cited',
        description:
          "Which binding operational directive the entry cites in requiredAction or notes. Most entries cite neither, and this server reports null for those rather than inferring one from the entry's age.",
        values: ['BOD 26-04', 'BOD 22-01', 'none'],
      },
      {
        key: 'revisions',
        label: 'Post-addition revisions',
        description: `Oldest-first log of post-addition changes tracked since ${KEV_HISTORY_START} from cisagov/kev-data (CC0-1.0), carrying catalogVersion, changedOn (UTC commit date, YYYY-MM-DD), field, from, and to. Returned under detail "full" on cisa_check_cve_status, cisa_search_kev (filtered to changedFrom/changedTo when set), and cisa://kev/{cveId}; omitted when empty or under detail "summary".`,
        values: [...KEV_REVISION_FIELDS],
      },
      {
        key: 'removedOn',
        label: 'Removed on',
        description: `UTC commit date when a formerly listed entry left the KEV catalog, YYYY-MM-DD, tracked since ${KEV_HISTORY_START} from cisagov/kev-data (CC0-1.0). Present on removed entries (inKev false) across cisa_check_cve_status, cisa://kev/{cveId}, and the date-filtered removed array on cisa_search_kev when changedFrom or changedTo is set.`,
      },
      {
        key: 'lastDueDate',
        label: 'Last due date',
        description: `The federal remediation due date a removed KEV entry last carried before leaving the catalog, YYYY-MM-DD, tracked since ${KEV_HISTORY_START} from cisagov/kev-data (CC0-1.0). Paired with removedOn on removed entries under both full and summary detail.`,
      },
    ],
  },
  ssvc_values: {
    title: 'SSVC decision points published by CISA',
    summary:
      'CISA publishes three SSVC decision points per enriched CVE as a CVE Authorized Data Publisher. Coverage is incomplete — not every published CVE, including some in the KEV catalog, has a record — and a published value can predate a later KEV addition that contradicts it.',
    entries: [
      {
        key: 'Exploitation',
        label: 'Exploitation',
        description:
          'Evidence of active exploitation at the time the record was published. Values outside the documented set are passed through verbatim rather than coerced.',
        values: ['none', 'poc', 'active'],
      },
      {
        key: 'Automatable',
        label: 'Automatable',
        description:
          'Whether an adversary can reliably automate reconnaissance, weaponization, delivery, and exploitation of the vulnerability. Feeds the BOD 26-04 Table 1 lookup.',
        values: ['yes', 'no'],
      },
      {
        key: 'Technical Impact',
        label: 'Technical Impact',
        description:
          'How much control a successful exploit yields. Note the space in the published key name. Feeds the BOD 26-04 Table 1 lookup.',
        values: ['partial', 'total'],
      },
      {
        key: 'ssvcTimestamp',
        label: 'Decision timestamp',
        description:
          'When CISA published the decision points. Compare it against the KEV dateAdded: a timestamp earlier than the addition means the Exploitation value may not reflect current status.',
      },
      {
        key: 'cveState',
        label: 'CVE metadata state',
        description:
          'Verbatim cveMetadata.state from the fetched Vulnrichment record (such as PUBLISHED or REJECTED). Omitted when no record was fetched (404 not_found or fetch_failed) or when a sparse record carries no state. REJECTED records carry rejectedReason when published in containers.cna.rejectedReasons and receive rejection-specific guidance rather than an incomplete-coverage claim.',
        values: ['PUBLISHED', 'REJECTED'],
      },
      {
        key: 'coverage',
        label: 'Coverage',
        description:
          'A published CVE with no CISA-authored enrichment container returns found false with incomplete-coverage guidance rather than an error. A REJECTED CVE without SSVC still returns found false, but carries cveState REJECTED, rejectedReason when present, and rejection-specific guidance instead of suggesting future enrichment. Records carrying CVSS and CWE but no SSVC metric return those values with a note that no decision points were published.',
      },
    ],
  },
  sectors: {
    title: 'Critical-infrastructure sectors',
    summary:
      'The sixteen canonical sector names plus the Multiple sentinel, as the advisory corpus spells them. The upstream sector note is free-form prose rather than an enum, so this server matches canonical names longest-first and keeps the verbatim text alongside the normalized set. Coverage is near-zero before 2017 (only rare revised advisories carry one), and an advisory with no sector note at all cannot match a sector filter; a sector search reports how many of the advisories currently in the index carry none.',
    entries: [
      {
        key: 'canonical',
        label: 'Accepted sector filter values',
        description:
          'Every value the sector filter on cisa_search_ics_advisories accepts. Multiple is the sentinel the corpus uses for an advisory affecting many sectors; it is not one of the sixteen named sectors.',
        values: [...SECTOR_FILTER_VALUES],
      },
      {
        key: 'coverage',
        label: 'Coverage window',
        description:
          'Near-zero coverage before 2017 (only rare revised advisories such as ICSA-12-349-01 and ICSA-15-335-03 carry a sector note), partial 2017 through 2022, complete from 2023. A sector filter excludes almost every pre-2017 advisory regardless of which sectors it affects.',
      },
      {
        key: 'sectorsRaw',
        label: 'Verbatim note',
        description:
          'Every advisory response carries sectorsRaw, the note text exactly as published, so nothing is lost to normalization — including the handful of advisories whose upstream typos resolve to no canonical name.',
      },
    ],
  },
  advisory_id_formats: {
    title: 'ICS advisory ID formats',
    summary:
      "Advisory IDs are uppercase in the document and lowercase in the filename. This server accepts either — case, surrounding whitespace, and a trailing .json are normalized — and returns every ID in the uppercase form. The YY-DDD date encoded in the ID supplies CISA's published release date (falling back to CSAF tracking.initial_release_date only if out of range), reported separately from initialReleaseDate.",
    entries: [
      {
        key: 'ICSA',
        label: 'ICS advisory',
        description:
          'Industrial control system advisories, nearly all of the corpus: ICSA-YY-DDD-NN, where DDD is the day of year. Web version at https://www.cisa.gov/news-events/ics-advisories/{id}.',
        values: ['ICSA-26-260-07', 'ICSA-10-316-01A'],
      },
      {
        key: 'ICSMA',
        label: 'ICS medical advisory',
        description:
          'Medical device advisories, a small minority of the corpus: ICSMA-YY-DDD-NN. Web version at https://www.cisa.gov/news-events/ics-medical-advisories/{id}.',
        values: ['ICSMA-26-253-02'],
      },
      {
        key: 'suffix',
        label: 'Revision suffix',
        description:
          'Most IDs carry no suffix. Some carry a single letter A through F marking a revision, and one carries a numeric suffix, ICSA-16-231-01-0.',
        values: ['ICSA-26-260-07', 'ICSA-10-316-01A', 'ICSA-16-231-01-0'],
      },
    ],
  },
  severity_bands: {
    title: 'CVSS severity bands',
    summary:
      "The advisory corpus carries structured CVSS v3 and v2 scores and no structured v4 anywhere — where CVSS v4 appears it is prose inside a details note, surfaced as a note and never parsed into a score field. cvss_v3 always carries an upstream baseSeverity; cvss_v2 never does, so a v2-only advisory's band is derived here and flagged severityDerived.",
    entries: [
      {
        key: 'bands',
        label: 'Band labels',
        description:
          'The five band labels the severity filter accepts. The two scales differ: CVSS v2 has no NONE and no CRITICAL band, so a 10.0 v2 score bands as HIGH.',
        values: [...SEVERITY_BANDS],
      },
      {
        key: 'maxCvss',
        label: 'How maxCvss is computed',
        description:
          'The maximum baseScore across every vulnerabilities[].scores[] entry in the advisory. document.aggregate_severity exists on only a few dozen documents and is never relied on. Some advisories score only in v2, and a few carry no CVSS at all and cannot match a score filter; a score-filtered search reports both counts for the advisories currently in the index.',
      },
    ],
  },
  sources: {
    title: 'Live data sources',
    summary:
      'What this server currently holds, read from in-process state with no network call. Use it when another tool fails to check KEV verification and whether the ICS advisory index is still on its first seed, readable, or has partial coverage.',
    entries: [
      {
        key: 'kev',
        label: 'KEV catalog snapshot',
        description: `An in-memory snapshot of the KEV JSON feed, refreshed with a conditional GET on its cron. kevFreshness reports the last attempted check and last successful verification, and marks a retained snapshot stale after a failed check. kevHistory reports the coverage window (since ${KEV_HISTORY_START} from cisagov/kev-data, CC0-1.0) and refresh status for post-addition revisions and removals. catalogVersion and count are null until a snapshot loads.`,
      },
      {
        key: 'csafMirror',
        label: 'ICS advisory index',
        description:
          'A local SQLite index of the CSAF advisory corpus, refreshed once at startup and then on a schedule unless the operator turned refresh off. ready means the index is readable, even after a partial seed with usable rows. A partial seed or refresh retains applied rows and reports failedDocumentCount. lastCompletedAt and lastSuccessfulCheckpoint identify the last wholly successful sync, while checkpoint tracks ingested revisions. A busy index is transient: retry shortly. unavailableReason identifies permanent open failures fixed through CISA_CSAF_MIRROR_PATH.',
      },
      {
        key: 'vulnrichment',
        label: 'Vulnrichment enrichment',
        description:
          'Fetched per CVE on demand and cached; the repository is far too large to mirror. Nothing is held at rest beyond the cache.',
      },
      {
        key: 'feeds',
        label: 'RSS feed windows',
        description:
          'Six CISA publication feeds, each a fixed rolling window with no history and no conditional-GET mechanism: advisories, alerts, ics, and ics_medical serve 30 items; cybersecurity_advisories and analysis_reports serve 10 items. Each feed is fetched at most once per TTL window and its parsed window is held in memory.',
      },
    ],
  },
};
