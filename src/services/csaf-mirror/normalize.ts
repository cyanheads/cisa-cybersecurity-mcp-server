/**
 * @fileoverview Pure normalization for CSAF ICS advisories — advisory-ID
 * normalization, product-tree flattening, CVSS computation, sector extraction,
 * the `changes.csv` manifest parser, search projections and legacy cursor keys.
 * Every function here takes a parsed document (or a string) and returns
 * plain data, which is what makes the whole ingest path unit-testable against a
 * fixture.
 * @module services/csaf-mirror/normalize
 */

import { validationError } from '@cyanheads/mcp-ts-core/errors';
import type { MirrorRow } from '@cyanheads/mcp-ts-core/mirror';
import { deriveCvssV2Severity, deriveCvssV3Severity } from '@/reference/cvss.js';
import { extractSectors, SECTOR_NOTE_TITLE } from '@/reference/sectors.js';
import { foldLabel } from '@/services/label-search.js';
import { assertSearchTextLength, wordNumberVariants } from '@/services/search-text.js';
import type {
  AdvisoryAcknowledgment,
  AdvisoryHeader,
  AdvisoryMaxCvss,
  AdvisoryNote,
  AdvisoryProducts,
  AdvisoryReference,
  AdvisoryRemediation,
  AdvisoryRevision,
  AdvisoryScore,
  AdvisorySeries,
  AdvisorySummary,
  AdvisoryVendor,
  AdvisoryVulnerability,
  NormalizedAdvisory,
} from './types.js';

/** Raw-content base for the CSAF repository's OT (ICS) distribution. */
export const CSAF_OT_BASE =
  'https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white';

/**
 * The canonical advisory-ID pattern — the uppercase form every stored ID takes.
 * Both real suffix forms are covered: a single letter (`A`–`F`, 120 documents
 * at the 2026-09-24 index checkpoint) and the one numeric form,
 * `ICSA-16-231-01-0`. `ICS[AM]` would spell `ICSA` or `ICSM` and reject every
 * `ICSMA-` advisory, so the alternation is spelled out.
 *
 * No flag: the pattern is advertised in JSON Schema, which has no flags, so a
 * `/i` here would mean one thing to this server and a stricter thing to every
 * client that validates against the advertised schema. Caller input reaches it
 * only after {@link normalizeAdvisoryId}.
 */
export const ADVISORY_ID_PATTERN = /^ICS(A|MA)-\d{2}-\d{3}-\d{2}(?:[A-Z]|-\d+)?$/;

/** The fixed-width series and date/sequence of an already validated canonical ID. */
export function advisoryIdBase(advisoryId: string): string {
  const baseLength = advisoryId.startsWith('ICSMA-')
    ? 'ICSMA-YY-DDD-NN'.length
    : 'ICSA-YY-DDD-NN'.length;
  return advisoryId.slice(0, baseLength);
}

/**
 * The date an advisory ID encodes, `YYYY-MM-DD` — year `20YY`, day of year
 * `DDD` — or `null` when the day is out of range for that year or the input is
 * not an advisory ID. It is CISA's release date, which `published` stores;
 * `initialReleaseDate` keeps CSAF `tracking.initial_release_date` verbatim
 * (which on a republished vendor advisory is often the vendor's earlier date).
 */
export function advisoryIdDate(advisoryId: string): string | null {
  const match = /^ICS(?:A|MA)-(\d{2})-(\d{3})-/.exec(advisoryId);
  if (!match) return null;
  const year = 2000 + Number(match[1]);
  const day = Number(match[2]);
  const date = new Date(Date.UTC(year, 0, day));
  return day >= 1 && date.getUTCFullYear() === year ? date.toISOString().slice(0, 10) : null;
}

/**
 * The shape of a document path inside a distribution directory: a four-digit
 * year, one filename, `.json`. Every distribution publishes exactly this —
 * `2026/icsa-26-260-07.json`, `2019/icsma-19-253-02.json`, `2026/va-26-260-01.json`.
 *
 * Paths arrive from `changes.csv` and from archive entry names, both of which
 * are upstream text rather than anything this server composed. A path is
 * appended to the distribution base to build the fetch URL of the document and
 * the `csafUrl` every advisory response carries, so one carrying `../`, a
 * second directory, a query, or a fragment would point both at something other
 * than the advisory it claims to be. Anything off this shape is not addressable
 * as an advisory and is dropped.
 */
const CSAF_SOURCE_PATH = /^\d{4}\/[A-Za-z0-9][A-Za-z0-9._-]*\.json$/;

/** Whether a repository-relative path is addressable as an advisory document. */
export function isCsafSourcePath(path: string): boolean {
  return CSAF_SOURCE_PATH.test(path);
}

/**
 * Normalize a caller-supplied advisory ID: trim, strip a trailing `.json`, and
 * uppercase. Each step is one-to-one and meaning-preserving — the document spells
 * the ID uppercase and the filename spells it lowercase, so both must resolve.
 */
export function normalizeAdvisoryId(input: string): string {
  return input
    .trim()
    .replace(/\.json$/i, '')
    .toUpperCase();
}

/** The series prefix an advisory ID carries. */
export function advisorySeries(advisoryId: string): AdvisorySeries {
  return advisoryId.toUpperCase().startsWith('ICSMA') ? 'ICSMA' : 'ICSA';
}

/** Whether a URL is an https advisory page served by cisa.gov itself. */
function isCisaAdvisoryUrl(value: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  return (
    parsed.protocol === 'https:' &&
    (host === 'cisa.gov' || host.endsWith('.cisa.gov')) &&
    parsed.pathname.includes('/news-events/ics')
  );
}

/** The cisa.gov web path for an advisory, by series. */
export function advisoryWebUrl(advisoryId: string): string {
  const segment =
    advisorySeries(advisoryId) === 'ICSMA' ? 'ics-medical-advisories' : 'ics-advisories';
  return `https://www.cisa.gov/news-events/${segment}/${advisoryId.toLowerCase()}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function str(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : undefined;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

/** Fold a note title for comparison: lowercase, whitespace collapsed. */
function foldTitle(value: unknown): string {
  return typeof value === 'string' ? value.toLowerCase().replace(/\s+/g, ' ').trim() : '';
}

// ── Product tree ────────────────────────────────────────────────────────────

/** Branch categories that append to a version label rather than opening a level. */
const LABEL_SUFFIX_CATEGORIES = new Set(['specification', 'service_pack', 'patch_level']);

interface FlattenState {
  family: string | undefined;
  productName: string | undefined;
  suffixes: string[];
  vendor: string | undefined;
}

/**
 * Walk the CSAF product tree and flatten it into vendor → product → versions.
 * A branch carrying `product.product_id` is a leaf: the `CSAFPID-*` token is what
 * a vulnerability entry references, so it is kept — it is how a caller maps a CVE
 * to the exact affected versions.
 *
 * Every leaf is kept. `products` is one indivisible section of the outline, so a
 * cap here would drop rows that no re-call can reach, and the product names past
 * it would fall out of the search index too. The largest advisory (585 products)
 * already overflows the inline budget, so its size only affects the
 * `sections: ["products"]` re-call.
 */
export function flattenProductTree(productTree: unknown): AdvisoryProducts {
  const vendors = new Map<
    string,
    Map<string, { family?: string; versions: AdvisoryVersionRow[] }>
  >();
  let productCount = 0;
  const seen = new Map<string, AdvisoryVersionRow>();

  const walk = (branches: unknown, state: FlattenState): void => {
    if (!Array.isArray(branches)) return;
    for (const branch of branches) {
      if (!isRecord(branch)) continue;
      const category = str(branch.category) ?? '';
      const name = str(branch.name) ?? '';
      const next: FlattenState = { ...state, suffixes: [...state.suffixes] };

      if (category === 'vendor') next.vendor = name;
      else if (category === 'product_family') next.family = name;
      else if (category === 'product_name') next.productName = name;
      else if (LABEL_SUFFIX_CATEGORIES.has(category) && name !== '') next.suffixes.push(name);

      const product = isRecord(branch.product) ? branch.product : undefined;
      const productId = product ? str(product.product_id) : undefined;
      if (productId && !seen.has(productId)) {
        productCount += 1;
        const vendorName = next.vendor ?? 'Unspecified';
        const productLabel = next.productName ?? str(product?.name) ?? name ?? 'Unspecified';
        const value = [name || (str(product?.name) ?? ''), ...next.suffixes]
          .filter(Boolean)
          .join(' ');

        const products = vendors.get(vendorName) ?? new Map();
        vendors.set(vendorName, products);
        const entry = products.get(productLabel) ?? {
          ...(next.family ? { family: next.family } : {}),
          versions: [],
        };
        products.set(productLabel, entry);
        const fullName = str(product?.name);
        const row: AdvisoryVersionRow = {
          kind: category || 'product',
          value,
          productId,
          ...(fullName !== undefined ? { name: fullName } : {}),
          ...(isRecord(product?.product_identification_helper)
            ? { identificationHelper: JSON.stringify(product.product_identification_helper) }
            : {}),
        };
        entry.versions.push(row);
        seen.set(productId, row);
      }

      walk(branch.branches, next);
    }
  };

  walk(isRecord(productTree) ? productTree.branches : undefined, {
    vendor: undefined,
    family: undefined,
    productName: undefined,
    suffixes: [],
  });

  const addDefinition = (
    definition: unknown,
    relationship?: Pick<
      AdvisoryVersionRow,
      'relationshipCategory' | 'productReference' | 'relatesToProductReference'
    >,
  ): void => {
    if (!isRecord(definition)) return;
    const productId = str(definition.product_id);
    const name = str(definition.name);
    if (!productId || !name) return;
    const existing = seen.get(productId);
    if (existing) {
      if (relationship) Object.assign(existing, relationship);
      return;
    }
    const products =
      vendors.get('Unspecified') ?? new Map<string, { versions: AdvisoryVersionRow[] }>();
    vendors.set('Unspecified', products);
    const entry = products.get(name) ?? { versions: [] };
    products.set(name, entry);
    const row: AdvisoryVersionRow = {
      kind: relationship ? 'relationship' : 'full_product_name',
      value: name,
      name,
      productId,
      ...relationship,
      ...(isRecord(definition.product_identification_helper)
        ? { identificationHelper: JSON.stringify(definition.product_identification_helper) }
        : {}),
    };
    entry.versions.push(row);
    seen.set(productId, row);
    productCount += 1;
  };
  if (isRecord(productTree)) {
    if (Array.isArray(productTree.full_product_names)) {
      for (const definition of productTree.full_product_names) addDefinition(definition);
    }
    if (Array.isArray(productTree.relationships)) {
      for (const relationship of productTree.relationships) {
        if (!isRecord(relationship)) continue;
        const category = str(relationship.category);
        const productReference = str(relationship.product_reference);
        const relatesToProductReference = str(relationship.relates_to_product_reference);
        addDefinition(
          relationship.full_product_name,
          category && productReference && relatesToProductReference
            ? { relationshipCategory: category, productReference, relatesToProductReference }
            : undefined,
        );
      }
    }
  }

  const flattened: AdvisoryVendor[] = [...vendors.entries()].map(([name, products]) => ({
    name,
    products: [...products.entries()].map(([productName, entry]) => ({
      name: productName,
      ...(entry.family ? { family: entry.family } : {}),
      versions: entry.versions,
    })),
  }));

  return {
    vendorCount: flattened.length,
    productCount,
    vendors: flattened,
    shownProducts: productCount,
  };
}

/** Internal alias so the walker's row shape reads clearly above. */
type AdvisoryVersionRow = import('./types.js').AdvisoryVersion;

// ── CVSS ────────────────────────────────────────────────────────────────────

/** Read the CVSS scores attached to one vulnerability entry. */
export function readScores(vulnerability: Record<string, unknown>): AdvisoryScore[] {
  const raw = Array.isArray(vulnerability.scores) ? vulnerability.scores : [];
  const scores: AdvisoryScore[] = [];

  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const productIds = strings(entry.products);

    const v3 = isRecord(entry.cvss_v3) ? entry.cvss_v3 : undefined;
    if (v3 && typeof v3.baseScore === 'number') {
      const upstream = str(v3.baseSeverity);
      scores.push({
        version: str(v3.version) ?? '3.x',
        baseScore: v3.baseScore,
        baseSeverity: upstream ?? deriveCvssV3Severity(v3.baseScore),
        severityDerived: upstream === undefined,
        vectorString: str(v3.vectorString) ?? '',
        productIds,
      });
    }

    const v2 = isRecord(entry.cvss_v2) ? entry.cvss_v2 : undefined;
    if (v2 && typeof v2.baseScore === 'number') {
      /* cvss_v2 never carries baseSeverity (697 occurrences at the 2026-09-17 checkpoint). */
      const upstream = str(v2.baseSeverity);
      scores.push({
        version: str(v2.version) ?? '2.0',
        baseScore: v2.baseScore,
        baseSeverity: upstream ?? deriveCvssV2Severity(v2.baseScore),
        severityDerived: upstream === undefined,
        vectorString: str(v2.vectorString) ?? '',
        productIds,
      });
    }
  }

  return scores;
}

/**
 * The maximum base score across every vulnerability's scores.
 * `document.aggregate_severity` exists on only a few dozen documents (52 of
 * 3,926 at the 2026-09-17 checkpoint), so it can never back a severity filter and
 * is not consulted.
 */
export function computeMaxCvss(
  vulnerabilities: AdvisoryVulnerability[],
): AdvisoryMaxCvss | undefined {
  let best: AdvisoryScore | undefined;
  for (const vulnerability of vulnerabilities) {
    for (const score of vulnerability.scores) {
      if (!best || score.baseScore > best.baseScore) best = score;
    }
  }
  if (!best) return undefined;

  const isV2 = best.version.startsWith('2');
  return {
    score: best.baseScore,
    severity: isV2 ? deriveCvssV2Severity(best.baseScore) : deriveCvssV3Severity(best.baseScore),
    version: best.version,
    severityDerived: best.severityDerived,
  };
}

// ── Notes, references, acknowledgments ──────────────────────────────────────

function readNotes(value: unknown): AdvisoryNote[] {
  if (!Array.isArray(value)) return [];
  const notes: AdvisoryNote[] = [];
  for (const note of value) {
    if (!isRecord(note)) continue;
    if (typeof note.text !== 'string' || note.text.trim() === '') continue;
    notes.push({
      category: str(note.category) ?? 'other',
      ...(typeof note.title === 'string' ? { title: note.title } : {}),
      text: note.text,
    });
  }
  return notes;
}

/** Find a document note by folded title, tolerating case and spacing drift. */
function noteByTitle(notes: AdvisoryNote[], folded: string): string | undefined {
  return notes.find((note) => foldTitle(note.title) === folded)?.text.trim();
}

function readReferences(value: unknown): AdvisoryReference[] {
  if (!Array.isArray(value)) return [];
  const references: AdvisoryReference[] = [];
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    const { url, summary } = entry;
    if (typeof url !== 'string' || url.trim() === '') continue;
    references.push({
      category: str(entry.category) ?? 'external',
      ...(typeof summary === 'string' ? { summary } : {}),
      url,
    });
  }
  return references;
}

const FIRST_CVSS_V4_CALCULATOR_PATHS = new Set([
  '/cvss/calculator/4.0',
  '/cvss/calculator/4-0',
  '/cvss/calculator/v4-0',
]);

function readCvssV4Vector(references: AdvisoryReference[]): string | undefined {
  let vector: string | undefined;
  for (const reference of references) {
    const url = URL.parse(reference.url);
    if (
      url?.protocol !== 'https:' ||
      (url.host !== 'www.first.org' && url.host !== 'first.org') ||
      !FIRST_CVSS_V4_CALCULATOR_PATHS.has(url.pathname)
    ) {
      continue;
    }
    let fragment: string;
    try {
      fragment = decodeURIComponent(url.hash.slice(1));
    } catch {
      continue;
    }
    if (!/^CVSS:4\.0(?:\/[A-Z]+:[A-Z0-9]+)+$/.test(fragment)) continue;
    if (vector !== undefined && fragment !== vector) return;
    vector = fragment;
  }
  return vector;
}

function vendorAdvisories(doc: NormalizedAdvisory): Omit<AdvisoryReference, 'category'>[] {
  if (doc.advisory.publisherCategory !== 'other') return [];
  const seen = new Set<string>();
  const references: Omit<AdvisoryReference, 'category'>[] = [];
  for (const { category, summary, url } of doc.references) {
    if (category !== 'self') continue;
    const parsed = URL.parse(url);
    if (!parsed || (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')) continue;
    const { hostname, pathname } = parsed;
    if (hostname === 'cisa.gov' || hostname.endsWith('.cisa.gov')) continue;
    if (
      (hostname === 'github.com' || hostname === 'raw.githubusercontent.com') &&
      /^\/cisagov\/csaf(?:\/|$)/i.test(pathname)
    ) {
      continue;
    }
    const key = JSON.stringify([summary, url]);
    if (seen.has(key)) continue;
    seen.add(key);
    references.push({ ...(summary === undefined ? {} : { summary }), url });
  }
  return references;
}

function readAcknowledgments(value: unknown): AdvisoryAcknowledgment[] {
  if (!Array.isArray(value)) return [];
  const acknowledgments: AdvisoryAcknowledgment[] = [];
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    const organization = str(entry.organization);
    const summary = str(entry.summary);
    acknowledgments.push({
      ...(organization ? { organization } : {}),
      names: strings(entry.names),
      ...(summary ? { summary } : {}),
    });
  }
  return acknowledgments;
}

function readRevisionHistory(value: unknown): AdvisoryRevision[] {
  if (!Array.isArray(value)) return [];
  const revisions: AdvisoryRevision[] = [];
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    const legacyVersion = str(entry.legacy_version);
    revisions.push({
      number: str(entry.number) ?? '',
      date: str(entry.date) ?? '',
      summary: str(entry.summary) ?? '',
      ...(legacyVersion ? { legacyVersion } : {}),
    });
  }
  return revisions;
}

/**
 * Build the attribution string every advisory response carries. It is
 * unconditional rather than conditional on `publisher.category`, because a caller
 * should not have to branch on a field to know whether the text is safe to
 * redistribute: the CSAF repository declares no license, and over a quarter of
 * its ICS advisories (1,069 of 3,937 at the 2026-09-24 checkpoint) are CISA
 * republications of a vendor's own advisory text.
 */
export function buildAttribution(
  publisherName: string,
  publisherCategory: string,
  csafUrl: string,
  revisionHistory: AdvisoryRevision[],
): string {
  if (publisherCategory === 'other') {
    const republication = revisionHistory.find(
      (entry) =>
        /republication/i.test(entry.legacyVersion ?? '') || /republication/i.test(entry.summary),
    );
    const provenance = republication?.summary
      ? ` Revision history records: "${republication.summary}".`
      : '';
    return `Republished by ${publisherName} from an originating vendor advisory (publisher category: other); the advisory text is the vendor's own.${provenance} Source: ${csafUrl}. The CISA CSAF repository declares no license — check the originating vendor's terms before redistributing.`;
  }
  return `Authored by ${publisherName} (publisher category: ${publisherCategory}). Source: ${csafUrl}. The CISA CSAF repository declares no license — cite the source when redistributing.`;
}

// ── Whole-document normalization ────────────────────────────────────────────

/**
 * Normalize one raw CSAF document into the stored shape. Returns `null` when the
 * document carries no `tracking.id` — the key every surface addresses it by.
 *
 * @param raw - The parsed CSAF 2.0 document.
 * @param sourcePath - Repository-relative path under the OT distribution, e.g. `2026/icsa-26-260-07.json`.
 */
export function normalizeAdvisory(raw: unknown, sourcePath: string): NormalizedAdvisory | null {
  if (!isRecord(raw) || !isRecord(raw.document)) return null;
  const document = raw.document;
  const tracking = isRecord(document.tracking) ? document.tracking : {};
  const advisoryId = normalizeAdvisoryId(str(tracking.id) ?? '');
  if (advisoryId === '') return null;

  const publisher = isRecord(document.publisher) ? document.publisher : {};
  const documentNotes = readNotes(document.notes);
  const references = readReferences(document.references);
  const revisionHistory = readRevisionHistory(tracking.revision_history);

  const csafUrl = `${CSAF_OT_BASE}/${sourcePath}`;
  /* The self reference is the advisory's own web version, and the advisory is
   * upstream text — so the host is checked rather than assumed. Off cisa.gov it
   * is not the page this field promises, and the ID composes the real one. */
  const selfWeb = references.find(
    (reference) => reference.category === 'self' && isCisaAdvisoryUrl(reference.url),
  );
  const url = selfWeb?.url.trim() ?? advisoryWebUrl(advisoryId);

  const sectorsRaw = noteByTitle(documentNotes, SECTOR_NOTE_TITLE);
  const publisherName = str(publisher.name) ?? 'CISA';
  const publisherCategory = str(publisher.category) ?? 'coordinator';

  const initialReleaseDate = str(tracking.initial_release_date) ?? '';
  const published = advisoryIdDate(advisoryId) ?? initialReleaseDate;

  const advisory: AdvisoryHeader = {
    advisoryId,
    title: str(document.title) ?? advisoryId,
    series: advisorySeries(advisoryId),
    status: str(tracking.status) ?? '',
    csafVersion: str(document.csaf_version) ?? '',
    published,
    initialReleaseDate,
    revised: str(tracking.current_release_date) ?? '',
    revision: str(tracking.version) ?? '',
    publisherCategory,
    publisherName,
    url,
    csafUrl,
    attribution: buildAttribution(publisherName, publisherCategory, csafUrl, revisionHistory),
  };

  const summaryText =
    noteByTitle(documentNotes, 'advisory summary') ??
    noteByTitle(documentNotes, 'executive summary') ??
    noteByTitle(documentNotes, 'overview') ??
    documentNotes.find((note) => note.category === 'summary')?.text.trim();

  const riskEvaluation = noteByTitle(documentNotes, 'risk evaluation');
  const exploitability = noteByTitle(documentNotes, 'exploitability');
  const countriesDeployed = noteByTitle(documentNotes, 'countries/areas deployed');
  const headquarters = noteByTitle(documentNotes, 'company headquarters location');

  const summary: AdvisorySummary = {
    ...(riskEvaluation ? { riskEvaluation } : {}),
    ...(exploitability ? { exploitability } : {}),
    ...(summaryText ? { summaryText } : {}),
    sectors: sectorsRaw ? extractSectors(sectorsRaw) : [],
    ...(sectorsRaw ? { sectorsRaw } : {}),
    ...(countriesDeployed ? { countriesDeployed } : {}),
    ...(headquarters ? { headquarters } : {}),
  };

  const vulnerabilities: AdvisoryVulnerability[] = [];
  const productTree = isRecord(raw.product_tree) ? raw.product_tree : {};
  const groups = (Array.isArray(productTree.product_groups) ? productTree.product_groups : [])
    .filter(isRecord)
    .map((group) => ({ id: str(group.group_id), productIds: strings(group.product_ids) }));
  /** Preserve direct-only arrays; grouped applicability is a document-ordered union. */
  const applicability = (entry: Record<string, unknown>) => {
    const productIds = strings(entry.product_ids);
    const groupIds = strings(entry.group_ids);
    if (groupIds.length === 0) return { productIds };
    const wanted = new Set(groupIds);
    return {
      productIds: [
        ...new Set([
          ...productIds,
          ...groups
            .filter((group) => group.id !== undefined && wanted.has(group.id))
            .flatMap((group) => group.productIds),
        ]),
      ],
      groupIds,
    };
  };
  const rawVulnerabilities = Array.isArray(raw.vulnerabilities) ? raw.vulnerabilities : [];
  for (const entry of rawVulnerabilities) {
    if (!isRecord(entry)) continue;
    const cve = str(entry.cve);
    if (!cve) continue;
    /* `vulnerabilities[].cwe` is always a single object (14,461 occurrences at the 2026-09-17 checkpoint). */
    const cwe = isRecord(entry.cwe) ? entry.cwe : undefined;
    const status = isRecord(entry.product_status) ? entry.product_status : {};
    const remediations: AdvisoryRemediation[] = [];
    for (const remediation of Array.isArray(entry.remediations) ? entry.remediations : []) {
      if (!isRecord(remediation)) continue;
      const restart = isRecord(remediation.restart_required)
        ? str(remediation.restart_required.category)
        : undefined;
      const url = str(remediation.url);
      remediations.push({
        category: str(remediation.category) ?? 'other',
        details: str(remediation.details) ?? '',
        ...(url ? { url } : {}),
        ...applicability(remediation),
        ...(restart ? { restartRequired: restart } : {}),
      });
    }

    const cweId = cwe ? str(cwe.id) : undefined;
    const cweName = cwe ? str(cwe.name) : undefined;
    const vulnerabilityTitle = str(entry.title);
    const vulnerabilityReferences = readReferences(entry.references);
    const cvssV4Vector = readCvssV4Vector(vulnerabilityReferences);
    vulnerabilities.push({
      cve: cve.toUpperCase(),
      ...(cweId ? { cweId } : {}),
      ...(cweName ? { cweName } : {}),
      ...(vulnerabilityTitle ? { title: vulnerabilityTitle } : {}),
      ...(cvssV4Vector ? { cvssV4Vector } : {}),
      references: vulnerabilityReferences,
      scores: readScores(entry),
      remediations,
      flags: (Array.isArray(entry.flags) ? entry.flags : [])
        .filter(isRecord)
        .map((flag) => ({ label: str(flag.label) ?? '', ...applicability(flag) })),
      threats: (Array.isArray(entry.threats) ? entry.threats : [])
        .filter(isRecord)
        .map((threat) => ({
          category: str(threat.category) ?? '',
          details: str(threat.details) ?? '',
          ...applicability(threat),
        })),
      productStatus: {
        known_affected: strings(status.known_affected),
        fixed: strings(status.fixed),
        known_not_affected: strings(status.known_not_affected),
        recommended: strings(status.recommended),
      },
      notes: readNotes(entry.notes).map(({ category, title, text }) => ({
        category,
        ...(title?.trim() ? { title: title.trim() } : {}),
        text: text.trim(),
      })),
    });
  }

  return {
    advisory,
    ...(documentNotes.length ? { notes: documentNotes } : {}),
    summary,
    products: flattenProductTree(raw.product_tree),
    vulnerabilities,
    revisionHistory,
    references,
    acknowledgments: readAcknowledgments(document.acknowledgments),
  };
}

/** Project the narrative passages searchable by q, from a normalized advisory. */
export function advisoryNarrativeText({
  summary,
  vulnerabilities,
}: {
  summary: { summaryText?: string | undefined };
  vulnerabilities: ReadonlyArray<{
    cweName?: string | undefined;
    notes: ReadonlyArray<Pick<AdvisoryNote, 'category' | 'text'>>;
  }>;
}): string {
  const passages = summary.summaryText ? [summary.summaryText] : [];
  for (const { notes, cweName } of vulnerabilities) {
    if (cweName) passages.push(cweName);
    for (const { category, text } of notes) {
      if (category === 'summary' || category === 'description') passages.push(text);
    }
  }
  return passages.join(' | ');
}

// foldLabel strips every combining mark, so no folded needle can cross this boundary.
const LABEL_BOUNDARY = '\u034F';

/** Share the label projection between ingest and offline schema upgrades. */
export function labelColumns(
  vendors: {
    name: string;
    products: {
      name: string;
      family?: string | undefined;
      versions: { name?: string | undefined }[];
    }[];
  }[],
) {
  const vendorNames = vendors.map((vendor) => vendor.name);
  const vendorsText = vendorNames.join(' | ');
  const productNames = vendors.flatMap((vendor) =>
    vendor.products.flatMap((product) => [
      ...new Set([
        product.name,
        ...product.versions.flatMap((version) => (version.name ? [version.name] : [])),
      ]),
    ]),
  );
  // Append each new family once, leaving existing FTS term frequencies intact.
  const families = new Set(
    vendors.flatMap((vendor) =>
      vendor.products.flatMap((product) => (product.family ? [product.family] : [])),
    ),
  );
  for (const name of productNames) families.delete(name);
  const products = [...productNames, ...families];
  const productsText = products.join(' | ');
  return {
    vendorsText,
    productsText,
    // Some upstream labels contain the FTS separator itself. Preserve exact boundaries.
    labelLists: JSON.stringify({ vendor: vendorNames, product: [...new Set(products)] }),
    vendorsFolded: vendorNames.map(foldLabel).join(LABEL_BOUNDARY),
    productsFolded: products.map(foldLabel).join(LABEL_BOUNDARY),
  };
}

/** Project a normalized advisory into the flat mirror row. */
export function toMirrorRow(doc: NormalizedAdvisory, sourcePath: string): MirrorRow {
  const maxCvss = computeMaxCvss(doc.vulnerabilities);
  const cves = [...new Set(doc.vulnerabilities.map((vulnerability) => vulnerability.cve))];
  const originatingReferences = vendorAdvisories(doc);

  return {
    advisoryId: doc.advisory.advisoryId,
    series: doc.advisory.series,
    title: doc.advisory.title,
    ...labelColumns(doc.products.vendors),
    vendorAdvisoriesText: originatingReferences.map(({ summary }) => summary ?? '').join(' | '),
    vendorAdvisories: originatingReferences.length ? JSON.stringify(originatingReferences) : null,
    narrativeText: advisoryNarrativeText(doc),
    vendorCount: doc.products.vendorCount,
    productCount: doc.products.productCount,
    cveCount: cves.length,
    maxCvss: maxCvss?.score ?? null,
    maxCvssSeverity: maxCvss?.severity ?? null,
    maxCvssVersion: maxCvss?.version ?? null,
    sectorsText: doc.summary.sectors.join(' | '),
    sectorsRaw: doc.summary.sectorsRaw ?? null,
    published: doc.advisory.published,
    initialReleaseDate: doc.advisory.initialReleaseDate,
    revised: doc.advisory.revised,
    revision: doc.advisory.revision,
    publisherCategory: doc.advisory.publisherCategory,
    sourcePath,
    url: doc.advisory.url,
    csafUrl: doc.advisory.csafUrl,
    /* Column rather than a read-time parse: search projects it on every row, and
     * parsing a 1.38 MB document per result to recover one string is not a read path. */
    attribution: doc.advisory.attribution,
    document: JSON.stringify(doc),
  };
}

// ── Manifest + query helpers ────────────────────────────────────────────────

/** One row of the `changes.csv` manifest. */
export interface ChangeRow {
  path: string;
  timestamp: string;
}

/**
 * Parse the `changes.csv` manifest. Quoting is inconsistent across the
 * repository's distributions — the OT and VA distributions quote both fields and
 * use microsecond timestamps, the IT distribution is unquoted with second
 * precision — so both forms are accepted. The file is a full manifest rather than
 * an append-only log, which is what makes deletions detectable.
 *
 * Rows whose path is not addressable as an advisory document are dropped; see
 * {@link isCsafSourcePath} for what that path is allowed to look like and why.
 */
export function parseChangesCsv(text: string): ChangeRow[] {
  const rows: ChangeRow[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line === '') continue;
    const quoted = /^"([^"]*)"\s*,\s*"([^"]*)"$/.exec(line);
    if (quoted?.[1] && quoted[2]) {
      if (isCsafSourcePath(quoted[1])) rows.push({ path: quoted[1], timestamp: quoted[2] });
      continue;
    }
    const comma = line.indexOf(',');
    if (comma === -1) continue;
    const path = line.slice(0, comma).trim().replace(/^"|"$/g, '');
    const timestamp = line
      .slice(comma + 1)
      .trim()
      .replace(/^"|"$/g, '');
    if (isCsafSourcePath(path) && timestamp !== '') rows.push({ path, timestamp });
  }
  return rows;
}

/**
 * A character the index's `unicode61` tokenizer keeps as part of a token —
 * letters, numbers, and private-use code points. Everything else separates.
 */
const FTS_TOKEN_CHARACTER = /[\p{L}\p{N}\p{Co}]/u;

/**
 * Build an FTS5 `MATCH` expression from caller free text. Each token is stripped
 * of embedded quotes and wrapped in double quotes, which neutralizes every FTS5
 * operator (`-`, `*`, `:`, `NEAR`, `AND`, `OR`, `NOT`), so reserved syntax in
 * caller input cannot alter the query or raise a SQLite syntax error. Pure
 * ASCII-letter words of three or more letters expand to canonically sorted
 * singular/plural `OR` groups (`("pump" OR "pumps")`) via
 * {@link wordNumberVariants}, so singular and plural queries share identical
 * FTS5 expressions, BM25 rankings, and cursor scopes. Tokens are AND-combined.
 *
 * A token with no letter or digit is dropped: the tokenizer reads it as nothing,
 * and FTS5 answers an empty phrase in an AND chain by matching no row, so
 * `siemens --` would otherwise return zero advisories. Input that leaves no
 * token at all throws `empty_search_text` — dropping the `MATCH` clause instead
 * would answer the whole corpus under a filter the caller believes applied.
 *
 * Length is checked first: the expression this builds is roughly the size of its
 * input, and FTS5 parses the whole of it before any row is examined.
 */
export function toFtsMatch(input: string): string {
  assertSearchTextLength(input, 'q');
  const tokens = input
    .trim()
    .split(/\s+/)
    .map((token) => token.replaceAll('"', ''))
    .filter((token) => FTS_TOKEN_CHARACTER.test(token));
  if (tokens.length === 0) {
    throw validationError(
      'q contains no searchable word — after quotes and punctuation are removed, nothing is left to match.',
      {
        reason: 'empty_search_text',
        field: 'q',
        recovery: {
          hint: 'Put at least one word or number in q, such as a vendor, product, or title term, or omit q to search by filters alone.',
        },
      },
    );
  }
  return tokens
    .map((token) => {
      const variants = wordNumberVariants(token);
      return variants.length > 1
        ? `(${variants.map((form) => `"${form}"`).join(' OR ')})`
        : `"${variants[0]}"`;
    })
    .join(' AND ');
}

/** The characters GLOB reads as syntax. Each is matched literally as a one-character class. */
const GLOB_SYNTAX = new Set(['*', '?', '[']);

/** Lower A-Z and nothing else — exactly what SQLite's built-in `LOWER()` does. */
const lowerAscii = (char: string): string =>
  char >= 'A' && char <= 'Z' ? char.toLowerCase() : char;

/**
 * Reproduce the vendor and product scope keys on cursors issued before
 * folded substring matching. This pattern is no longer sent to SQLite.
 *
 * `LOWER()` folds A-Z only, so a pattern built from a needle lowercased in
 * JavaScript missed every stored label carrying a non-ASCII capital — `GeutebrÃ¼ck`,
 * copied verbatim from a search result, matched nothing. Here A-Z is lowered to
 * meet `LOWER()`, and every other letter with a single-character case pair
 * becomes a class of both forms (`Ã` → `[Ãã]`), so a capital folds alike in the
 * stored label and in the caller's text. `*`, `?`, and `[` become one-character
 * classes; GLOB has no `%` or `_` wildcard and no escape character, so those and
 * `\` are already literal.
 *
 * Linear in the length of `value`.
 */
export function toSubstringGlob(value: string): string {
  let pattern = '';
  for (const char of value) {
    const forms = new Set(
      [char, char.toLowerCase(), char.toUpperCase()]
        .filter((form) => form.length === char.length)
        .map(lowerAscii),
    );
    if (forms.size > 1) pattern += `[${[...forms].sort().join('')}]`;
    else pattern += GLOB_SYNTAX.has(char) ? `[${char}]` : lowerAscii(char);
  }
  return `*${pattern}*`;
}
