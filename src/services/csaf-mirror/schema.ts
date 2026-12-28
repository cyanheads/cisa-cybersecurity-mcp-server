/**
 * @fileoverview Mirror store schema for the ICS advisory index. One
 * MirrorService-owned table (`ics_advisories`) with an FTS5 index over the
 * searchable text and secondary indexes on the filterable columns, plus four
 * auxiliary tables created by migrations.
 *
 * The junction tables exist because exact CVE, sector, and CWE membership cannot
 * be answered by scanning a delimited text column: it is both slow and wrong —
 * `Water` is a substring of `Wastewater`. `mirror_meta` holds the `changes.csv`
 * ETag between refresh runs and the ingest-content version the index was last
 * fully built with, neither of which the framework's own sync state has a field
 * for.
 * @module services/csaf-mirror/schema
 */

import { z } from '@cyanheads/mcp-ts-core';
import {
  buildSchemaSql,
  type Migration,
  type SqliteHandle,
  type SqliteMirrorStoreSpec,
} from '@cyanheads/mcp-ts-core/mirror';
import { advisoryIdDate, advisoryNarrativeText, labelColumns } from './normalize.js';

/** The MirrorService-owned primary table. */
export const ADVISORIES_TABLE = 'ics_advisories';

/** The FTS5 external-content index the framework generates for the primary table. */
export const ADVISORIES_FTS = `${ADVISORIES_TABLE}_fts`;

/** Junction table for exact CVE membership. */
export const ADVISORY_CVES_TABLE = 'advisory_cves';

/** Junction table for exact sector membership. */
export const ADVISORY_SECTORS_TABLE = 'advisory_sectors';

/** Junction table for exact CWE membership, one row per distinct CWE an advisory's vulnerabilities carry. */
export const ADVISORY_CWES_TABLE = 'advisory_cwes';

/** Key/value table for ingest state the framework's sync state has no field for. */
export const MIRROR_META_TABLE = 'mirror_meta';

/**
 * Auxiliary DDL. Runs identically on a fresh database and on an upgrade, so
 * everything is `CREATE … IF NOT EXISTS` and nothing alters a declared column.
 */
const auxiliaryTables: Migration = {
  version: 1,
  up(handle: SqliteHandle): void {
    handle.exec(`
CREATE TABLE IF NOT EXISTS ${ADVISORY_CVES_TABLE} (
  advisoryId TEXT NOT NULL,
  cve TEXT NOT NULL,
  PRIMARY KEY (advisoryId, cve)
);
CREATE INDEX IF NOT EXISTS ${ADVISORY_CVES_TABLE}_cve_idx ON ${ADVISORY_CVES_TABLE}(cve);

CREATE TABLE IF NOT EXISTS ${ADVISORY_SECTORS_TABLE} (
  advisoryId TEXT NOT NULL,
  sector TEXT NOT NULL,
  PRIMARY KEY (advisoryId, sector)
);
CREATE INDEX IF NOT EXISTS ${ADVISORY_SECTORS_TABLE}_sector_idx ON ${ADVISORY_SECTORS_TABLE}(sector);

CREATE TABLE IF NOT EXISTS ${MIRROR_META_TABLE} (
  key TEXT PRIMARY KEY,
  value TEXT
);
`);
  },
};

/**
 * The CWE junction. An upgraded index gets the empty table here; its rows arrive
 * with the ingest-content re-ingest the version bump in `ingest.ts` triggers,
 * because a migration cannot re-derive them without re-reading every document.
 */
const cweJunction: Migration = {
  version: 2,
  up(handle: SqliteHandle): void {
    handle.exec(`
CREATE TABLE IF NOT EXISTS ${ADVISORY_CWES_TABLE} (
  advisoryId TEXT NOT NULL,
  cweId TEXT NOT NULL,
  PRIMARY KEY (advisoryId, cweId)
);
CREATE INDEX IF NOT EXISTS ${ADVISORY_CWES_TABLE}_cwe_idx ON ${ADVISORY_CWES_TABLE}(cweId);
`);
  },
};

const VENDOR_REFERENCE_FTS = ['title', 'vendorsText', 'productsText', 'vendorAdvisoriesText'];

function addSearchColumn(
  handle: SqliteHandle,
  column: string,
  relatedColumns: readonly string[] = [],
): boolean {
  const columns = handle.prepare<{ name: string }>(`PRAGMA table_info(${ADVISORIES_TABLE})`).all();
  // Fresh stores already have the current columns from the framework's open DDL.
  if (columns.some(({ name }) => name === column)) return false;
  handle.exec(`
DROP TRIGGER IF EXISTS ${ADVISORIES_TABLE}_ai;
DROP TRIGGER IF EXISTS ${ADVISORIES_TABLE}_ad;
DROP TRIGGER IF EXISTS ${ADVISORIES_TABLE}_au;
DROP TABLE IF EXISTS ${ADVISORIES_FTS};
`);
  for (const name of [column, ...relatedColumns]) {
    handle.exec(`ALTER TABLE ${ADVISORIES_TABLE} ADD COLUMN ${name} TEXT`);
  }
  return true;
}

function rebuildSearchIndex(handle: SqliteHandle, spec: SqliteMirrorStoreSpec): void {
  handle.exec(buildSchemaSql(spec));
  handle.exec(`INSERT INTO ${ADVISORIES_FTS}(${ADVISORIES_FTS}) VALUES ('rebuild')`);
}

/** Upgrade the FTS table and its sync triggers together with the new source columns. */
const vendorAdvisorySearch: Migration = {
  version: 3,
  up(handle: SqliteHandle): void {
    if (!addSearchColumn(handle, 'vendorAdvisoriesText', ['vendorAdvisories'])) return;
    // Upgrade from v1/v2 before the v4 column exists.
    const spec = advisoryStoreSpec('');
    const { narrativeText: _narrative, ...columns } = spec.columns;
    rebuildSearchIndex(handle, { ...spec, columns, fts: VENDOR_REFERENCE_FTS });
  },
};

const StoredNarrativeSchema = z.object({
  summary: z.object({ summaryText: z.string().optional() }),
  vulnerabilities: z.array(
    z.object({
      cweName: z.string().optional(),
      notes: z.array(z.object({ category: z.string(), text: z.string() })),
    }),
  ),
});

/** Page by immutable rowid to bound temporary memory during a migration. */
function backfillDocuments(
  handle: SqliteHandle,
  update: (
    rowid: number,
    document: unknown,
    row: { advisoryId: string; published: string | null },
  ) => void,
) {
  const read = handle.prepare<{
    rowid: number;
    advisoryId: string;
    published: string | null;
    document: string;
  }>(`
SELECT rowid, advisoryId, published, document FROM ${ADVISORIES_TABLE}
WHERE rowid > ? AND document IS NOT NULL ORDER BY rowid LIMIT 100
`);
  let cursor = 0;
  for (;;) {
    const rows = read.all(cursor);
    if (!rows.length) break;
    for (const { rowid, advisoryId, published, document } of rows) {
      update(rowid, JSON.parse(document), { advisoryId, published });
      cursor = rowid;
    }
  }
}

/** Backfill narrative passages from stored documents, then rebuild FTS in the same transaction. */
const narrativeSearch: Migration = {
  version: 4,
  up(handle: SqliteHandle): void {
    if (!addSearchColumn(handle, 'narrativeText')) return;
    const write = handle.prepare(
      `UPDATE ${ADVISORIES_TABLE} SET narrativeText = ? WHERE rowid = ?`,
    );
    backfillDocuments(handle, (rowid, doc) =>
      write.run(advisoryNarrativeText(StoredNarrativeSchema.parse(doc)), rowid),
    );
    rebuildSearchIndex(handle, advisoryStoreSpec(''));
  },
};

const StoredLabelsSchema = z.object({
  products: z.object({
    vendors: z.array(
      z.object({
        name: z.string(),
        products: z.array(
          z.object({
            name: z.string(),
            family: z.string().optional(),
            versions: z.array(z.object({ name: z.string().optional() })),
          }),
        ),
      }),
    ),
  }),
});

/** Folded fields are separate from raw FTS text. Updating productsText also indexes family names. */
const labelSearch: Migration = {
  version: 5,
  up(handle) {
    if (addSearchColumn(handle, 'vendorsFolded', ['productsFolded', 'labelLists'])) {
      const write = handle.prepare(
        `UPDATE ${ADVISORIES_TABLE} SET vendorsFolded=?,productsFolded=?,productsText=?,labelLists=? WHERE rowid=?`,
      );
      backfillDocuments(handle, (rowid, doc) => {
        const labels = labelColumns(StoredLabelsSchema.parse(doc).products.vendors);
        write.run(
          labels.vendorsFolded,
          labels.productsFolded,
          labels.productsText,
          labels.labelLists,
          rowid,
        );
      });
      rebuildSearchIndex(handle, advisoryStoreSpec(''));
    }
    // On upgraded stores these columns follow the large document on overflow pages.
    // Create covering indexes here, after the columns exist on both install paths.
    for (const column of ['vendorsFolded', 'productsFolded']) {
      handle.exec(
        `CREATE INDEX IF NOT EXISTS ${ADVISORIES_TABLE}_${column}_idx ON ${ADVISORIES_TABLE}(${column})`,
      );
    }
  },
};

/**
 * Move CISA's release date (from the advisory ID) into `published` and preserve
 * CSAF `tracking.initial_release_date` in `initialReleaseDate`, backfilling
 * both columns and `document.advisory` offline in one transaction without
 * rebuilding FTS or bumping `INGEST_CONTENT_VERSION`.
 */
const publishedReleaseDate: Migration = {
  version: 6,
  up(handle): void {
    const columns = handle
      .prepare<{ name: string }>(`PRAGMA table_info(${ADVISORIES_TABLE})`)
      .all();
    // Fresh stores already declare initialReleaseDate from open DDL.
    if (columns.some(({ name }) => name === 'initialReleaseDate')) return;
    handle.exec(`ALTER TABLE ${ADVISORIES_TABLE} ADD COLUMN initialReleaseDate TEXT`);
    const writeWithDoc = handle.prepare(
      `UPDATE ${ADVISORIES_TABLE} SET initialReleaseDate = ?, published = ?, document = ? WHERE rowid = ?`,
    );
    const writeColumnsOnly = handle.prepare(
      `UPDATE ${ADVISORIES_TABLE} SET initialReleaseDate = ?, published = ? WHERE rowid = ?`,
    );
    backfillDocuments(handle, (rowid, doc, row) => {
      const record =
        typeof doc === 'object' && doc !== null ? (doc as Record<string, unknown>) : undefined;
      const advisory =
        record && typeof record.advisory === 'object' && record.advisory !== null
          ? (record.advisory as Record<string, unknown>)
          : undefined;
      const initialReleaseDate =
        (typeof advisory?.published === 'string' ? advisory.published : undefined) ??
        row.published ??
        '';
      const published = advisoryIdDate(row.advisoryId) ?? initialReleaseDate;
      if (advisory) {
        advisory.initialReleaseDate = initialReleaseDate;
        advisory.published = published;
        writeWithDoc.run(initialReleaseDate, published, JSON.stringify(record), rowid);
      } else {
        writeColumnsOnly.run(initialReleaseDate, published, rowid);
      }
    });
    const nullDocRows = handle
      .prepare<{ rowid: number; advisoryId: string; published: string | null }>(
        `SELECT rowid, advisoryId, published FROM ${ADVISORIES_TABLE} WHERE document IS NULL`,
      )
      .all();
    for (const { rowid, advisoryId, published } of nullDocRows) {
      const initialReleaseDate = published ?? '';
      writeColumnsOnly.run(
        initialReleaseDate,
        advisoryIdDate(advisoryId) ?? initialReleaseDate,
        rowid,
      );
    }
  },
};

/**
 * The store spec. `version` must cover the highest migration: the runner applies
 * only a migration with `stored < migration.version <= version`, so an entry
 * added without raising it never runs, on a fresh database or an existing one.
 *
 * `document` holds the normalized advisory JSON rather than the raw CSAF, so the
 * flattening, sector extraction, and CVSS computation run once at ingest instead
 * of on every read.
 */
export function advisoryStoreSpec(path: string): SqliteMirrorStoreSpec {
  return {
    path,
    table: ADVISORIES_TABLE,
    primaryKey: 'advisoryId',
    version: 6,
    columns: {
      advisoryId: 'TEXT',
      series: 'TEXT',
      title: 'TEXT',
      vendorsText: 'TEXT',
      productsText: 'TEXT',
      vendorsFolded: 'TEXT',
      productsFolded: 'TEXT',
      labelLists: 'TEXT',
      vendorAdvisoriesText: 'TEXT',
      vendorAdvisories: 'TEXT',
      narrativeText: 'TEXT',
      vendorCount: 'INTEGER',
      productCount: 'INTEGER',
      cveCount: 'INTEGER',
      maxCvss: 'REAL',
      maxCvssSeverity: 'TEXT',
      maxCvssVersion: 'TEXT',
      sectorsText: 'TEXT',
      sectorsRaw: 'TEXT',
      published: 'TEXT',
      initialReleaseDate: 'TEXT',
      revised: 'TEXT',
      revision: 'TEXT',
      publisherCategory: 'TEXT',
      sourcePath: 'TEXT',
      url: 'TEXT',
      csafUrl: 'TEXT',
      attribution: 'TEXT',
      document: 'TEXT',
    },
    fts: [...VENDOR_REFERENCE_FTS, 'narrativeText'],
    indexes: [
      { columns: ['series'] },
      { columns: ['maxCvss'] },
      { columns: ['published'] },
      { columns: ['revised'] },
      { columns: ['publisherCategory'] },
      { columns: ['sourcePath'] },
    ],
    migrations: [
      auxiliaryTables,
      cweJunction,
      vendorAdvisorySearch,
      narrativeSearch,
      labelSearch,
      publishedReleaseDate,
    ],
  };
}
