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
import { advisoryNarrativeText } from './normalize.js';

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

/** Backfill narrative passages from stored documents, then rebuild FTS in the same transaction. */
const narrativeSearch: Migration = {
  version: 4,
  up(handle: SqliteHandle): void {
    if (!addSearchColumn(handle, 'narrativeText')) return;
    const read = handle.prepare<{ rowid: number; document: string }>(`
SELECT rowid, document FROM ${ADVISORIES_TABLE}
WHERE rowid > ? AND document IS NOT NULL ORDER BY rowid LIMIT 100
`);
    const write = handle.prepare(
      `UPDATE ${ADVISORIES_TABLE} SET narrativeText = ? WHERE rowid = ?`,
    );
    // Bound the temporary memory needed for the stored documents during migration.
    let cursor = 0;
    for (;;) {
      const rows = read.all(cursor);
      if (!rows.length) break;
      for (const { rowid, document } of rows) {
        const sources = StoredNarrativeSchema.parse(JSON.parse(document));
        write.run(advisoryNarrativeText(sources), rowid);
        cursor = rowid;
      }
    }
    rebuildSearchIndex(handle, advisoryStoreSpec(''));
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
    version: 4,
    columns: {
      advisoryId: 'TEXT',
      series: 'TEXT',
      title: 'TEXT',
      vendorsText: 'TEXT',
      productsText: 'TEXT',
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
    migrations: [auxiliaryTables, cweJunction, vendorAdvisorySearch, narrativeSearch],
  };
}
