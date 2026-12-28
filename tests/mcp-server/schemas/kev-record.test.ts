/**
 * @fileoverview Tests for the shared KEV record projection and markdown
 * renderer — the one shape `cisa_check_cve_status`, `cisa_search_kev`, and the
 * `cisa://kev/{cveId}` resource all return.
 * @module tests/mcp-server/schemas/kev-record.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { runToolContract } from '@cyanheads/mcp-ts-core/testing';
import { describe, expect, it } from 'vitest';
import { KevHistorySchema, renderKevHistory } from '@/mcp-server/schemas/kev-history.js';
import {
  KEV_SUMMARY_NOTE,
  KevRecordSchema,
  KevRemovedEntrySchema,
  KevRevisionSchema,
  renderKevRecord,
  renderKevRemovedEntry,
  toKevRecordOutput,
  toKevRecordSummary,
  toMissingKevOutput,
  toRemovedKevOutput,
} from '@/mcp-server/schemas/kev-record.js';
import { getAlertsTool } from '@/mcp-server/tools/definitions/get-alerts.tool.js';
import { searchIcsAdvisoriesTool } from '@/mcp-server/tools/definitions/search-ics-advisories.tool.js';
import { searchKevTool } from '@/mcp-server/tools/definitions/search-kev.tool.js';
import type { KevRecord } from '@/services/kev-catalog/types.js';
import { DRIFTING_CATALOG_COUNT } from '../../helpers/catalog-counts.js';
import { markdownHtml } from '../../helpers/markdown-html.js';

describe('calendar date input filters', () => {
  const filters = [
    ...['dateAddedFrom', 'dateAddedTo', 'changedFrom', 'changedTo', 'dueBefore', 'dueAfter'].map(
      (field) => ({
        schema: searchKevTool.input,
        field,
      }),
    ),
    ...['publishedFrom', 'publishedTo', 'revisedFrom', 'revisedTo'].map((field) => ({
      schema: searchIcsAdvisoriesTool.input,
      field,
    })),
    { schema: getAlertsTool.input, field: 'since' },
  ];
  it('characterizes omitted filters and valid calendar boundaries', () => {
    for (const { schema, field } of filters) {
      expect(schema.safeParse({}).success).toBe(true);
      for (const date of ['2024-02-29', '2000-02-29', '2026-04-30', '2026-12-31'])
        expect(schema.safeParse({ [field]: date }).success).toBe(true);
    }
  });
  it('rejects impossible calendar dates in every wired filter', () => {
    for (const { schema, field } of filters) {
      for (const date of [
        '2026-99-99',
        '2026-00-01',
        '2026-01-00',
        '2026-02-29',
        '1900-02-29',
        '2026-04-31',
      ]) {
        const result = schema.safeParse({ [field]: date });
        expect(result.success, `${field}=${date}`).toBe(false);
        expect(result.error?.issues[0]?.path).toEqual([field]);
      }
    }
  });
  it('names rejected fields and usable date guidance on both error surfaces', async () => {
    for (const [tool, fields] of [
      [
        searchKevTool,
        ['dateAddedFrom', 'dateAddedTo', 'changedFrom', 'changedTo', 'dueBefore', 'dueAfter'],
      ],
      [searchIcsAdvisoriesTool, ['publishedFrom', 'publishedTo', 'revisedFrom', 'revisedTo']],
      [getAlertsTool, ['since']],
    ] as const) {
      for (const field of fields) {
        const result = await runToolContract(tool, { [field]: '2026-02-29' });
        expect(result.isError).toBe(true);
        const structured = JSON.stringify(result.structuredContent);
        const content = JSON.stringify(result.content);
        for (const surface of [structured, content]) {
          expect(surface).toContain(field);
          expect(surface).toContain('YYYY-MM-DD');
          expect(surface).toContain('2024-02-29');
        }
      }
    }
  });

  it('emits date format and pattern for inputs while preserving output date patterns', () => {
    for (const { schema, field } of filters) {
      const emitted = z.toJSONSchema(schema) as {
        properties: Record<string, { format?: string; pattern?: string }>;
      };
      expect(emitted.properties[field]?.format).toBe('date');
      expect(emitted.properties[field]?.pattern).toBeTruthy();
    }
    const output = z.toJSONSchema(KevRecordSchema) as {
      properties: Record<string, { format?: string; pattern?: string }>;
    };
    for (const field of ['dateAdded', 'dueDate']) {
      expect(output.properties[field]?.pattern).toBe('^\\d{4}-\\d{2}-\\d{2}$');
      expect(output.properties[field]?.format).toBeUndefined();
    }
  });
});

/** The fields `detail: "summary"` drops from an in-KEV record. */
const SUMMARY_OMITS = [
  'requiredAction',
  'vulnerabilityName',
  'shortDescription',
  'cwes',
  'references',
  'notesCommentary',
  'kevUrl',
  'revisions',
] as const;

const RECORD: KevRecord = {
  cveId: 'CVE-2026-12345',
  vendorProject: 'Acme',
  product: 'Widget',
  vulnerabilityName: 'Acme Widget RCE',
  dateAdded: '2026-09-10',
  shortDescription: 'Acme Widget contains a vulnerability.',
  requiredAction: 'Apply mitigations per BOD 26-04.',
  dueDate: '2026-09-13',
  knownRansomwareCampaignUse: 'Known',
  forensicTriage: 'Yes',
  cwes: ['CWE-20'],
  references: [{ kind: 'nvd', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-12345' }],
  directive: 'BOD 26-04',
  kevUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-12345',
};

describe('toKevRecordOutput', () => {
  it('computes daysUntilDue and overdue from the supplied asOf date', () => {
    const output = toKevRecordOutput(RECORD, '2026-09-10');
    expect(output.inKev).toBe(true);
    expect(output.daysUntilDue).toBe(3);
    expect(output.overdue).toBe(false);
  });

  it('marks overdue: true and a negative daysUntilDue once asOf passes dueDate', () => {
    const output = toKevRecordOutput(RECORD, '2026-09-20');
    expect(output.overdue).toBe(true);
    expect(output.daysUntilDue).toBe(-7);
  });

  it('carries notesCommentary only when the record has it', () => {
    expect(toKevRecordOutput(RECORD, '2026-09-10').notesCommentary).toBeUndefined();
    const withCommentary = { ...RECORD, notesCommentary: 'Exploited in the wild.' };
    expect(toKevRecordOutput(withCommentary, '2026-09-10').notesCommentary).toBe(
      'Exploited in the wild.',
    );
  });

  it('validates against KevRecordSchema', () => {
    const output = toKevRecordOutput(RECORD, '2026-09-10');
    expect(() => KevRecordSchema.parse(output)).not.toThrow();
  });
});

describe('toKevRecordSummary', () => {
  it('keeps the triage fields in full-record order and drops the rest', () => {
    const summary = toKevRecordSummary(
      { ...RECORD, notesCommentary: 'Exploited in the wild.' },
      '2026-09-10',
    );
    expect(summary).toEqual({
      cveId: 'CVE-2026-12345',
      inKev: true,
      dateAdded: '2026-09-10',
      dueDate: '2026-09-13',
      daysUntilDue: 3,
      overdue: false,
      directive: 'BOD 26-04',
      vendorProject: 'Acme',
      product: 'Widget',
      knownRansomwareCampaignUse: 'Known',
      forensicTriage: 'Yes',
    });
    const full = Object.keys(toKevRecordOutput(RECORD, '2026-09-10'));
    expect(Object.keys(summary)).toEqual(
      full.filter((key) => !(SUMMARY_OMITS as readonly string[]).includes(key)),
    );
  });

  it('resolves overdue against asOf and carries a null directive through', () => {
    const summary = toKevRecordSummary({ ...RECORD, directive: null }, '2026-09-20');
    expect(summary.overdue).toBe(true);
    expect(summary.daysUntilDue).toBe(-7);
    expect(summary.directive).toBeNull();
    expect(() => KevRecordSchema.parse(summary)).not.toThrow();
  });

  it('renders the projected fields and nothing it dropped', () => {
    const lines = renderKevRecord(toKevRecordSummary(RECORD, '2026-09-10')).join('\n');
    expect(lines).toContain('**Vendor / product:** Acme / Widget');
    expect(lines).toContain('3 day(s) remaining');
    expect(lines).not.toContain(RECORD.vulnerabilityName);
    expect(lines).not.toContain(RECORD.requiredAction);
    expect(lines).not.toContain('CWE-20');
    expect(lines).not.toContain(RECORD.kevUrl);
  });
});

describe('KevRecordSchema descriptions', () => {
  const schema = z.toJSONSchema(KevRecordSchema) as {
    description?: string;
    properties: Record<string, { description?: string }>;
  };

  it('says each field detail "summary" drops is absent under it', () => {
    for (const field of SUMMARY_OMITS) {
      expect(schema.properties[field]?.description).toContain('Absent under detail "summary"');
    }
    expect(schema.properties.dueDate?.description).not.toContain('summary');
  });

  it('describes the summary shape and names both tools that accept detail', () => {
    expect(schema.description).toContain(
      'Under detail "summary" in cisa_check_cve_status or cisa_search_kev',
    );
  });

  it('states no KEV catalog count that drifts with each release', () => {
    expect(JSON.stringify(schema)).not.toMatch(DRIFTING_CATALOG_COUNT);
  });
});

describe('toMissingKevOutput', () => {
  it('returns a minimal not-in-KEV result', () => {
    expect(toMissingKevOutput('CVE-2099-00001')).toEqual({ cveId: 'CVE-2099-00001', inKev: false });
  });

  it('validates against KevRecordSchema', () => {
    expect(() => KevRecordSchema.parse(toMissingKevOutput('CVE-2099-00001'))).not.toThrow();
  });
});

describe('renderKevRecord', () => {
  it('keeps the Docker path, Check Point URL and labels literal in CommonMark', () => {
    const url =
      'https://support.checkpoint.com/results/sk/sk185033?_gl=1*1wqeqhc*_gcl_au*MTI1MzE5MjI2LjE3ODA5MzQ1NTM';
    const record = {
      ...RECORD,
      shortDescription: 'Path \\DockerDesktop\\version-bin\\.',
      vulnerabilityName: '*name*',
      vendorProject: '*vendor*',
      product: '*product*',
      requiredAction: '*action*',
      notesCommentary: '*note*',
    };
    const output = toKevRecordOutput(
      {
        ...record,
        references: [
          { kind: 'vendor', label: '*label*', url },
          { kind: 'other', url: 'ftp://example.org/*ref*' },
        ],
      },
      '2026-09-10',
    );
    const html = markdownHtml(renderKevRecord(output).join('\n'));
    for (const field of [
      'shortDescription',
      'vulnerabilityName',
      'vendorProject',
      'product',
      'requiredAction',
      'notesCommentary',
    ] as const) {
      expect(output[field]).toBe(record[field]);
      expect(html).toContain(record[field]);
    }
    expect(html).toContain(`*label*: <a href="${url}">${url}</a>`);
    expect(html).toContain(`href="${record.kevUrl}">${record.kevUrl}</a>`);
    expect(html).toContain('[other] ftp://example.org/*ref*');
    expect(html).not.toContain('href="ftp:');
  });

  it('renders every field the structured output carries', () => {
    const output = toKevRecordOutput(RECORD, '2026-09-10');
    const lines = renderKevRecord(output).join('\n');
    expect(lines).toContain('CVE-2026-12345');
    expect(lines).toContain('Acme Widget RCE');
    expect(lines).toContain('Acme');
    expect(lines).toContain('Widget');
    expect(lines).toContain('2026-09-10');
    expect(lines).toContain('2026-09-13');
    expect(lines).toContain('3 day(s) remaining');
    expect(lines).toContain('BOD 26-04');
    expect(lines).toContain('Known');
    expect(lines).toContain('Yes');
    expect(lines).toContain(RECORD.shortDescription);
    expect(lines).toContain(RECORD.requiredAction);
    expect(lines).toContain('CWE-20');
    expect(lines).toContain('nvd');
    expect(lines).toContain(RECORD.kevUrl);
  });

  it('renders overdue status distinctly', () => {
    const output = toKevRecordOutput(RECORD, '2026-09-20');
    const lines = renderKevRecord(output).join('\n');
    expect(lines).toContain('overdue by 7 day(s)');
    expect(lines).toContain('overdue: yes');
  });

  it('renders directive: none for a null directive', () => {
    const output = toKevRecordOutput({ ...RECORD, directive: null }, '2026-09-10');
    const lines = renderKevRecord(output).join('\n');
    expect(lines).toContain('Directive cited:** none');
  });

  it('renders an empty CWE list as "none listed"', () => {
    const output = toKevRecordOutput({ ...RECORD, cwes: [] }, '2026-09-10');
    const lines = renderKevRecord(output).join('\n');
    expect(lines).toContain('none listed');
  });

  it('renders a short, distinct block for a not-in-KEV result', () => {
    const lines = renderKevRecord(toMissingKevOutput('CVE-2099-00001'));
    expect(lines).toEqual([
      '### CVE-2099-00001',
      '**In KEV:** no — absent from the held snapshot.',
    ]);
  });

  it('escapes adversarial Markdown inside revisions and renders removed entries faithfully', () => {
    const revisions = [
      {
        catalogVersion: '*2026.01.01*',
        changedOn: '2026-01-01',
        field: 'requiredAction' as const,
        from: 'Run \\bin\\*old* tool',
        to: 'Run _new_ [guide](https://example.test)',
      },
    ];
    expect(() => KevRevisionSchema.parse(revisions[0])).not.toThrow();

    const output = toKevRecordOutput(RECORD, '2026-09-10', revisions);
    expect(output.revisions).toEqual(revisions);
    const html = markdownHtml(renderKevRecord(output).join('\n'));
    expect(html).toContain('*2026.01.01*');
    expect(html).toContain('Run \\bin\\*old* tool');
    expect(html).toContain('Run _new_ [guide](https://example.test)');
    expect(html).not.toContain('href="https://example.test"');

    const removed = { cveId: 'CVE-2025-6264', removedOn: '2025-10-22', lastDueDate: '2025-11-04' };
    expect(() => KevRemovedEntrySchema.parse(removed)).not.toThrow();
    expect(renderKevRemovedEntry(removed)).toBe(
      '- CVE-2025-6264 — removed 2025-10-22 (last due date: 2025-11-04)',
    );

    const removedFull = toRemovedKevOutput(removed, revisions);
    expect(() => KevRecordSchema.parse(removedFull)).not.toThrow();
    const removedText = renderKevRecord(removedFull).join('\n');
    expect(removedText).toContain('removed from the catalog on 2025-10-22');
    expect(removedText).toContain('2025-11-04');
    expect(removedText).toContain('**Revisions:**');

    const removedSummary = toRemovedKevOutput(removed);
    expect(removedSummary).toEqual({
      cveId: 'CVE-2025-6264',
      inKev: false,
      removedOn: '2025-10-22',
      lastDueDate: '2025-11-04',
    });
    expect(KEV_SUMMARY_NOTE).toContain('revisions');
  });
});

describe('KevHistorySchema & renderKevHistory', () => {
  it('validates and renders fresh and stale history metadata', () => {
    const fresh = KevHistorySchema.parse({
      start: '2025-01-27',
      through: '2026-12-23',
      stale: false,
    });
    expect(renderKevHistory(fresh)).toBe(
      '**KEV history:** 2025-01-27 through 2026-12-23, stale: no.',
    );

    const stale = KevHistorySchema.parse({
      start: '2025-01-27',
      through: '2026-12-23',
      stale: true,
    });
    expect(renderKevHistory(stale)).toContain('stale: yes.');
    expect(renderKevHistory(stale)).toContain('did not complete');
  });
});
