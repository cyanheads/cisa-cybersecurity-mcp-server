/**
 * @fileoverview Cross-tool `inputAliases` contract tests (`#104`) across all five
 * aliased CISA tools — canonical parity on both `structuredContent` and `content[]`,
 * `caseStyleAliases` variants, single-string CVE composition with `string_as_array`
 * and separator normalization, `#85` (`blank_as_absent`) interactions, cross-target
 * combinations, same-target collisions, non-goal rejections, `tools/list` schema
 * invariance, and `validateDefinitions` linter cleanliness.
 * @module tests/mcp-server/input-aliases.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type AnyToolDefinition, tool } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { validateDefinitions } from '@cyanheads/mcp-ts-core/linter';
import {
  createFetchMock,
  createMockContext,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkCveStatusTool } from '@/mcp-server/tools/definitions/check-cve-status.tool.js';
import { getAdvisoryTool } from '@/mcp-server/tools/definitions/get-advisory.tool.js';
import { getAlertsTool } from '@/mcp-server/tools/definitions/get-alerts.tool.js';
import { getSsvcTool } from '@/mcp-server/tools/definitions/get-ssvc.tool.js';
import { allToolDefinitions } from '@/mcp-server/tools/definitions/index.js';
import { searchIcsAdvisoriesTool } from '@/mcp-server/tools/definitions/search-ics-advisories.tool.js';
import { searchKevTool } from '@/mcp-server/tools/definitions/search-kev.tool.js';
import {
  FEED_URLS,
  initCisaFeeds,
  resetCisaFeeds,
} from '@/services/cisa-feeds/cisa-feeds-service.js';
import {
  getCsafMirror,
  initCsafMirror,
  resetCsafMirror,
} from '@/services/csaf-mirror/csaf-mirror-service.js';
import { CSAF_ARCHIVE_URL } from '@/services/csaf-mirror/ingest.js';
import {
  getKevCatalog,
  initKevCatalog,
  KEV_FEED_URL,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import { resetKevHistory } from '@/services/kev-catalog/kev-history-service.js';
import { cveToVulnrichmentUrl } from '@/services/vulnrichment/paths.js';
import {
  initVulnrichment,
  resetVulnrichment,
} from '@/services/vulnrichment/vulnrichment-service.js';
import {
  FULL_ADVISORY,
  REPUBLISHED_ADVISORY,
  SPARSE_ADVISORY,
} from '../fixtures/csaf-documents.js';
import { buildKevFeedBody, KEV_RECORDS } from '../fixtures/kev-feed.js';
import { buildAdvisoriesFeed } from '../fixtures/rss-feeds.js';
import { buildTarGzResponse } from '../fixtures/tar.js';
import { buildSsvcRecord } from '../fixtures/vulnrichment-records.js';
import { contentText } from '../helpers/format-text.js';

type ContractResult = Awaited<ReturnType<typeof runToolContract>>;

/** Route raw wire arguments (including aliases and invalid payloads) through `runToolContract`. */
function callTool(def: AnyToolDefinition, args: Record<string, unknown>): Promise<ContractResult> {
  return runToolContract(def, args);
}

interface ErrorEnvelope {
  error?: {
    code?: number;
    data?: {
      reason?: string;
      recovery?: { hint?: string };
    };
    message?: string;
  };
}

function emittedInputSchemaJson(def: { input: unknown }): string {
  const standard = (
    def.input as {
      '~standard': { jsonSchema: { input: (options: { target: string }) => unknown } };
    }
  )['~standard'];
  return JSON.stringify(standard.jsonSchema.input({ target: 'draft-2020-12' }));
}

function expectIdenticalResponse(actual: ContractResult, expected: ContractResult): void {
  expect(actual.isError).not.toBe(true);
  expect(expected.isError).not.toBe(true);
  expect(actual.structuredContent).toEqual(expected.structuredContent);
  expect(actual.content).toEqual(expected.content);
}

function expectInvalidArguments(
  result: ContractResult,
  hintPattern?: RegExp | string,
): ErrorEnvelope['error'] {
  expect(result.isError).toBe(true);
  const { error } = result.structuredContent as ErrorEnvelope;
  expect(error).toMatchObject({
    code: JsonRpcErrorCode.InvalidParams,
    data: { reason: 'invalid_arguments' },
  });
  if (hintPattern !== undefined) {
    const hint = error?.data?.recovery?.hint ?? '';
    const text = contentText(result);
    if (typeof hintPattern === 'string') {
      expect(hint).toContain(hintPattern);
      expect(text).toContain(hintPattern);
    } else {
      expect(hint).toMatch(hintPattern);
      expect(text).toMatch(hintPattern);
    }
  }
  return error;
}

const MIRROR_ENTRIES = [
  {
    name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
    data: JSON.stringify(FULL_ADVISORY),
  },
  {
    name: 'CSAF-develop/csaf_files/OT/white/2014/icsa-14-035-01.json',
    data: JSON.stringify(SPARSE_ADVISORY),
  },
  {
    name: 'CSAF-develop/csaf_files/OT/white/2025/icsa-25-100-02.json',
    data: JSON.stringify(REPUBLISHED_ADVISORY),
  },
];

describe('cross-tool inputAliases (#104)', () => {
  let mirrorDir: string;
  let http: ReturnType<typeof createFetchMock>;

  beforeAll(async () => {
    resetKevCatalog();
    resetKevHistory();
    resetCsafMirror();
    resetVulnrichment();
    resetCisaFeeds();

    mirrorDir = mkdtempSync(join(tmpdir(), 'cisa-input-aliases-'));
    initKevCatalog({
      refreshCron: 'off',
      timeoutMs: 5000,
      now: () => new Date('2026-09-10T00:00:00Z'),
    });
    initCsafMirror({ mirrorPath: join(mirrorDir, 'csaf.sqlite3'), timeoutMs: 5000 });
    initVulnrichment({ cacheTtlSeconds: 900, timeoutMs: 5000 });
    initCisaFeeds({ cacheTtlSeconds: 900, timeoutMs: 5000 });

    const ssvcUrl1 = cveToVulnrichmentUrl('CVE-2026-12345') as string;
    const ssvcUrl2 = cveToVulnrichmentUrl('CVE-2025-55182') as string;
    const ssvc2Record = {
      ...(buildSsvcRecord() as Record<string, unknown>),
      cveMetadata: { cveId: 'CVE-2025-55182' },
    };

    http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(
          buildKevFeedBody([
            { ...KEV_RECORDS[0], cveID: 'CVE-2026-12345' },
            { ...KEV_RECORDS[0], cveID: 'CVE-2025-55182' },
          ]),
          { headers: { 'content-type': 'application/json' } },
        ),
      },
      {
        match: CSAF_ARCHIVE_URL,
        respond: () => buildTarGzResponse(MIRROR_ENTRIES),
      },
      {
        match: ssvcUrl1,
        respond: Response.json(buildSsvcRecord()),
      },
      {
        match: ssvcUrl2,
        respond: Response.json(ssvc2Record),
      },
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed()),
      },
    ]);
    http.install();

    await getKevCatalog().snapshot(createMockContext());
    await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
  });

  afterAll(async () => {
    http.restore();
    await getCsafMirror().close();
    resetCsafMirror();
    resetKevCatalog();
    resetKevHistory();
    resetVulnrichment();
    resetCisaFeeds();
    rmSync(mirrorDir, { recursive: true, force: true });
  });

  describe('cisa_search_kev aliases', () => {
    it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
      ['vendor -> vendorProject', { vendor: 'Acme' }, { vendorProject: 'Acme' }],
      ['productQuery -> product', { productQuery: 'Widget' }, { product: 'Widget' }],
      ['cweId -> cwe', { cweId: 'CWE-20' }, { cwe: 'CWE-20' }],
      [
        'combined aliases with identifier normalization',
        { vendor: 'Acme', productQuery: 'Widget', cweId: ' cwe_20 ' },
        { vendorProject: 'Acme', product: 'Widget', cwe: 'CWE-20' },
      ],
      ['case-style Vendor', { Vendor: 'Acme' }, { vendorProject: 'Acme' }],
      ['case-style vendor_project', { vendor_project: 'Acme' }, { vendorProject: 'Acme' }],
      ['case-style Product', { Product: 'Widget' }, { product: 'Widget' }],
      ['case-style product_query', { product_query: 'Widget' }, { product: 'Widget' }],
      ['case-style cwe_id', { cwe_id: 'CWE-20' }, { cwe: 'CWE-20' }],
    ])(
      '%s matches canonical structuredContent and content[]',
      async (_label, aliased, canonical) => {
        const [actual, expected] = await Promise.all([
          runToolContract(searchKevTool, aliased),
          runToolContract(searchKevTool, canonical),
        ]);
        expectIdenticalResponse(actual, expected);
        expect((actual.structuredContent as { results: unknown[] }).results.length).toBeGreaterThan(
          0,
        );
      },
    );

    it('follows a canonical pagination cursor using aliased filter keys', async () => {
      const page1 = await callTool(searchKevTool, { vendorProject: 'Acme', limit: 1 });
      const cursor = (page1.structuredContent as { cursor: string }).cursor;
      const [viaAlias, viaCanonical] = await Promise.all([
        callTool(searchKevTool, { vendor: 'Acme', cursor }),
        callTool(searchKevTool, { vendorProject: 'Acme', cursor }),
      ]);
      expectIdenticalResponse(viaAlias, viaCanonical);
    });
  });

  describe('cisa_search_ics_advisories aliases', () => {
    it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
      ['vendorProject -> vendor', { vendorProject: 'Acme' }, { vendor: 'Acme' }],
      ['productQuery -> product', { productQuery: 'Widget' }, { product: 'Widget' }],
      [
        'cveIds -> cves',
        { cveIds: ['CVE-2026-12345', 'CVE-2014-0001'] },
        { cves: ['CVE-2026-12345', 'CVE-2014-0001'] },
      ],
      ['cveId -> cve', { cveId: 'CVE-2026-12345' }, { cve: 'CVE-2026-12345' }],
      ['cweId -> cwe', { cweId: 'CWE-20' }, { cwe: 'CWE-20' }],
      [
        'single-string cveIds -> cves via string_as_array + separator normalization',
        { cveIds: ' cve_2026 12345 ' },
        { cves: ['CVE-2026-12345'] },
      ],
      [
        'cveId with lowercase/underscore normalization',
        { cveId: ' cve_2026_12345 ' },
        { cve: 'CVE-2026-12345' },
      ],
      ['case-style Vendor', { Vendor: 'Acme' }, { vendor: 'Acme' }],
      ['case-style vendor_project', { vendor_project: 'Acme' }, { vendor: 'Acme' }],
      ['case-style Product', { Product: 'Widget' }, { product: 'Widget' }],
      ['case-style product_query', { product_query: 'Widget' }, { product: 'Widget' }],
      ['case-style cve_id', { cve_id: 'CVE-2026-12345' }, { cve: 'CVE-2026-12345' }],
      ['case-style CVE_ID', { CVE_ID: 'CVE-2026-12345' }, { cve: 'CVE-2026-12345' }],
      ['case-style cve_ids', { cve_ids: ['CVE-2026-12345'] }, { cves: ['CVE-2026-12345'] }],
      ['case-style cwe_id', { cwe_id: 'CWE-20' }, { cwe: 'CWE-20' }],
    ])(
      '%s matches canonical structuredContent and content[]',
      async (_label, aliased, canonical) => {
        const [actual, expected] = await Promise.all([
          runToolContract(searchIcsAdvisoriesTool, aliased),
          runToolContract(searchIcsAdvisoriesTool, canonical),
        ]);
        expectIdenticalResponse(actual, expected);
        expect((actual.structuredContent as { results: unknown[] }).results.length).toBeGreaterThan(
          0,
        );
      },
    );

    it.each<[string, Record<string, unknown>]>([
      ['cveId + cves', { cveId: 'CVE-2026-12345', cves: ['CVE-2014-0001'] }],
      ['cve + cveIds', { cve: 'CVE-2026-12345', cveIds: ['CVE-2014-0001'] }],
      ['cveId + cveIds', { cveId: 'CVE-2026-12345', cveIds: ['CVE-2014-0001'] }],
      ['CVE_ID + cve_ids', { CVE_ID: 'CVE-2026-12345', cve_ids: ['CVE-2014-0001'] }],
    ])('merges distinct CVE targets for %s', async (_label, args) => {
      const [actual, expected] = await Promise.all([
        runToolContract(searchIcsAdvisoriesTool, args),
        runToolContract(searchIcsAdvisoriesTool, {
          cve: 'CVE-2026-12345',
          cves: ['CVE-2014-0001'],
        }),
      ]);
      expectIdenticalResponse(actual, expected);
      const ids = (
        actual.structuredContent as { results: Array<{ advisoryId: string }> }
      ).results.map((r) => r.advisoryId);
      expect(ids).toEqual(['ICSA-26-260-07', 'ICSA-14-035-01']);
    });

    it.each<[string, Record<string, unknown>]>([
      ['array passed to singular cveId', { cveId: ['CVE-2026-12345'] }],
      ['comma-joined string on cveId', { cveId: 'CVE-2026-12345,CVE-2014-0001' }],
      ['comma-joined string on cve', { cve: 'CVE-2026-12345,CVE-2014-0001' }],
      ['comma-joined string on cveIds', { cveIds: 'CVE-2026-12345,CVE-2014-0001' }],
    ])('rejects invalid CVE shape: %s', async (_label, args) => {
      const result = await runToolContract(searchIcsAdvisoriesTool, args);
      expectInvalidArguments(result);
    });
  });

  describe('cisa_check_cve_status and cisa_get_ssvc aliases', () => {
    it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
      [
        'cves array -> cveIds',
        { cves: ['CVE-2025-55182', 'CVE-2026-00001'] },
        { cveIds: ['CVE-2025-55182', 'CVE-2026-00001'] },
      ],
      ['cve array -> cveIds', { cve: ['CVE-2025-55182'] }, { cveIds: ['CVE-2025-55182'] }],
      ['cveId array -> cveIds', { cveId: ['CVE-2025-55182'] }, { cveIds: ['CVE-2025-55182'] }],
      [
        'single-string cve -> cveIds (string_as_array)',
        { cve: 'CVE-2025-55182' },
        { cveIds: ['CVE-2025-55182'] },
      ],
      [
        'single-string cveIds -> cveIds (string_as_array)',
        { cveIds: 'CVE-2025-55182' },
        { cveIds: ['CVE-2025-55182'] },
      ],
      [
        'single-string cveId with lowercase/underscore/whitespace normalization',
        { cveId: ' cve_2025 55182 ' },
        { cveIds: ['CVE-2025-55182'] },
      ],
      [
        'single-string cves with lowercase hyphen normalization',
        { cves: 'cve-2025-55182' },
        { cveIds: ['CVE-2025-55182'] },
      ],
      ['case-style cve_id', { cve_id: 'CVE-2025-55182' }, { cveIds: ['CVE-2025-55182'] }],
      ['case-style CVE_ID', { CVE_ID: 'CVE-2025-55182' }, { cveIds: ['CVE-2025-55182'] }],
      ['case-style cve_ids', { cve_ids: ['CVE-2025-55182'] }, { cveIds: ['CVE-2025-55182'] }],
    ])('cisa_check_cve_status %s matches canonical', async (_label, aliased, canonical) => {
      const [actual, expected] = await Promise.all([
        callTool(checkCveStatusTool, aliased),
        callTool(checkCveStatusTool, canonical),
      ]);
      expectIdenticalResponse(actual, expected);
      expect((actual.structuredContent as { foundCount: number }).foundCount).toBeGreaterThan(0);
    });

    it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
      ['cves array -> cveIds', { cves: ['CVE-2025-55182'] }, { cveIds: ['CVE-2025-55182'] }],
      ['cve single string -> cveIds', { cve: 'CVE-2025-55182' }, { cveIds: ['CVE-2025-55182'] }],
      [
        'cveIds single string -> cveIds',
        { cveIds: 'CVE-2025-55182' },
        { cveIds: ['CVE-2025-55182'] },
      ],
      [
        'cveId single string with separator normalization',
        { cveId: ' cve_2026 12345 ' },
        { cveIds: ['CVE-2026-12345'] },
      ],
      ['case-style cve_id', { cve_id: 'CVE-2025-55182' }, { cveIds: ['CVE-2025-55182'] }],
      ['case-style CVE_ID', { CVE_ID: 'CVE-2025-55182' }, { cveIds: ['CVE-2025-55182'] }],
      ['case-style cve_ids', { cve_ids: ['CVE-2025-55182'] }, { cveIds: ['CVE-2025-55182'] }],
    ])('cisa_get_ssvc %s matches canonical', async (_label, aliased, canonical) => {
      const [actual, expected] = await Promise.all([
        callTool(getSsvcTool, aliased),
        callTool(getSsvcTool, canonical),
      ]);
      expectIdenticalResponse(actual, expected);
      expect((actual.structuredContent as { foundCount: number }).foundCount).toBe(1);
    });

    it('rejects comma-joined strings and unsupported Unicode dashes identically via alias and canonical', async () => {
      for (const def of [checkCveStatusTool, getSsvcTool]) {
        expectInvalidArguments(await callTool(def, { cve: 'CVE-2025-55182,CVE-2026-00001' }));
        expectInvalidArguments(await callTool(def, { cveId: 'CVE\u20132025\u201355182' }));
        expectInvalidArguments(await callTool(def, { cveIds: ['CVE\u20132025\u201355182'] }));
      }
    });
  });

  describe('cisa_get_advisory aliases and composition', () => {
    it.each<[string, Record<string, unknown>, Record<string, unknown>]>([
      [
        'cveIds -> cves',
        { advisoryId: 'ICSA-26-260-07', cveIds: ['CVE-2026-12345'] },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
      [
        'single-string cve -> cves',
        { advisoryId: 'ICSA-26-260-07', cve: ' cve_2026 12345 ' },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
      [
        'single-string cveId -> cves',
        { advisoryId: 'ICSA-26-260-07', cveId: 'cve-2026-12345' },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
      [
        'single-string cveIds -> cves',
        { advisoryId: 'ICSA-26-260-07', cveIds: 'CVE-2026-12345' },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
      [
        'product -> productQuery',
        { advisoryId: 'ICSA-26-260-07', product: 'Widget' },
        { advisoryId: 'ICSA-26-260-07', productQuery: 'Widget' },
      ],
      [
        'case-style Product',
        { advisoryId: 'ICSA-26-260-07', Product: 'Widget' },
        { advisoryId: 'ICSA-26-260-07', productQuery: 'Widget' },
      ],
      [
        'case-style product_query',
        { advisoryId: 'ICSA-26-260-07', product_query: 'Widget' },
        { advisoryId: 'ICSA-26-260-07', productQuery: 'Widget' },
      ],
      [
        'case-style cve_id',
        { advisoryId: 'ICSA-26-260-07', cve_id: 'CVE-2026-12345' },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
      [
        'case-style CVE_ID',
        { advisoryId: 'ICSA-26-260-07', CVE_ID: 'CVE-2026-12345' },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
      [
        'case-style cve_ids',
        { advisoryId: 'ICSA-26-260-07', cve_ids: ['CVE-2026-12345'] },
        { advisoryId: 'ICSA-26-260-07', cves: ['CVE-2026-12345'] },
      ],
    ])(
      '%s matches canonical structuredContent and content[]',
      async (_label, aliased, canonical) => {
        const [actual, expected] = await Promise.all([
          callTool(getAdvisoryTool, aliased),
          callTool(getAdvisoryTool, canonical),
        ]);
        expectIdenticalResponse(actual, expected);
        expect((actual.structuredContent as { found: boolean }).found).toBe(true);
      },
    );

    it('composes product with productIds without collision', async () => {
      const [actual, expected] = await Promise.all([
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          product: 'Widget',
          productIds: ['CSAFPID-0001'],
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          productQuery: 'Widget',
          productIds: ['CSAFPID-0001'],
        }),
      ]);
      expectIdenticalResponse(actual, expected);
      expect(actual.structuredContent).toMatchObject({
        found: true,
        products: { selected: true, shownProducts: 1 },
      });
    });

    it('composes cve/cveId/cveIds with vulnerabilityDetail summary and sections', async () => {
      const [viaCve, viaCveId, viaCveIds, canonical] = await Promise.all([
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          cve: 'CVE-2026-12345',
          product: 'Widget',
          sections: ['products', 'vulnerabilities'],
          vulnerabilityDetail: 'summary',
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          cveId: 'CVE-2026-12345',
          product: 'Widget',
          sections: ['products', 'vulnerabilities'],
          vulnerabilityDetail: 'summary',
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          cveIds: ['CVE-2026-12345'],
          product: 'Widget',
          sections: ['products', 'vulnerabilities'],
          vulnerabilityDetail: 'summary',
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          cves: ['CVE-2026-12345'],
          productQuery: 'Widget',
          sections: ['products', 'vulnerabilities'],
          vulnerabilityDetail: 'summary',
        }),
      ]);
      expectIdenticalResponse(viaCve, canonical);
      expectIdenticalResponse(viaCveId, canonical);
      expectIdenticalResponse(viaCveIds, canonical);
      expect(canonical.structuredContent).toMatchObject({
        productScoped: true,
        vulnerabilities: [{ cve: 'CVE-2026-12345', remediationCategories: ['vendor_fix'] }],
      });

      const badSection = await callTool(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        cveId: 'CVE-2026-12345',
        sections: ['advisory'],
      });
      expect(badSection.structuredContent).toMatchObject({
        error: { data: { reason: 'cves_need_vulnerabilities_section' } },
      });
    });
  });

  describe('interaction with #85 (blank_as_absent)', () => {
    it('reads blank optional aliases as unset', async () => {
      const [kevBlank, kevBase] = await Promise.all([
        callTool(searchKevTool, { vendor: '', productQuery: '', cweId: '' }),
        callTool(searchKevTool, {}),
      ]);
      expectIdenticalResponse(kevBlank, kevBase);

      const [icsBlank, icsBase] = await Promise.all([
        callTool(searchIcsAdvisoriesTool, {
          vendorProject: '',
          productQuery: '',
          cveIds: '',
          cveId: '',
          cweId: '',
        }),
        callTool(searchIcsAdvisoriesTool, {}),
      ]);
      expectIdenticalResponse(icsBlank, icsBase);

      const advBase = await callTool(getAdvisoryTool, { advisoryId: 'ICSA-26-260-07' });
      for (const blankArgs of [
        { advisoryId: 'ICSA-26-260-07', product: '', cveIds: '' },
        { advisoryId: 'ICSA-26-260-07', cve: '' },
        { advisoryId: 'ICSA-26-260-07', cveId: '' },
      ]) {
        expectIdenticalResponse(await callTool(getAdvisoryTool, blankArgs), advBase);
      }
    });

    it.each<[string, AnyToolDefinition, Record<string, unknown>, string]>([
      [
        'cisa_check_cve_status cve: ""',
        checkCveStatusTool,
        { cve: '' },
        'Validated cve as cveIds.',
      ],
      [
        'cisa_check_cve_status cves: ""',
        checkCveStatusTool,
        { cves: '' },
        'Validated cves as cveIds.',
      ],
      [
        'cisa_check_cve_status cveId: ""',
        checkCveStatusTool,
        { cveId: '' },
        'Validated cveId as cveIds.',
      ],
      ['cisa_get_ssvc cve: ""', getSsvcTool, { cve: '' }, 'Validated cve as cveIds.'],
      ['cisa_get_ssvc cves: ""', getSsvcTool, { cves: '' }, 'Validated cves as cveIds.'],
      ['cisa_get_ssvc cveId: ""', getSsvcTool, { cveId: '' }, 'Validated cveId as cveIds.'],
    ])('keeps rejecting blank required alias %s', async (_label, def, args, rewriteHint) => {
      const result = await callTool(def, args);
      expectInvalidArguments(result, rewriteHint);
    });

    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>, string]>([
      [
        'search_kev alias + blank canonical',
        searchKevTool,
        { vendor: 'Acme', vendorProject: '' },
        'vendor is an alias of vendorProject; send one of them, not both.',
      ],
      [
        'search_kev blank alias + canonical',
        searchKevTool,
        { vendor: '', vendorProject: 'Acme' },
        'vendor is an alias of vendorProject; send one of them, not both.',
      ],
      [
        'search_ics alias + blank canonical',
        searchIcsAdvisoriesTool,
        { vendorProject: 'Acme', vendor: '' },
        'vendorProject is an alias of vendor; send one of them, not both.',
      ],
      [
        'search_ics blank alias + canonical',
        searchIcsAdvisoriesTool,
        { cveId: '', cve: 'CVE-2026-12345' },
        'cveId is an alias of cve; send one of them, not both.',
      ],
      [
        'get_advisory alias + blank canonical',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', product: 'Widget', productQuery: '' },
        'product is an alias of productQuery; send one of them, not both.',
      ],
      [
        'get_advisory blank alias + canonical',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', cve: '', cves: ['CVE-2026-12345'] },
        'cve is an alias of cves; send one of them, not both.',
      ],
    ])(
      'rejects alias paired with blank canonical/alias (%s) as a collision',
      async (_label, def, args, expectedHint) => {
        const result = await runToolContract(def, args);
        expectInvalidArguments(result, expectedHint);
      },
    );
  });

  describe('same-target collisions', () => {
    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>, string]>([
      [
        'search_kev alias + canonical',
        searchKevTool,
        { vendor: 'Acme', vendorProject: 'Acme' },
        'vendor is an alias of vendorProject; send one of them, not both.',
      ],
      [
        'search_kev case-style + canonical',
        searchKevTool,
        { Vendor: 'Acme', vendorProject: 'Acme' },
        'Vendor is an alias of vendorProject; send one of them, not both.',
      ],
      [
        'search_kev case-style + declared alias',
        searchKevTool,
        { Vendor: 'Acme', vendor: 'Acme' },
        'Vendor and vendor are aliases of vendorProject; send one of them, not both.',
      ],
      [
        'search_ics alias + canonical',
        searchIcsAdvisoriesTool,
        { vendorProject: 'Acme', vendor: 'Acme' },
        'vendorProject is an alias of vendor; send one of them, not both.',
      ],
      [
        'search_ics case-style + canonical',
        searchIcsAdvisoriesTool,
        { vendor_project: 'Acme', vendor: 'Acme' },
        'vendor_project is an alias of vendor; send one of them, not both.',
      ],
      [
        'check_cve_status alias + canonical',
        checkCveStatusTool,
        { cves: ['CVE-2025-55182'], cveIds: ['CVE-2025-55182'] },
        'cves is an alias of cveIds; send one of them, not both.',
      ],
      [
        'check_cve_status two aliases for one target',
        checkCveStatusTool,
        { cve: 'CVE-2025-55182', cveId: 'CVE-2025-55182' },
        'cve and cveId are aliases of cveIds; send one of them, not both.',
      ],
      [
        'check_cve_status three keys for one target',
        checkCveStatusTool,
        { cve: 'CVE-2025-55182', cveId: 'CVE-2025-55182', cveIds: ['CVE-2025-55182'] },
        'cve and cveId are aliases of cveIds; send only one of them.',
      ],
      [
        'check_cve_status case-style + canonical',
        checkCveStatusTool,
        { cve_id: 'CVE-2025-55182', cveIds: ['CVE-2025-55182'] },
        'cve_id is an alias of cveIds; send one of them, not both.',
      ],
      [
        'check_cve_status case-style + declared alias',
        checkCveStatusTool,
        { cve_id: 'CVE-2025-55182', cve: 'CVE-2025-55182' },
        'cve_id and cve are aliases of cveIds; send one of them, not both.',
      ],
      [
        'get_ssvc two aliases for one target',
        getSsvcTool,
        { cves: ['CVE-2025-55182'], cve: 'CVE-2025-55182' },
        'cves and cve are aliases of cveIds; send one of them, not both.',
      ],
      [
        'get_advisory alias + canonical',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', product: 'Widget', productQuery: 'Widget' },
        'product is an alias of productQuery; send one of them, not both.',
      ],
      [
        'get_advisory two aliases for one target',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', cve: 'CVE-2026-12345', cveId: 'CVE-2026-12345' },
        'cve and cveId are aliases of cves; send one of them, not both.',
      ],
      [
        'get_advisory three keys for one target',
        getAdvisoryTool,
        {
          advisoryId: 'ICSA-26-260-07',
          cve: 'CVE-2026-12345',
          cveId: 'CVE-2026-12345',
          cveIds: ['CVE-2026-12345'],
        },
        'cve, cveId and cveIds are aliases of cves; send only one of them.',
      ],
      [
        'get_advisory case-style + canonical',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', Product: 'Widget', productQuery: 'Widget' },
        'Product is an alias of productQuery; send one of them, not both.',
      ],
    ])('rejects %s with alias-collision hint', async (_label, def, args, expectedHint) => {
      const result = await runToolContract(def, args);
      expectInvalidArguments(result, expectedHint);
    });
  });

  describe('non-goals stay rejected', () => {
    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>, string]>([
      ['search_kev cve', searchKevTool, { cve: 'CVE-2026-00001' }, 'Unknown key cve.'],
      ['search_kev cves', searchKevTool, { cves: ['CVE-2026-00001'] }, 'Unknown key cves.'],
      ['search_kev cveId', searchKevTool, { cveId: 'CVE-2026-00001' }, 'Unknown key cveId.'],
      ['search_kev q', searchKevTool, { q: 'Widget' }, 'Unknown key q.'],
      [
        'search_ics nameContains',
        searchIcsAdvisoriesTool,
        { nameContains: 'Widget' },
        'Unknown key nameContains.',
      ],
      [
        'get_alerts publishedFrom',
        getAlertsTool,
        { publishedFrom: '2026-01-01' },
        'Unknown key publishedFrom.',
      ],
      [
        'get_alerts dateAddedFrom',
        getAlertsTool,
        { dateAddedFrom: '2026-01-01' },
        'Unknown key dateAddedFrom.',
      ],
    ])('rejects non-goal %s as an unknown key', async (_label, def, args, expectedHint) => {
      const result = await runToolContract(def, args);
      expectInvalidArguments(result, expectedHint);
    });
  });

  describe('schema invariance and linter checks', () => {
    it('keeps tools/list inputSchema byte-identical to un-aliased definitions and omits alias keys', () => {
      const aliasedTools = [
        searchKevTool,
        searchIcsAdvisoriesTool,
        checkCveStatusTool,
        getSsvcTool,
        getAdvisoryTool,
      ];
      for (const def of aliasedTools) {
        expect(def.inputAliases).toBeDefined();
        const withoutAliases = tool(def.name, {
          description: def.description,
          input: def.input,
          output: def.output,
          handler: def.handler,
        });
        const actualJson = emittedInputSchemaJson(def);
        const unaliasedJson = emittedInputSchemaJson(withoutAliases);
        expect(actualJson).toBe(unaliasedJson);

        const parsed = JSON.parse(actualJson) as { properties?: Record<string, unknown> };
        const advertisedKeys = new Set(Object.keys(parsed.properties ?? {}));
        for (const alias of Object.keys(def.inputAliases ?? {})) {
          expect(advertisedKeys.has(alias)).toBe(false);
        }
      }
    });

    it('passes validateDefinitions with zero input-alias-conflict and zero total diagnostics', () => {
      const report = validateDefinitions({ tools: allToolDefinitions });
      expect(report.errors.filter((d) => d.rule === 'input-alias-conflict')).toEqual([]);
      expect(report.errors).toEqual([]);
      expect(report.warnings).toEqual([]);
    });
  });
});
