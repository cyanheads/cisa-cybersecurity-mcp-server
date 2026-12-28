/**
 * @fileoverview Blank optional input contract tests (`#85`) across all six
 * optional-bearing CISA tools — positive parity on `structuredContent` and
 * `content[]` for every optional and defaulted parameter, edge/interaction
 * invariants, negative controls (required fields, whitespace-only strings,
 * nonblank malformed values, blank list members, mixed blank + malformed), and
 * `tools/list` schema invariance across all seven tools.
 * @module tests/mcp-server/blank-inputs.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AnyToolDefinition } from '@cyanheads/mcp-ts-core';
import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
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
import { listReferenceTool } from '@/mcp-server/tools/definitions/list-reference.tool.js';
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
import { buildAdvisoriesFeed, buildRollingFeed } from '../fixtures/rss-feeds.js';
import { buildTarGzResponse } from '../fixtures/tar.js';
import { buildSsvcRecord } from '../fixtures/vulnrichment-records.js';
import { contentText } from '../helpers/format-text.js';

type ContractResult = Awaited<ReturnType<typeof runToolContract>>;

/** Route raw wire arguments (including blank strings on non-string fields) through `runToolContract`. */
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

function emittedInputSchema(def: { input: unknown }): Record<string, unknown> {
  const standard = (
    def.input as {
      '~standard': {
        jsonSchema: { input: (options: { target: string }) => Record<string, unknown> };
      };
    }
  )['~standard'];
  return standard.jsonSchema.input({ target: 'draft-2020-12' });
}

function expectIdenticalResponse(actual: ContractResult, expected: ContractResult): void {
  expect(actual.isError).not.toBe(true);
  expect(expected.isError).not.toBe(true);
  expect(actual.structuredContent).toEqual(expected.structuredContent);
  expect(actual.content).toEqual(expected.content);
}

function expectErrorReason(
  result: ContractResult,
  reason: string,
  code?: number,
): ErrorEnvelope['error'] {
  expect(result.isError).toBe(true);
  const { error } = result.structuredContent as ErrorEnvelope;
  expect(error).toMatchObject({
    ...(code !== undefined ? { code } : {}),
    data: { reason },
  });
  return error;
}

const KEV_OPTIONAL_KEYS = [
  'vendorProject',
  'product',
  'nameContains',
  'cwe',
  'cveIdPrefix',
  'dateAddedFrom',
  'dateAddedTo',
  'dueBefore',
  'dueAfter',
  'changedFrom',
  'changedTo',
  'directive',
  'sortBy',
  'order',
  'detail',
  'overdue',
  'ransomware',
  'forensicTriage',
  'limit',
  'cursor',
] as const;

const ICS_OPTIONAL_KEYS = [
  'q',
  'vendor',
  'product',
  'cve',
  'cves',
  'cwe',
  'publishedFrom',
  'publishedTo',
  'revisedFrom',
  'revisedTo',
  'sector',
  'series',
  'severity',
  'publisher',
  'inKev',
  'cvssMin',
  'cvssMax',
  'sortBy',
  'order',
  'limit',
  'cursor',
] as const;

const ADVISORY_OPTIONAL_KEYS = [
  'productQuery',
  'sections',
  'cves',
  'productIds',
  'vulnerabilityDetail',
] as const;

const ALERTS_OPTIONAL_KEYS = ['feed', 'since', 'guid', 'detail', 'limit', 'cursor'] as const;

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

describe('blank optional inputs (#85)', () => {
  let mirrorDir: string;
  let http: ReturnType<typeof createFetchMock>;

  beforeAll(async () => {
    resetKevCatalog();
    resetKevHistory();
    resetCsafMirror();
    resetVulnrichment();
    resetCisaFeeds();

    mirrorDir = mkdtempSync(join(tmpdir(), 'cisa-blank-inputs-'));
    initKevCatalog({
      refreshCron: 'off',
      timeoutMs: 5000,
      now: () => new Date('2026-09-10T00:00:00Z'),
    });
    initCsafMirror({ mirrorPath: join(mirrorDir, 'csaf.sqlite3'), timeoutMs: 5000 });
    initVulnrichment({ cacheTtlSeconds: 900, timeoutMs: 5000 });
    initCisaFeeds({ cacheTtlSeconds: 900, timeoutMs: 5000 });

    const ssvcUrl = cveToVulnrichmentUrl('CVE-2026-12345') as string;
    http = createFetchMock([
      {
        match: KEV_FEED_URL,
        respond: new Response(buildKevFeedBody([{ ...KEV_RECORDS[0], cveID: 'CVE-2026-12345' }]), {
          headers: { 'content-type': 'application/json' },
        }),
      },
      {
        match: CSAF_ARCHIVE_URL,
        respond: () => buildTarGzResponse(MIRROR_ENTRIES),
      },
      {
        match: ssvcUrl,
        respond: Response.json(buildSsvcRecord()),
      },
      {
        match: FEED_URLS.advisories,
        respond: new Response(buildAdvisoriesFeed()),
      },
      {
        match: FEED_URLS.alerts,
        respond: new Response(buildRollingFeed()),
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

  describe('positive parity across every optional and defaulted input', () => {
    it('covers every optional/defaulted parameter declared on all six tools', () => {
      expect([...KEV_OPTIONAL_KEYS].sort()).toEqual(Object.keys(searchKevTool.input.shape).sort());
      expect([...ICS_OPTIONAL_KEYS].sort()).toEqual(
        Object.keys(searchIcsAdvisoriesTool.input.shape).sort(),
      );
      expect([...ADVISORY_OPTIONAL_KEYS, 'advisoryId'].sort()).toEqual(
        Object.keys(getAdvisoryTool.input.shape).sort(),
      );
      expect([...ALERTS_OPTIONAL_KEYS].sort()).toEqual(
        Object.keys(getAlertsTool.input.shape).sort(),
      );
      expect(Object.keys(getSsvcTool.input.shape).sort()).toEqual(['assetExposure', 'cveIds']);
      expect(Object.keys(checkCveStatusTool.input.shape).sort()).toEqual(['cveIds', 'detail']);
    });

    it('cisa_search_kev treats "" as unset on each optional/defaulted input and in combinations', async () => {
      const baseline = await runToolContract(searchKevTool, {});
      expect((baseline.structuredContent as { results: unknown[] }).results.length).toBeGreaterThan(
        0,
      );

      for (const key of KEV_OPTIONAL_KEYS) {
        const result = await runToolContract(searchKevTool, { [key]: '' });
        expectIdenticalResponse(result, baseline);
      }

      const allBlank = Object.fromEntries(KEV_OPTIONAL_KEYS.map((key) => [key, '']));
      expectIdenticalResponse(await runToolContract(searchKevTool, allBlank), baseline);

      const [filteredWithBlanks, filteredBaseline] = await Promise.all([
        callTool(searchKevTool, {
          vendorProject: 'Acme',
          product: '',
          cwe: '',
          dateAddedFrom: '',
          changedFrom: '',
          changedTo: '',
          overdue: '',
          limit: '',
          cursor: '',
        }),
        callTool(searchKevTool, { vendorProject: 'Acme' }),
      ]);
      expectIdenticalResponse(filteredWithBlanks, filteredBaseline);
    });

    it('cisa_search_ics_advisories treats "" as unset on each optional/defaulted input and in combinations', async () => {
      const baseline = await runToolContract(searchIcsAdvisoriesTool, {});
      expect((baseline.structuredContent as { results: unknown[] }).results.length).toBeGreaterThan(
        0,
      );

      for (const key of ICS_OPTIONAL_KEYS) {
        const result = await runToolContract(searchIcsAdvisoriesTool, { [key]: '' });
        expectIdenticalResponse(result, baseline);
      }

      const allBlank = Object.fromEntries(ICS_OPTIONAL_KEYS.map((key) => [key, '']));
      expectIdenticalResponse(await runToolContract(searchIcsAdvisoriesTool, allBlank), baseline);

      const [filteredWithBlanks, filteredBaseline] = await Promise.all([
        callTool(searchIcsAdvisoriesTool, {
          vendor: 'Acme',
          q: '',
          sector: '',
          publishedFrom: '',
          cves: '',
          inKev: '',
          cvssMin: '',
          limit: '',
          cursor: '',
        }),
        callTool(searchIcsAdvisoriesTool, { vendor: 'Acme' }),
      ]);
      expectIdenticalResponse(filteredWithBlanks, filteredBaseline);
    });

    it('cisa_get_advisory treats "" as unset on each optional/defaulted input and in combinations', async () => {
      const baseline = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-260-07' });
      expect((baseline.structuredContent as { found: boolean }).found).toBe(true);

      for (const key of ADVISORY_OPTIONAL_KEYS) {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          [key]: '',
        });
        expectIdenticalResponse(result, baseline);
      }

      const allBlank = {
        advisoryId: 'ICSA-26-260-07',
        ...Object.fromEntries(ADVISORY_OPTIONAL_KEYS.map((key) => [key, ''])),
      };
      expectIdenticalResponse(await runToolContract(getAdvisoryTool, allBlank), baseline);

      const [scopedWithBlanks, scopedBaseline] = await Promise.all([
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          sections: ['vulnerabilities'],
          productQuery: '',
          productIds: '',
          cves: '',
          vulnerabilityDetail: '',
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          sections: ['vulnerabilities'],
        }),
      ]);
      expectIdenticalResponse(scopedWithBlanks, scopedBaseline);
    });

    it('cisa_get_alerts treats "" as unset on each optional/defaulted input and in combinations', async () => {
      const baseline = await runToolContract(getAlertsTool, {});
      expect((baseline.structuredContent as { items: unknown[] }).items.length).toBeGreaterThan(0);

      for (const key of ALERTS_OPTIONAL_KEYS) {
        const result = await runToolContract(getAlertsTool, { [key]: '' });
        expectIdenticalResponse(result, baseline);
      }

      const allBlank = Object.fromEntries(ALERTS_OPTIONAL_KEYS.map((key) => [key, '']));
      expectIdenticalResponse(await runToolContract(getAlertsTool, allBlank), baseline);

      const alertsBaseline = await callTool(getAlertsTool, { feed: 'alerts', limit: 2 });
      const alertsWithBlanks = await callTool(getAlertsTool, {
        feed: 'alerts',
        since: '',
        guid: '',
        detail: '',
        cursor: '',
        limit: 2,
      });
      expectIdenticalResponse(alertsWithBlanks, alertsBaseline);
    });

    it('cisa_get_ssvc treats assetExposure: "" as omitted (default "unknown")', async () => {
      const [blank, omitted] = await Promise.all([
        callTool(getSsvcTool, { cveIds: ['CVE-2026-12345'], assetExposure: '' }),
        callTool(getSsvcTool, { cveIds: ['CVE-2026-12345'] }),
      ]);
      expectIdenticalResponse(blank, omitted);
      expect(blank.structuredContent).toMatchObject({
        echo: { assetExposure: 'unknown' },
        foundCount: 1,
      });
    });

    it('cisa_check_cve_status treats detail: "" as omitted (default "full")', async () => {
      const [blank, omitted] = await Promise.all([
        callTool(checkCveStatusTool, { cveIds: ['CVE-2026-00001'], detail: '' }),
        callTool(checkCveStatusTool, { cveIds: ['CVE-2026-00001'] }),
      ]);
      expectIdenticalResponse(blank, omitted);
      expect(blank.structuredContent).toMatchObject({
        foundCount: 1,
        results: [{ cveId: 'CVE-2026-00001', requiredAction: expect.any(String) }],
      });
    });
  });

  describe('handler edge and interaction invariants', () => {
    it('keeps sortBy: "relevance" with q: "" failing relevance_sort_without_query', async () => {
      const [withBlankQ, withoutQ] = await Promise.all([
        callTool(searchIcsAdvisoriesTool, { sortBy: 'relevance', q: '' }),
        callTool(searchIcsAdvisoriesTool, { sortBy: 'relevance' }),
      ]);
      expectErrorReason(
        withBlankQ,
        'relevance_sort_without_query',
        JsonRpcErrorCode.ValidationError,
      );
      expectErrorReason(withoutQ, 'relevance_sort_without_query', JsonRpcErrorCode.ValidationError);
    });

    it('keeps vulnerabilityDetail: "" as omitted "full" even when sections omits vulnerabilities', async () => {
      const [blankFull, omittedFull] = await Promise.all([
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          vulnerabilityDetail: '',
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
        }),
      ]);
      expectIdenticalResponse(blankFull, omittedFull);
      expect(blankFull.structuredContent).toMatchObject({
        vulnerabilities: [{ cve: 'CVE-2026-12345', scores: expect.any(Array) }],
      });

      const [blankDetail, omittedDetail] = await Promise.all([
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          sections: ['advisory'],
          vulnerabilityDetail: '',
        }),
        callTool(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          sections: ['advisory'],
        }),
      ]);
      expectIdenticalResponse(blankDetail, omittedDetail);

      const summaryDetail = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['advisory'],
        vulnerabilityDetail: 'summary',
      });
      expectErrorReason(
        summaryDetail,
        'vulnerability_detail_needs_vulnerabilities_section',
        JsonRpcErrorCode.ValidationError,
      );
    });

    it('does not trip conflicting_filters on cisa_get_alerts when the opposing key is ""', async () => {
      const [blankGuid, omittedGuid] = await Promise.all([
        runToolContract(getAlertsTool, {
          feed: 'advisories',
          guid: '',
          since: '2026-09-18',
        }),
        runToolContract(getAlertsTool, {
          feed: 'advisories',
          since: '2026-09-18',
        }),
      ]);
      expectIdenticalResponse(blankGuid, omittedGuid);

      const [blankSinceAndCursor, guidOnly] = await Promise.all([
        runToolContract(getAlertsTool, {
          feed: 'advisories',
          guid: '/node/25513',
          since: '',
          cursor: '',
        }),
        runToolContract(getAlertsTool, {
          feed: 'advisories',
          guid: '/node/25513',
        }),
      ]);
      expectIdenticalResponse(blankSinceAndCursor, guidOnly);

      const realConflict = await runToolContract(getAlertsTool, {
        feed: 'advisories',
        guid: '/node/25513',
        since: '2026-09-18',
      });
      expectErrorReason(realConflict, 'conflicting_filters', JsonRpcErrorCode.ValidationError);
    });

    it('does not treat changedFrom: "" / changedTo: "" as a changed-window filter on cisa_search_kev', async () => {
      const [blankWindow, omittedWindow, activeWindow] = await Promise.all([
        runToolContract(searchKevTool, { changedFrom: '', changedTo: '' }),
        runToolContract(searchKevTool, {}),
        runToolContract(searchKevTool, { changedFrom: '2025-01-27' }),
      ]);
      expectIdenticalResponse(blankWindow, omittedWindow);
      expect(blankWindow.structuredContent).not.toHaveProperty('removed');
      expect(contentText(blankWindow)).not.toContain('Removed in window');
      expect(activeWindow.structuredContent).toHaveProperty('removed');
    });
  });

  describe('negative controls', () => {
    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>]>([
      ['cisa_list_reference.topic', listReferenceTool, { topic: '' }],
      ['cisa_check_cve_status.cveIds', checkCveStatusTool, { cveIds: '' }],
      ['cisa_get_ssvc.cveIds', getSsvcTool, { cveIds: '' }],
      ['cisa_get_advisory.advisoryId', getAdvisoryTool, { advisoryId: '' }],
    ])(
      'still rejects "" on required field %s with invalid_arguments',
      async (_label, def, args) => {
        const result = await runToolContract(def, args);
        expectErrorReason(result, 'invalid_arguments', JsonRpcErrorCode.InvalidParams);
      },
    );

    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>, string, number]>(
      [
        [
          'search_kev nameContains whitespace',
          searchKevTool,
          { nameContains: '   ' },
          'empty_search_text',
          JsonRpcErrorCode.ValidationError,
        ],
        [
          'search_kev cursor whitespace',
          searchKevTool,
          { cursor: '   ' },
          'invalid_cursor',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_kev vendorProject whitespace',
          searchKevTool,
          { vendorProject: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_kev dateAddedFrom whitespace',
          searchKevTool,
          { dateAddedFrom: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_kev directive whitespace',
          searchKevTool,
          { directive: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_kev detail whitespace',
          searchKevTool,
          { detail: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_kev overdue whitespace',
          searchKevTool,
          { overdue: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_kev limit whitespace',
          searchKevTool,
          { limit: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_ics q whitespace',
          searchIcsAdvisoriesTool,
          { q: '   ' },
          'empty_search_text',
          JsonRpcErrorCode.ValidationError,
        ],
        [
          'search_ics cursor whitespace',
          searchIcsAdvisoriesTool,
          { cursor: '   ' },
          'invalid_cursor',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_ics sector whitespace',
          searchIcsAdvisoriesTool,
          { sector: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_ics publishedFrom whitespace',
          searchIcsAdvisoriesTool,
          { publishedFrom: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'search_ics cves whitespace',
          searchIcsAdvisoriesTool,
          { cves: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'get_advisory productQuery whitespace',
          getAdvisoryTool,
          { advisoryId: 'ICSA-26-260-07', productQuery: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'get_advisory vulnerabilityDetail whitespace',
          getAdvisoryTool,
          { advisoryId: 'ICSA-26-260-07', vulnerabilityDetail: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'get_alerts cursor whitespace',
          getAlertsTool,
          { cursor: '   ' },
          'invalid_cursor',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'get_alerts guid + cursor whitespace',
          getAlertsTool,
          { guid: '/node/25513', cursor: '   ' },
          'conflicting_filters',
          JsonRpcErrorCode.ValidationError,
        ],
        [
          'get_alerts since whitespace',
          getAlertsTool,
          { since: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'get_alerts guid whitespace',
          getAlertsTool,
          { guid: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'get_ssvc assetExposure whitespace',
          getSsvcTool,
          { cveIds: ['CVE-2026-12345'], assetExposure: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
        [
          'check_cve_status detail whitespace',
          checkCveStatusTool,
          { cveIds: ['CVE-2026-00001'], detail: '   ' },
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        ],
      ],
    )(
      'still rejects whitespace-only value (%s) with %s',
      async (_label, def, args, expectedReason, expectedCode) => {
        const result = await runToolContract(def, args);
        expectErrorReason(result, expectedReason, expectedCode);
      },
    );

    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>]>([
      ['search_kev malformed cwe', searchKevTool, { cwe: 'CWE-abc' }],
      ['search_kev nonexistent calendar date', searchKevTool, { dateAddedFrom: '2026-02-30' }],
      ['search_kev invalid enum', searchKevTool, { detail: 'invalid' }],
      ['search_kev 1-char vendorProject', searchKevTool, { vendorProject: 'a' }],
      ['search_ics nonexistent date', searchIcsAdvisoriesTool, { publishedFrom: '2026-02-30' }],
      ['search_ics invalid severity', searchIcsAdvisoriesTool, { severity: 'invalid' }],
      ['search_ics 1-char q', searchIcsAdvisoriesTool, { q: 'a' }],
      [
        'get_advisory 1-char productQuery',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', productQuery: 'a' },
      ],
      ['get_alerts nonexistent since date', getAlertsTool, { since: '2026-02-30' }],
      [
        'get_ssvc invalid assetExposure',
        getSsvcTool,
        { cveIds: ['CVE-2026-12345'], assetExposure: 'invalid' },
      ],
      [
        'check_cve_status invalid detail',
        checkCveStatusTool,
        { cveIds: ['CVE-2026-00001'], detail: 'invalid' },
      ],
    ])('still rejects nonblank malformed value (%s)', async (_label, def, args) => {
      const result = await runToolContract(def, args);
      expectErrorReason(result, 'invalid_arguments', JsonRpcErrorCode.InvalidParams);
    });

    it.each<[string, (typeof allToolDefinitions)[number], Record<string, unknown>]>([
      ['check_cve_status cveIds: [""]', checkCveStatusTool, { cveIds: [''] }],
      ['get_ssvc cveIds: [""]', getSsvcTool, { cveIds: [''] }],
      ['search_ics cves: [""]', searchIcsAdvisoriesTool, { cves: [''] }],
      ['get_advisory cves: [""]', getAdvisoryTool, { advisoryId: 'ICSA-26-260-07', cves: [''] }],
      [
        'get_advisory sections: [""]',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', sections: [''] },
      ],
      [
        'get_advisory productIds: [""]',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', productIds: [''] },
      ],
    ])('still rejects blank list member (%s)', async (_label, def, args) => {
      const result = await runToolContract(def, args);
      expectErrorReason(result, 'invalid_arguments', JsonRpcErrorCode.InvalidParams);
    });

    it.each<
      [string, (typeof allToolDefinitions)[number], Record<string, unknown>, string, string[]]
    >([
      [
        'search_kev blank vendorProject + malformed cwe',
        searchKevTool,
        { vendorProject: '', cwe: 'CWE-abc' },
        'cwe',
        ['vendorProject'],
      ],
      [
        'search_ics blank q/sector + malformed publishedFrom',
        searchIcsAdvisoriesTool,
        { q: '', sector: '', publishedFrom: '2026-02-30' },
        'publishedFrom',
        ['q:', 'sector:'],
      ],
      [
        'get_advisory blank productQuery + invalid vulnerabilityDetail',
        getAdvisoryTool,
        { advisoryId: 'ICSA-26-260-07', productQuery: '', vulnerabilityDetail: 'invalid' },
        'vulnerabilityDetail',
        ['productQuery'],
      ],
      [
        'get_alerts blank feed + malformed since',
        getAlertsTool,
        { feed: '', since: '2026-02-30' },
        'since',
        ['feed:'],
      ],
    ])(
      'reports only the malformed field on mixed blank + malformed call (%s)',
      async (_label, def, args, badField, omittedFields) => {
        const result = await runToolContract(def, args);
        const error = expectErrorReason(
          result,
          'invalid_arguments',
          JsonRpcErrorCode.InvalidParams,
        );
        const msg = error?.message ?? '';
        const text = contentText(result);
        expect(msg).toContain(badField);
        expect(text).toContain(badField);
        for (const cleanField of omittedFields) {
          expect(msg).not.toContain(cleanField);
          expect(text).not.toContain(cleanField);
        }
      },
    );
  });

  describe('tools/list inputSchema invariance across all seven tools', () => {
    it('keeps all seven tools readOnlyHint: true with no "" unions or per-field wrappers', () => {
      const hasBlankUnion = (node: unknown): boolean => {
        if (node === null || typeof node !== 'object') return false;
        if (Array.isArray(node)) return node.some(hasBlankUnion);
        const obj = node as Record<string, unknown>;
        if (obj.const === '') return true;
        if (Array.isArray(obj.enum) && obj.enum.includes('')) return true;
        if (Array.isArray(obj.anyOf) && obj.anyOf.some((branch) => hasBlankUnion(branch)))
          return true;
        if (Array.isArray(obj.oneOf) && obj.oneOf.some((branch) => hasBlankUnion(branch)))
          return true;
        return Object.values(obj).some(hasBlankUnion);
      };

      expect(allToolDefinitions).toHaveLength(7);
      for (const def of allToolDefinitions) {
        expect(def.annotations?.readOnlyHint).toBe(true);
        const schema = emittedInputSchema(def);
        expect(hasBlankUnion(schema)).toBe(false);
      }

      const kevProps = emittedInputSchema(searchKevTool).properties as Record<
        string,
        Record<string, unknown>
      >;
      expect(kevProps.vendorProject).toMatchObject({ type: 'string', minLength: 2 });
      expect(kevProps.dateAddedFrom).toMatchObject({ type: 'string', format: 'date' });
      expect(kevProps.detail).toMatchObject({ enum: ['full', 'summary'], default: 'full' });
      expect(kevProps.overdue).toMatchObject({ type: 'boolean' });
      expect(kevProps.limit).toMatchObject({ type: 'integer', minimum: 1, default: 25 });
    });
  });
});
