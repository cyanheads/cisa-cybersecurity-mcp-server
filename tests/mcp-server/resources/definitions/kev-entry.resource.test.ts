/**
 * @fileoverview Tests for the `cisa://kev/{cveId}` resource — found/not-found
 * handling, `list()` before and after the catalog loads, and prefix
 * completion.
 * @module tests/mcp-server/resources/definitions/kev-entry.resource.test
 */

import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { createMockContext as baseContext, createFetchMock } from '@cyanheads/mcp-ts-core/testing';
import { createWorkerHandler } from '@cyanheads/mcp-ts-core/worker';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { kevEntryResource } from '@/mcp-server/resources/definitions/kev-entry.resource.js';
import {
  getKevCatalog,
  initKevCatalog,
  KEV_FEED_URL,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import { resetKevHistory } from '@/services/kev-catalog/kev-history-service.js';
import { buildKevFeedBody } from '../../../fixtures/kev-feed.js';

/* `resource()`'s ResourceDefinition types `params` as optional (the generic
 * interface field), even though these definitions always supply one; and
 * `list()`'s declared signature takes a `ListExtra` the implementation
 * ignores. Both are compile-time-only frictions, not runtime behavior. */
const kevParams = kevEntryResource.params as NonNullable<typeof kevEntryResource.params>;
const listExtra = {} as Parameters<NonNullable<typeof kevEntryResource.list>>[0];
const createMockContext = (uri?: URL) =>
  baseContext({ ...(uri ? { uri } : {}), errors: kevEntryResource.errors });

/** Exercise recovery after the resource factory has decorated the JSON-RPC error. */
async function readKevResource(cveId: string): Promise<unknown> {
  const handler = createWorkerHandler({
    name: 'kev-resource-test',
    resources: [kevEntryResource],
    decodeResourceParams: true,
  });
  const uri = `cisa://kev/${cveId}`;
  const protocol = '2026-07-28';
  const request = new Request('http://localhost/mcp', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': protocol,
      'Mcp-Method': 'resources/read',
      'Mcp-Name': uri,
    },
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'resources/read',
      params: {
        uri,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': protocol,
          'io.modelcontextprotocol/clientCapabilities': {},
        },
      },
    }),
  });
  const response = await handler.fetch(request, { MCP_AUTH_MODE: 'none' }, {});
  expect(response.status).toBe(200);
  return response.json();
}

async function loadCatalog(extraRecords: unknown[] = []) {
  const http = createFetchMock([
    {
      match: KEV_FEED_URL,
      respond: new Response(buildKevFeedBody(extraRecords), {
        headers: { 'content-type': 'application/json' },
      }),
    },
  ]);
  http.install();
  try {
    await getKevCatalog().snapshot(createMockContext());
  } finally {
    http.restore();
  }
}

describe('cisa://kev/{cveId} resource', () => {
  beforeEach(() => {
    resetKevCatalog();
    initKevCatalog({
      refreshCron: '*/30 * * * *',
      timeoutMs: 5000,
      now: () => new Date('2026-09-10T00:00:00Z'),
    });
  });

  afterEach(() => {
    resetKevCatalog();
    resetKevHistory();
  });

  it('returns a KEV record, the same shape cisa_check_cve_status returns', async () => {
    await loadCatalog();
    const ctx = createMockContext(new URL('cisa://kev/CVE-2026-00001'));
    const params = kevParams.parse({ cveId: 'CVE-2026-00001' });
    const result = await kevEntryResource.handler(params, ctx);
    expect(result.inKev).toBe(true);
    expect(result.vendorProject).toBe('Acme Corp');
    expect(kevEntryResource.output?.parse(result)).toMatchObject({
      kevFreshness: { stale: false },
      kevHistory: { start: '2025-01-27', stale: false },
    });
  });

  it('normalizes case and whitespace before lookup', async () => {
    await loadCatalog();
    const ctx = createMockContext();
    const params = kevParams.parse({ cveId: ' cve-2026-00001 ' });
    const result = await kevEntryResource.handler(params, ctx);
    expect(result.inKev).toBe(true);
  });

  it('decodes a space separator exactly once through resources/read', async () => {
    await loadCatalog();
    expect(await readKevResource('CVE%202026%2000001')).toMatchObject({
      result: { contents: [{ text: expect.stringContaining('CVE-2026-00001') }] },
    });
    expect(await readKevResource('CVE%25202026%2000001')).toMatchObject({
      error: { message: expect.stringContaining('CVE-2021-44228') },
    });
  });

  it('delivers the absence reason, recovery and stale snapshot context through resources/read', async () => {
    await loadCatalog();
    const absent = 'CVE-2099-00000';
    const expected = {
      code: JsonRpcErrorCode.NotFound,
      message: expect.stringContaining('Absence is not a statement about severity'),
      data: {
        cveId: absent,
        reason: 'kev_entry_not_found',
        retryable: false,
        recovery: { hint: expect.stringContaining('cisa_check_cve_status') },
      },
    };
    expect(await readKevResource(absent)).toMatchObject({ error: expected });
    const http = createFetchMock([
      { match: KEV_FEED_URL, respond: new Response(null, { status: 403 }) },
    ]);
    http.install();
    try {
      await getKevCatalog().refresh();
      expect(await readKevResource(absent)).toMatchObject({
        error: {
          ...expected,
          message: expect.stringContaining('This snapshot cannot confirm current absence'),
          data: { ...expected.data, kevFreshness: { stale: true } },
        },
      });
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('delivers catalog_unavailable and recovery through resources/read on a cold failure', async () => {
    const http = createFetchMock([
      { match: KEV_FEED_URL, respond: new Response(null, { status: 403 }) },
    ]);
    http.install();
    try {
      expect(await readKevResource('CVE-2026-00001')).toMatchObject({
        error: {
          code: JsonRpcErrorCode.ServiceUnavailable,
          data: {
            reason: 'catalog_unavailable',
            retryable: true,
            recovery: { hint: expect.stringContaining('cisa_list_reference') },
          },
        },
      });
      expect(http.calls).toHaveLength(1);
    } finally {
      http.restore();
    }
  });

  it('rejects an invalid CVE identifier at the parameter boundary', () => {
    expect(kevParams.safeParse({ cveId: 'bad-id' }).success).toBe(false);
  });

  it('list() returns an empty array before any snapshot has loaded', () => {
    const listing = kevEntryResource.list?.(listExtra) as { resources: unknown[] };
    expect(listing.resources).toEqual([]);
  });

  it('list() returns the most recently added entries, newest first', async () => {
    await loadCatalog();
    const listing = kevEntryResource.list?.(listExtra) as {
      resources: Array<{ uri: string; name: string; title?: string; mimeType: string }>;
    };
    expect(listing.resources.length).toBeGreaterThan(0);
    expect(listing.resources[0]?.uri).toBe(
      'cisa://kev/CVE-2026-00002',
    ); /* dateAdded 2026-09-05, newest of the batch */
    expect(listing.resources[0]?.mimeType).toBe('application/json');
    expect(listing.resources[0]?.name).toBe('CVE-2026-00002 — Acme Gadget Privilege Escalation');
    expect(listing.resources.every((entry) => !Object.hasOwn(entry, 'title'))).toBe(true);
    expect(kevEntryResource.title).toBe('KEV catalog entry');
  });

  it('complete() matches CVE IDs by prefix, capped, before any snapshot has loaded returns []', () => {
    const matches = kevEntryResource.complete?.cveId?.('CVE-2026') as string[] | undefined;
    expect(matches).toEqual([]);
  });

  it('complete() matches CVE IDs by prefix once loaded', async () => {
    await loadCatalog();
    const matches = kevEntryResource.complete?.cveId?.('CVE-2026') as string[] | undefined;
    expect(matches).toBeDefined();
    expect(matches?.every((id) => id.startsWith('CVE-2026'))).toBe(true);
    expect(matches).toContain('CVE-2026-00001');
  });

  it('returns a removed KEV entry with removedOn, lastDueDate, revisions, and kevHistory instead of kev_entry_not_found', async () => {
    await loadCatalog();
    const response = (await readKevResource('CVE-2025-6264')) as {
      result?: { contents?: Array<{ text?: string }> };
      error?: unknown;
    };
    expect(response.error).toBeUndefined();
    const payload = JSON.parse(response.result?.contents?.[0]?.text ?? '{}') as Record<
      string,
      unknown
    >;
    expect(payload).toMatchObject({
      cveId: 'CVE-2025-6264',
      inKev: false,
      removedOn: '2025-10-22',
      lastDueDate: '2025-11-04',
      kevFreshness: { stale: false },
      kevHistory: {
        start: '2025-01-27',
        through: expect.stringMatching(/^\d{4}-\d{2}-\d{2}$/),
        stale: false,
      },
    });
    expect(payload.revisions).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          changedOn: '2025-10-14',
          field: 'knownRansomwareCampaignUse',
          from: 'Unknown',
          to: 'Known',
        }),
      ]),
    );
  });

  it('returns revisions on a re-added in-KEV entry without removedOn', async () => {
    await loadCatalog([
      {
        cveID: 'CVE-2026-1281',
        vendorProject: 'Ivanti',
        product: 'Endpoint Manager Mobile',
        vulnerabilityName: 'Ivanti EPMM Code Injection Vulnerability',
        dateAdded: '2026-01-29',
        shortDescription: 'Ivanti EPMM contains a code injection vulnerability.',
        requiredAction: 'Apply updates.',
        dueDate: '2026-02-01',
        knownRansomwareCampaignUse: 'Unknown',
        forensicTriage: 'No',
        notes: 'https://nvd.nist.gov/vuln/detail/CVE-2026-1281',
        cwes: ['CWE-94'],
      },
    ]);
    const result = await kevEntryResource.handler(
      kevParams.parse({ cveId: 'CVE-2026-1281' }),
      createMockContext(new URL('cisa://kev/CVE-2026-1281')),
    );
    expect(result.inKev).toBe(true);
    expect(result.removedOn).toBeUndefined();
    expect(result.revisions).toEqual([
      expect.objectContaining({ field: 'catalogMembership', from: 'listed', to: 'removed' }),
      expect.objectContaining({ field: 'catalogMembership', from: 'removed', to: 'listed' }),
    ]);
  });
});
