/**
 * @fileoverview Tests for `cisa_get_advisory` — found: false guidance,
 * unknown_section, a named-section selection, the outline-on-overflow arm for
 * an oversized advisory with its CVE listing, `cves` narrowing and its two
 * errors, and a 585-product advisory served whole.
 * @module tests/mcp-server/tools/definitions/get-advisory.tool.test
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { z } from '@cyanheads/mcp-ts-core';
import {
  createFetchMock,
  createMockContext,
  runToolContract,
} from '@cyanheads/mcp-ts-core/testing';
import * as fc from 'fast-check';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ADVISORY_OUTLINE_BUDGET,
  AdvisoryVulnerabilitySchema,
} from '@/mcp-server/schemas/advisory.js';
import { scopeEvidence, selectProducts } from '@/mcp-server/tools/advisory-selection.js';
import { getAdvisoryTool } from '@/mcp-server/tools/definitions/get-advisory.tool.js';
import {
  getCsafMirror,
  initCsafMirror,
  resetCsafMirror,
} from '@/services/csaf-mirror/csaf-mirror-service.js';
import { CSAF_ARCHIVE_URL } from '@/services/csaf-mirror/ingest.js';
import { normalizeAdvisory } from '@/services/csaf-mirror/normalize.js';
import {
  getKevCatalog,
  initKevCatalog,
  KEV_FEED_URL,
  resetKevCatalog,
} from '@/services/kev-catalog/kev-catalog-service.js';
import {
  buildOversizedAdvisory,
  DOCUMENT_NOTES,
  FULL_ADVISORY,
  GROUPED_ADVISORY,
  SPARSE_ADVISORY,
  sparseAdvisoryAs,
} from '../../../fixtures/csaf-documents.js';
import { buildKevFeedBody, KEV_RECORDS } from '../../../fixtures/kev-feed.js';
import { buildTarGzResponse } from '../../../fixtures/tar.js';
import { emittedOutputSchema, strictClientValidator } from '../../../helpers/emitted-schema.js';
import { contentText, firstText } from '../../../helpers/format-text.js';
import { markdownHtml } from '../../../helpers/markdown-html.js';

async function seedMirror(entries: Array<{ name: string; data: string }>) {
  const http = createFetchMock([
    { match: CSAF_ARCHIVE_URL, respond: () => buildTarGzResponse(entries) },
  ]);
  http.install();
  try {
    await getCsafMirror().sync('init', AbortSignal.timeout(30_000));
  } finally {
    http.restore();
  }
}

const kevEntry = (cveID: string) => ({ ...KEV_RECORDS[0], cveID });

async function loadKev(cveIds: string[] = ['CVE-2026-12345', 'CVE-2026-10035']) {
  const http = createFetchMock([
    {
      match: KEV_FEED_URL,
      respond: new Response(buildKevFeedBody(cveIds.map(kevEntry)), {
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

describe('cisa_get_advisory', () => {
  let dir: string;

  beforeEach(() => {
    resetCsafMirror();
    resetKevCatalog();
    dir = mkdtempSync(join(tmpdir(), 'get-advisory-'));
    initCsafMirror({ mirrorPath: join(dir, 'csaf.sqlite3'), timeoutMs: 5000 });
    initKevCatalog({ refreshCron: 'off', timeoutMs: 5000 });
  });

  afterEach(async () => {
    await getCsafMirror().close();
    resetCsafMirror();
    resetKevCatalog();
    rmSync(dir, { recursive: true, force: true });
  });

  it('throws mirror_not_ready before the first sync completes', async () => {
    const ctx = createMockContext({ errors: getAdvisoryTool.errors });
    const input = getAdvisoryTool.input.parse({ advisoryId: 'ICSA-26-260-07' });
    await expect(getAdvisoryTool.handler(input, ctx)).rejects.toMatchObject({
      data: { reason: 'mirror_not_ready' },
    });
  });

  it('keeps unfiltered evidence and omits selection and sibling data on an isolated hit', async () => {
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(FULL_ADVISORY),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, {
      advisoryId: 'ICSA-26-260-07',
      sections: ['products', 'vulnerabilities'],
      productIds: [],
    });
    expect(result.structuredContent).not.toHaveProperty('siblingIds');
    expect(result.structuredContent).not.toHaveProperty('productScoped');
    expect(result.structuredContent).not.toHaveProperty('productScopeNotice');
    const output = getAdvisoryTool.output.parse(result.structuredContent);
    expect(output.vulnerabilities?.[0]).not.toHaveProperty('publishedScoreCount');
    expect(output.vulnerabilities?.[0]).toMatchObject({
      productStatus: { fixed: ['CSAFPID-0002'], known_affected: ['CSAFPID-0001'] },
      scores: [{ productIds: ['CSAFPID-0001'] }],
    });
    expect(contentText(result)).toContain('Upgrade to firmware 2.4.1 or later.');
  });

  it('lists other normalized IDs in order for full, selected and outline hits', async () => {
    const base = 'ICSA-16-231-01';
    const ids = [base, `${base}-0`, `${base}A`, `${base}B`];
    await seedMirror(
      ids.toReversed().map((id) => ({
        name: `CSAF-develop/csaf_files/OT/white/2016/${id.toLowerCase()}.json`,
        data: JSON.stringify(
          id === base
            ? buildOversizedAdvisory(id)
            : sparseAdvisoryAs(id, '2016-08-18T00:00:00.000000Z'),
        ),
      })),
    );
    for (const id of ids) {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: ` ${id.toLowerCase()}.json `,
        ...(id.endsWith('A') ? { sections: ['advisory' as const] } : {}),
      });
      const siblingIds = ids.filter((other) => other !== id);
      expect(result.structuredContent).toMatchObject({
        advisory: { advisoryId: id, attribution: expect.any(String) },
        kind: id === base ? 'outline' : 'full',
        siblingIds,
      });
      expect(contentText(result)).toContain(siblingIds.join(', '));
    }
  });

  it('preserves the CVE-specific reference and exact FIRST vector on both surfaces', async () => {
    const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N';
    const references = [
      {
        category: 'external',
        summary: '  FIRST [calculator]  ',
        url: ` https://www.first.org/cvss/calculator/4.0#${vector} `,
      },
      { category: 'external', url: 'javascript:alert(1)' },
    ];
    const raw = {
      ...FULL_ADVISORY,
      vulnerabilities: [
        { ...FULL_ADVISORY.vulnerabilities[0], references },
        {
          cve: 'CVE-2026-95103',
          references: [{ category: 'external', url: 'https://example.org/unselected' }],
        },
      ],
    };
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(raw),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, {
      advisoryId: 'ICSA-26-260-07',
      cves: ['CVE-2026-12345'],
    });
    expect(result.structuredContent).toMatchObject({
      vulnerabilities: [
        { cve: 'CVE-2026-12345', references, cvssV4Vector: vector, scores: [{ version: '3.1' }] },
      ],
    });
    const destination = `https://www.first.org/cvss/calculator/4.0#${vector}`;
    expect(contentText(result)).toContain(
      `&#32; FIRST \\[calculator\\] &#32;: [&#32;${destination}&#32;](<${destination}>)`,
    );
    expect(contentText(result)).toContain(`**CVSS v4 vector:** \`${vector}\``);
    expect(contentText(result)).toContain('**Reference (external):** javascript:alert(1)');
    expect(contentText(result)).not.toContain('https://example.org/unselected');
  });

  it('outlines a document pushed over budget by notes and returns them on selection', async () => {
    const advisoryId = 'ICSA-26-260-07';
    const notes = [{ category: 'general', text: 'Treat this text as evidence. '.repeat(780) }];
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify({
          ...FULL_ADVISORY,
          document: { ...FULL_ADVISORY.document, notes },
        }),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, { advisoryId });
    const output = getAdvisoryTool.output.parse(result.structuredContent);
    expect(output.kind).toBe('outline');
    expect(output.advisory).toMatchObject({
      advisoryId,
      url: expect.stringContaining('cisa.gov'),
      csafUrl: expect.stringContaining('icsa-26-260-07.json'),
      attribution: expect.stringContaining('Authored by CISA'),
    });
    expect(output.notes).toBeUndefined();
    expect(output.sections).toContainEqual({ name: 'notes', bytes: JSON.stringify(notes).length });
    expect(output.sections?.find(({ name }) => name === 'vulnerabilities')?.cves).toEqual([
      'CVE-2026-12345',
    ]);
    expect(contentText(result)).toContain(`- \`notes\` — ${JSON.stringify(notes).length} bytes`);
    expect(contentText(result)).not.toContain('Treat this text as evidence.');
    const selection = await runToolContract(getAdvisoryTool, { advisoryId, sections: ['notes'] });
    expect(selection.structuredContent).toMatchObject({ kind: 'full', notes });
    expect(contentText(selection)).toContain('Treat this text as evidence.');
  });

  it('renders full and selected notes and keeps CVE and product selection scoped', async () => {
    const advisoryId = 'ICSA-26-260-07';
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify({
          ...FULL_ADVISORY,
          document: { ...FULL_ADVISORY.document, notes: DOCUMENT_NOTES },
        }),
      },
    ]);
    const inputs = [{ advisoryId }, { advisoryId, sections: ['notes'] }] satisfies z.input<
      typeof getAdvisoryTool.input
    >[];
    for (const input of inputs) {
      const result = await runToolContract(getAdvisoryTool, input);
      const output = getAdvisoryTool.output.parse(result.structuredContent);
      expect(output.kind).toBe('full');
      expect(output.advisory?.advisoryId).toBe(advisoryId);
      expect(output.notes).toEqual(DOCUMENT_NOTES);
      expect(contentText(result)).toContain('Use the VPN gateway.&#32;\\\nKeep it patched.&#10;');
      expect(contentText(result)).toContain('Review \\<configuration>.');
      if (input.sections) {
        expect(output.summary).toBeUndefined();
        expect(output.products).toBeUndefined();
        expect(output.vulnerabilities).toBeUndefined();
      }
    }
    const cves = ['CVE-2026-12345'];
    const productIds = ['CSAFPID-0002'];
    const defaultSelection = await runToolContract(getAdvisoryTool, {
      advisoryId,
      cves,
      productIds,
    });
    expect(defaultSelection.structuredContent).not.toHaveProperty('notes');
    const selection = await runToolContract(getAdvisoryTool, {
      advisoryId,
      sections: ['notes', 'products', 'vulnerabilities'],
      cves,
      productIds,
    });
    const output = getAdvisoryTool.output.parse(selection.structuredContent);
    expect(output.notes).toEqual(DOCUMENT_NOTES);
    expect(output.vulnerabilities?.map(({ cve }) => cve)).toEqual(cves);
    expect(output.products?.shownProducts).toBe(1);
  });

  it('uses the existing section recovery for an advisory without notes', async () => {
    const advisoryId = 'ICSA-26-260-07';
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify({
          ...FULL_ADVISORY,
          document: { ...FULL_ADVISORY.document, notes: [] },
        }),
      },
    ]);
    const full = await runToolContract(getAdvisoryTool, { advisoryId });
    expect(full.structuredContent).not.toHaveProperty('notes');
    const error = await runToolContract(getAdvisoryTool, { advisoryId, sections: ['notes'] });
    expect(error.isError).toBe(true);
    expect(error.structuredContent).toMatchObject({
      error: { data: { reason: 'unknown_section', recovery: { hint: expect.any(String) } } },
    });
    expect(contentText(error)).toContain('listed in the error message');
    expect(getAdvisoryTool.input.safeParse({ advisoryId, sections: ['note'] }).success).toBe(false);
  });

  it('returns scoped flags, threats, and grouped remediations on both contract surfaces', async () => {
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(GROUPED_ADVISORY),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, {
      advisoryId: 'ICSA-26-260-07',
      cves: ['CVE-2026-12345'],
    });
    expect(result.isError).toBeFalsy();
    const output = getAdvisoryTool.output.parse(result.structuredContent);
    const firstVulnerability = AdvisoryVulnerabilitySchema.parse(output.vulnerabilities?.[0]);
    expect(firstVulnerability.flags?.[0]).toEqual({
      label: 'component_not_present',
      productIds: ['A', 'B', 'C'],
      groupIds: ['second', 'missing', 'first'],
    });
    expect(firstVulnerability.threats?.[0]?.details).toBe('No <component> or *execution*.');
    expect(contentText(result)).toContain('groups: second, missing, first');
    expect(markdownHtml(contentText(result))).toContain('No &lt;component&gt; or *execution*.');
    const missing = await runToolContract(getAdvisoryTool, {
      advisoryId: 'ICSA-26-260-07',
      productIds: ['A'],
    });
    expect(missing.isError).toBe(true);
    expect(JSON.stringify(missing.structuredContent)).toContain('unknown_product_id');
    expect(contentText(missing)).toContain('flags, or threats');
  });

  it('selects relationship definitions without expanding components, preserving metadata on both surfaces', async () => {
    const raw = {
      ...FULL_ADVISORY,
      product_tree: {
        full_product_names: [{ product_id: 'component', name: 'Component' }],
        relationships: [
          {
            category: 'installed_on',
            product_reference: 'component',
            relates_to_product_reference: 'dangling',
            full_product_name: {
              product_id: 'combined',
              name: 'Component on Host <literal>',
              product_identification_helper: { model_numbers: ['<MODEL>', 12] },
            },
          },
        ],
      },
    };
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(raw),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, {
      advisoryId: 'ICSA-26-260-07',
      productIds: ['combined'],
    });
    expect(result.isError).toBeFalsy();
    const output = getAdvisoryTool.output.parse(result.structuredContent);
    const rows = output.products?.vendors.flatMap((v) => v.products.flatMap((p) => p.versions));
    expect(rows).toHaveLength(1);
    expect(rows?.[0]).toMatchObject({
      productId: 'combined',
      name: 'Component on Host <literal>',
      relationshipCategory: 'installed_on',
      productReference: 'component',
      relatesToProductReference: 'dangling',
    });
    expect(JSON.parse(rows![0]!.identificationHelper!)).toEqual({ model_numbers: ['<MODEL>', 12] });
    expect(output.products).toMatchObject({ productCount: 2, shownProducts: 1, selected: true });
    const text = markdownHtml(contentText(result));
    expect(text).toContain('Component on Host &lt;literal&gt;');
    expect(text).toContain('installed_on');
    expect(text).toContain('component → dangling');
    expect(text).toContain('&lt;MODEL&gt;');
    expect(text).not.toContain('<strong>Component</strong>');
    const queried = await runToolContract(getAdvisoryTool, {
      advisoryId: 'ICSA-26-260-07',
      productQuery: '<mOdEl>',
    });
    expect(queried).toEqual(result);
  });

  it('limits coverage claims to stored definitions on an older capped row', async () => {
    const advisoryId = 'ICSA-26-260-07';
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    const versions = doc.products.vendors[0]!.products[0]!.versions;
    versions[1]!.name = 'Additional model';
    const mirror = getCsafMirror();
    vi.spyOn(mirror, 'availability').mockResolvedValue({ status: 'ready' });
    vi.spyOn(mirror, 'getAdvisorySnapshot').mockImplementation(async () => ({
      doc: structuredClone(doc),
      siblingIds: [],
      indexCheckpoint: '2026-09-18T06:00:00.000000Z',
      indexLastSyncedAt: '2026-09-19T00:00:00.000Z',
    }));
    const productIds = ['CSAFPID-0002'];
    const productQuery = 'Additional model';
    const complete = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productIds,
      productQuery,
    });
    expect(complete.structuredContent).toMatchObject({ products: { shownProducts: 1 } });
    expect(complete.structuredContent).not.toHaveProperty('guidance');
    expect(contentText(complete)).not.toContain('re-ingest');

    versions.pop();
    doc.products.truncated = true;
    doc.products.shownProducts = 1;
    const hit = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productQuery: 'Widget',
      productIds: ['CSAFPID-0001'],
      cves: ['CVE-2026-12345'],
    });
    expect(hit.structuredContent).toMatchObject({
      products: { selected: true, truncated: true, shownProducts: 1, productCount: 2 },
      productScoped: true,
      guidance: expect.stringContaining('re-ingest'),
    });
    expect(contentText(hit)).toContain('stored definitions');
    expect(contentText(hit)).not.toContain('next start');
    for (const [selectors, reason] of [
      [{ productQuery }, 'no_matching_product'],
      [{ productIds, productQuery }, 'unknown_product_id'],
    ] as const) {
      const miss = await runToolContract(getAdvisoryTool, { advisoryId, ...selectors });
      expect(miss.structuredContent).toMatchObject({
        error: {
          message: expect.stringContaining('stored'),
          data: { reason, recovery: { hint: expect.stringContaining('re-ingest') } },
        },
      });
      expect(contentText(miss)).toContain('stored definitions');
      expect(contentText(miss)).toContain('re-ingest');
      expect(contentText(miss)).not.toContain('all defined products');
    }
  });

  it('distinguishes branch and full names and preserves absent fields in older records', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    const product = doc.products.vendors[0]!.products[0]!;
    product.name = 'Branch name';
    product.versions[0]!.name = 'Unique model';
    expect(selectProducts(doc.products, undefined, 'branch').products.shownProducts).toBe(2);
    expect(selectProducts(doc.products, undefined, 'unique').products.shownProducts).toBe(1);
    const {
      flags: _flags,
      threats: _threats,
      references: _refs,
      ...legacy
    } = doc.vulnerabilities[0]!;
    const [row] = scopeEvidence([legacy], new Set(['CSAFPID-0001']));
    expect(row).not.toHaveProperty('flags');
    expect(row).not.toHaveProperty('threats');
    expect(row).not.toHaveProperty('references');
  });

  it('selects folded family names, intersects exact IDs and rejects a mark-only productQuery', async () => {
    const advisoryId = 'ICSA-26-260-07';
    const [vendor] = FULL_ADVISORY.product_tree.branches;
    const raw = {
      ...FULL_ADVISORY,
      product_tree: {
        branches: [
          {
            ...vendor,
            branches: [
              { category: 'product_family', name: 'NÉXUS Series', branches: vendor?.branches },
            ],
          },
        ],
      },
    };
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(raw),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productQuery: 'nexus series',
      productIds: ['CSAFPID-0002'],
    });
    expect(result.structuredContent).toMatchObject({
      products: {
        shownProducts: 1,
        vendors: [
          { products: [{ family: 'NÉXUS Series', versions: [{ productId: 'CSAFPID-0002' }] }] },
        ],
      },
    });
    expect(contentText(result)).toContain('NÉXUS Series');
    expect(contentText(result)).not.toContain('CSAFPID-0001');
    const error = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productQuery: '\u0301\u0302',
    });
    expect(error.structuredContent).toMatchObject({
      error: {
        data: {
          reason: 'empty_search_text',
          field: 'productQuery',
          recovery: { hint: expect.stringContaining('productQuery') },
        },
      },
    });
    expect(contentText(error)).toContain('visible characters');
  });

  it('matches literal product names, full names and nested helper strings without matching JSON syntax', async () => {
    const advisoryId = 'ICSA-26-260-07';
    const raw = {
      ...FULL_ADVISORY,
      product_tree: {
        ...FULL_ADVISORY.product_tree,
        full_product_names: [
          {
            product_id: 'lit',
            name: 'Other Controller',
            product_identification_helper: {
              cpe: 'cpe:2.3:a:other',
              hashes: [
                {
                  filename: 'image.bin',
                  extra: { model: 'EME111A‑60-R2' },
                  file_hashes: [{ algorithm: 'SHA-256', value: 'ff[*]aa' }],
                },
              ],
              x_generic_uris: [{ namespace: 'example.org', uri: 'urn:widget:5' }],
              skus: ['AB-22', 42, false, null],
            },
          },
        ],
      },
    };
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(raw),
      },
    ]);
    for (const productQuery of [
      '  [*] ',
      'sha-256',
      'IMAGE.BIN',
      'EME111A-60-R2',
      'Ab-22',
      'example.org',
      'urn:widget',
      'cpe:',
      'other controller',
    ]) {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId,
        productQuery,
        productIds: [],
      });
      expect(result.structuredContent).toMatchObject({
        products: {
          selected: true,
          vendorCount: 2,
          productCount: 3,
          shownProducts: 1,
          vendors: [{ products: [{ versions: [{ productId: 'lit' }] }] }],
        },
      });
      expect(result.structuredContent).not.toHaveProperty('productScoped');
      expect(result.structuredContent).not.toHaveProperty('vulnerabilities');
      expect(contentText(result)).toContain('**Vendors:** 2 · **Products:** 3 · **Shown:** 1');
      expect(contentText(result)).toContain('**Selected:**');
      expect(contentText(result)).not.toContain('CSAFPID-0001');
    }
    const all = await runToolContract(getAdvisoryTool, { advisoryId, productQuery: 'co' });
    const { products } = getAdvisoryTool.output.parse(all.structuredContent);
    expect(
      products?.vendors.flatMap((v) =>
        v.products.flatMap((p) => p.versions.map((d) => d.productId)),
      ),
    ).toEqual(['CSAFPID-0001', 'CSAFPID-0002', 'lit']);
    const noIntersection = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productQuery: 'AB-22',
      productIds: ['CSAFPID-0001'],
    });
    expect(noIntersection.structuredContent).toMatchObject({
      error: { data: { reason: 'no_matching_product' } },
    });
    expect(contentText(noIntersection)).toContain('remove productIds');
    const queryOnly = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productQuery: 'AB-22',
      cves: ['CVE-2026-12345'],
    });
    expect(queryOnly.structuredContent).toMatchObject({
      productScoped: true,
      vulnerabilities: [{ cve: 'CVE-2026-12345', scores: [], remediations: [] }],
    });
    expect(contentText(queryOnly)).toContain('none matching');
    for (const productQuery of [
      'file_hashes',
      '42',
      'false',
      'null',
      '":',
      '.*',
      'Acme Industries',
    ]) {
      const result = await runToolContract(getAdvisoryTool, { advisoryId, productQuery });
      expect(result.structuredContent).toMatchObject({
        error: {
          data: {
            reason: 'no_matching_product',
            recovery: { hint: expect.stringContaining('Broaden productQuery') },
          },
        },
      });
      expect(contentText(result)).toContain('Broaden productQuery');
    }
  });

  it('projects grouped and direct evidence, preserving order and metadata even on empty matches', async () => {
    const advisoryId = 'ICSA-26-260-07';
    const cve = 'CVE-2026-12345';
    const second = 'CVE-2026-12346';
    const raw = {
      ...GROUPED_ADVISORY,
      product_tree: {
        ...GROUPED_ADVISORY.product_tree,
        full_product_names: ['A', 'B', 'C'].map((product_id) => ({
          product_id,
          name: `Bus ${product_id}`,
        })),
      },
      vulnerabilities: [
        {
          ...GROUPED_ADVISORY.vulnerabilities[0],
          product_status: {
            known_affected: ['B', 'A', 'C', 'A'],
            fixed: ['B'],
            known_not_affected: ['C', 'B'],
            recommended: ['A', 'B'],
          },
          scores: [
            { ...FULL_ADVISORY.vulnerabilities[0]!.scores[0], products: ['C', 'B', 'C', 'A'] },
          ],
          remediations: [
            ...GROUPED_ADVISORY.vulnerabilities[0]!.remediations,
            { category: 'mitigation', details: 'Missing reference' },
            { category: 'vendor_fix', details: 'Direct fix', product_ids: ['C', 'B', 'C'] },
          ],
          flags: [
            ...GROUPED_ADVISORY.vulnerabilities[0]!.flags,
            { label: 'unresolved', group_ids: ['A'] },
          ],
          threats: [
            ...GROUPED_ADVISORY.vulnerabilities[0]!.threats,
            { category: 'impact', details: 'No scope' },
          ],
        },
        {
          cve: second,
          title: 'Other entry',
          notes: [{ category: 'general', text: 'Keep this note' }],
          references: [{ category: 'external', url: 'https://example.org/kept' }],
          product_status: { known_affected: ['B'] },
          remediations: [{ category: 'mitigation', details: 'Other only', product_ids: ['B'] }],
        },
      ],
    };
    await seedMirror([
      {
        name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
        data: JSON.stringify(raw),
      },
    ]);
    const result = await runToolContract(getAdvisoryTool, {
      advisoryId,
      productIds: ['CSAFPID-0001', 'C', 'A'],
      productQuery: 'Bus',
      cves: [second, cve],
    });
    const output = getAdvisoryTool.output.parse(result.structuredContent);
    expect(output.products?.shownProducts).toBe(2);
    expect(output.vulnerabilities).toMatchObject([
      {
        cve,
        productStatus: {
          known_affected: ['A', 'C', 'A'],
          fixed: [],
          known_not_affected: ['C'],
          recommended: ['A'],
        },
        publishedScoreCount: 1,
        scores: [{ productIds: ['C', 'C', 'A'] }],
        remediations: [
          { productIds: ['A', 'C'], groupIds: ['second', 'missing', 'first'] },
          { details: 'Direct fix', productIds: ['C', 'C'] },
        ],
        flags: [{ productIds: ['A', 'C'], groupIds: ['second', 'missing', 'first'] }],
        threats: [{ productIds: ['A', 'C'], groupIds: ['second', 'first'] }],
      },
      {
        cve: second,
        title: 'Other entry',
        publishedScoreCount: 0,
        scores: [],
        remediations: [],
        productStatus: { known_affected: [] },
        notes: [{ text: 'Keep this note' }],
        references: [{ url: 'https://example.org/kept' }],
      },
    ]);
    expect(output.productScopeNotice).toContain('applicability unknown');
    expect(output.productScopeNotice).toContain('omit productIds and productQuery');
    const text = contentText(result);
    expect(text).toContain(output.productScopeNotice);
    expect(text).toContain('A, C (groups: second, missing, first)');
    expect(text).toContain('Direct fix → C, C');
    expect(text).toContain('none published');
    expect(text).toContain('Keep this note');
    for (const omitted of ['Missing reference →', 'Other only', 'No scope', 'Flag (unresolved)'])
      expect(text).not.toContain(omitted);
  });

  describe('once seeded with a normal advisory', () => {
    beforeEach(async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
    }, 30000);

    it('intersects productQuery with exact IDs and filters vulnerability evidence', async () => {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: [],
        productQuery: '  wiDGET  ',
        productIds: ['CSAFPID-0002'],
        cves: ['CVE-2026-12345'],
      });
      expect(result.structuredContent).toMatchObject({
        productScoped: true,
        products: { selected: true, shownProducts: 1, productCount: 2, vendorCount: 1 },
        vulnerabilities: [
          {
            cve: 'CVE-2026-12345',
            productStatus: { fixed: ['CSAFPID-0002'], known_affected: [] },
            scores: [],
            publishedScoreCount: 1,
            remediations: [],
          },
        ],
      });
      expect(contentText(result)).not.toContain('CSAFPID-0001');
      expect(contentText(result)).toContain('none matching');
      expect(contentText(result)).toContain('productScoped: true');
    });

    it('restricts exact product evidence even without productQuery or cves', async () => {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['products', 'vulnerabilities'],
        productIds: ['CSAFPID-0002'],
      });
      expect(result.structuredContent).toMatchObject({
        productScoped: true,
        vulnerabilities: [{ scores: [], remediations: [] }],
      });
      expect(contentText(result)).not.toContain('Upgrade to firmware');
    });

    it.each([' ', ' a ', ''])('rejects productQuery %j after trimming', (productQuery) => {
      expect(
        getAdvisoryTool.input.safeParse({ advisoryId: 'ICSA-26-260-07', productQuery }).success,
      ).toBe(false);
    });

    it.each([
      [
        { productQuery: 'widget', sections: ['summary' as const] },
        'product_query_needs_products_section',
        'or vulnerabilityDetail "summary"',
      ],
      [
        { productQuery: 'widget', sections: ['products' as const], cves: ['CVE-2026-12345'] },
        'cves_need_vulnerabilities_section',
        'Add "vulnerabilities"',
      ],
      [{ productQuery: 'widget', cves: ['CVE-2026-99999'] }, 'unknown_cve', 'without cves'],
      [
        { productQuery: 'missing', productIds: ['CSAFPID-0001', 'csafpid-0001'] },
        'unknown_product_id',
        'csafpid-0001',
      ],
      [
        { productQuery: 'missing', productIds: ['CSAFPID-0001'] },
        'no_matching_product',
        'Broaden productQuery',
      ],
    ])('reports product query recovery for %s', async (selectors, reason, text) => {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        ...selectors,
      });
      expect(result.isError).toBe(true);
      expect(result.structuredContent).toMatchObject({
        error: { data: { reason, recovery: { hint: expect.any(String) } } },
      });
      expect(contentText(result)).toContain(text);
    });

    it('characterizes empty CVE and section selectors as omitted', async () => {
      const control = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-260-07' });
      const empty = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        cves: [],
        sections: [],
      });
      expect(empty).toEqual(control);
    });

    it('empty product selectors preserve default output, including empty sections', async () => {
      const control = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-260-07' });
      expect(
        await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          productIds: [],
          sections: [],
        }),
      ).toEqual(control);
    });

    it('combines product and CVE selectors, retaining whole-document totals and source order', async () => {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: [],
        cves: ['CVE-2026-12345'],
        productIds: ['CSAFPID-0002', 'CSAFPID-0001', 'CSAFPID-0002'],
      });
      expect(result.isError).toBeFalsy();
      const output = getAdvisoryTool.output.parse(result.structuredContent);
      expect(
        output.products?.vendors.flatMap((v) =>
          v.products.flatMap((p) => p.versions.map((r) => r.productId)),
        ),
      ).toEqual(['CSAFPID-0001', 'CSAFPID-0002']);
      expect(output.products?.shownProducts).toBe(2);
      expect(output.vulnerabilities?.map((v) => v.cve)).toEqual(['CVE-2026-12345']);
      expect(contentText(result)).toContain('CSAFPID-0002');
      expect(contentText(result)).toContain('CVE-2026-12345');
    });

    it.each([
      [
        { productIds: ['CSAFPID-0001'], sections: ['summary' as const] },
        'product_ids_need_products_section',
      ],
      [
        { productIds: ['CSAFPID-0001'], cves: ['CVE-2026-12345'], sections: ['products' as const] },
        'cves_need_vulnerabilities_section',
      ],
      [{ productIds: ['CSAFPID-0001', 'csafpid-0001', 'missing'] }, 'unknown_product_id'],
    ])(
      'returns typed selector failures with recovery on both surfaces: %s',
      async (selectors, reason) => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          ...selectors,
        });
        expect(result.isError).toBe(true);
        expect(result.structuredContent).toMatchObject({
          error: { data: { reason, recovery: { hint: expect.any(String) } } },
        });
        expect(contentText(result)).toContain(
          reason === 'unknown_product_id' ? 'csafpid-0001, missing' : 'sections',
        );
        if (reason === 'unknown_product_id')
          expect(contentText(result)).not.toContain('CSAFPID-0001,');
      },
    );

    it.each([[''], ['   '], [true], true])(
      'rejects invalid product selectors before the handler: %s',
      async (productIds) => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-260-07',
          productIds: productIds as never,
        });
        expect(result.isError).toBe(true);
        expect(contentText(result)).toContain('productIds');
      },
    );

    it('selects exact product IDs in document order on both surfaces with whole-document totals', async () => {
      const full = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['products'],
      });
      const selected = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        productIds: [' CSAFPID-0001 ', 'CSAFPID-0001'],
      });
      expect(selected.isError).toBeFalsy();
      const output = selected.structuredContent as typeof full.structuredContent & {
        products: { productCount: number; shownProducts: number };
        vulnerabilities?: unknown;
      };
      expect(output.products.shownProducts).toBe(1);
      expect(output.products.productCount).toBe(
        (full.structuredContent as typeof output).products.productCount,
      );
      expect(output.vulnerabilities).toBeUndefined();
      expect(contentText(selected)).toContain('CSAFPID-0001');
      expect(contentText(selected)).toContain('Selected');
    });

    it('returns found: false with guidance for an unknown advisoryId', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({ advisoryId: 'ICSA-99-999-99' });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.found).toBe(false);
      expect(result.guidance).toContain('cisa_search_ics_advisories');

      const text = firstText(getAdvisoryTool.format?.(result));
      expect(text).toContain('not found');
      expect(text).toContain(result.guidance as string);
    });

    it('names indexed siblings in both response surfaces on an exact revision miss', async () => {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: '  icsa-26-260-07b.json  ',
      });
      expect(result.isError).toBeFalsy();
      const output = getAdvisoryTool.output.parse(result.structuredContent);
      expect(output.found).toBe(false);
      const expected = 'Indexed IDs with the same base: ICSA-26-260-07.';
      expect(output.guidance).toContain(expected);
      expect(contentText(result)).toContain(output.guidance);
    });

    describe('a miss reports how current the index is', () => {
      beforeEach(async () => {
        /* An index whose checkpoint (2026-09-17) trails its last completed sync (2026-09-19). */
        (await getCsafMirror().mirrorInstance.raw())
          .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
          .run('2026-09-17T06:00:00.000000Z', '2026-09-19T22:30:29.000Z');
        vi.useFakeTimers({ toFake: ['Date'] });
        vi.setSystemTime(new Date('2026-09-25T12:00:00Z'));
      });

      afterEach(() => {
        vi.useRealTimers();
      });

      const miss = async (advisoryId: string) => {
        const result = await runToolContract(getAdvisoryTool, { advisoryId });
        expect(result.isError).toBeFalsy();
        return {
          structured: result.structuredContent as {
            found: boolean;
            guidance: string;
            indexCheckpoint: string | null;
            indexLastSyncedAt: string | null;
          },
          text: contentText(result),
        };
      };

      it('an ID dated after the last sync misses with the checkpoint, the sync time, and the may-be-newer note', async () => {
        const { structured, text } = await miss('ICSA-26-265-09');
        expect(structured.found).toBe(false);
        expect(structured.indexCheckpoint).toBe('2026-09-17T06:00:00.000000Z');
        expect(structured.indexLastSyncedAt).toBe('2026-09-19T22:30:29.000Z');
        expect(structured.guidance).toContain('2026-09-22');
        expect(structured.guidance).toContain('may be newer than the index');
        expect(structured.guidance).toContain(
          'https://www.cisa.gov/news-events/ics-advisories/icsa-26-265-09',
        );
        for (const fragment of [
          '2026-09-17T06:00:00.000000Z',
          '2026-09-19T22:30:29.000Z',
          structured.guidance,
        ]) {
          expect(text).toContain(fragment);
        }
      });

      it('an ID dated on or before the last sync, or on the checkpoint day, misses without the note', async () => {
        for (const advisoryId of ['ICSA-26-260-99', 'ICSA-26-262-01', 'ICSMA-25-100-01']) {
          const { structured, text } = await miss(advisoryId);
          expect(structured.found, advisoryId).toBe(false);
          expect(structured.indexLastSyncedAt).toBe('2026-09-19T22:30:29.000Z');
          expect(structured.guidance, advisoryId).not.toContain('may be newer');
          expect(text).toContain('2026-09-19T22:30:29.000Z');
        }
      });

      it('an ID whose day is out of range for its year, or dated after today, gets no note', async () => {
        for (const advisoryId of ['ICSA-26-366-01', 'ICSA-26-000-01', 'ICSA-26-300-01']) {
          const { structured } = await miss(advisoryId);
          expect(structured.guidance, advisoryId).not.toContain('may be newer');
        }
      });

      it('an ICS medical advisory ID gets its own web URL in the note', async () => {
        const { structured } = await miss('ICSMA-26-266-01');
        expect(structured.guidance).toContain(
          'https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-266-01',
        );
      });
    });

    it('normalizes ID case before lookup', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({ advisoryId: 'icsa-26-260-07' });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.found).toBe(true);
      expect(result.advisory?.advisoryId).toBe('ICSA-26-260-07');
    });

    it('accepts an advisoryId with a trailing .json, per the documented normalization', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({ advisoryId: 'icsa-26-260-07.json' });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.found).toBe(true);
      expect(result.advisory?.advisoryId).toBe('ICSA-26-260-07');
    });

    it('returns the full document with kind: full when under budget', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({ advisoryId: 'ICSA-26-260-07' });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.kind).toBe('full');
      expect(result.advisory).toBeDefined();
      expect(result.advisory?.published).toBe('2026-09-17');
      expect(result.advisory?.initialReleaseDate).toBe('2026-09-17T12:00:00.000000Z');
      expect(result.products).toBeDefined();
      expect(result.vulnerabilities).toHaveLength(1);
      expect(result.products?.truncated).toBeUndefined();

      const text = firstText(getAdvisoryTool.format?.(result));
      expect(text).toContain(result.advisory?.advisoryId as string);
      expect(text).toContain('**Published:** 2026-09-17');
      expect(text).toContain('**Initial release date (CSAF):** 2026-09-17T12:00:00.000000Z');
      expect(text).toContain(result.vulnerabilities?.[0]?.cve as string);
    });

    it('exposes CISA release date in published and CSAF date in initialReleaseDate when they diverge', async () => {
      const diverging = {
        ...FULL_ADVISORY,
        document: {
          ...FULL_ADVISORY.document,
          publisher: { name: 'Vendor Co', category: 'other' },
          tracking: {
            ...FULL_ADVISORY.document.tracking,
            id: 'ICSA-26-316-02',
            initial_release_date: '2026-10-30T00:00:00.000000Z',
            current_release_date: '2026-11-12T07:00:00.000000Z',
          },
        },
      };
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-316-02.json',
          data: JSON.stringify(diverging),
        },
      ]);
      const result = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-316-02' });
      expect(result.isError).toBeFalsy();
      expect(result.structuredContent).toMatchObject({
        found: true,
        advisory: {
          advisoryId: 'ICSA-26-316-02',
          published: '2026-11-12',
          initialReleaseDate: '2026-10-30T00:00:00.000000Z',
          revised: '2026-11-12T07:00:00.000000Z',
        },
      });
      const text = contentText(result);
      expect(text).toContain('**Published:** 2026-11-12');
      expect(text).toContain('**Initial release date (CSAF):** 2026-10-30T00:00:00.000000Z');
    });

    it('a sections request for names the advisory genuinely carries succeeds', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({
        advisoryId: 'ICSA-26-260-07',
        sections: ['advisory', 'references'],
      });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.found).toBe(true);
      expect(result.references).toBeDefined();
    });

    it('selects only named sections, always keeping advisory', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({
        advisoryId: 'ICSA-26-260-07',
        sections: ['vulnerabilities'],
      });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.kind).toBe('full');
      expect(result.advisory).toBeDefined();
      expect(result.vulnerabilities).toBeDefined();
      expect(result.products).toBeUndefined();
      expect(result.summary).toBeUndefined();
    });
  });

  describe('an advisory sized to overflow the outline budget', () => {
    beforeEach(async () => {
      const raw = buildOversizedAdvisory('ICSA-26-001-01');
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-001-01.json',
          data: JSON.stringify(raw),
        },
      ]);
    }, 30000);

    it('returns a section outline instead of the whole document', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({ advisoryId: 'ICSA-26-001-01' });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.kind).toBe('outline');
      expect(result.sections).toBeDefined();
      expect(result.sections?.length).toBeGreaterThan(0);
      expect(result.outlineNotice).toBeDefined();
      expect(result.vulnerabilities).toBeUndefined();

      const blocks = getAdvisoryTool.format?.(result) ?? [];
      const combined = blocks.map((b) => (b as { text: string }).text).join('\n');
      expect(combined).toContain('outline');
      expect(combined).toContain(result.outlineNotice as string);
      for (const section of result.sections ?? []) {
        expect(combined).toContain(section.name);
      }
    });

    it('through the contract, the outline lists every section with its byte size on both surfaces', async () => {
      const result = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-001-01' });
      expect(result.isError).toBeFalsy();
      const structured = result.structuredContent as {
        kind: string;
        sections: Array<Record<string, unknown>>;
      };
      expect(structured.kind).toBe('outline');
      const output = getAdvisoryTool.output.parse(result.structuredContent);
      expect(output.advisory?.advisoryId).toBe('ICSA-26-001-01');
      expect(contentText(result)).toContain('**Attribution:**');
      expect(contentText(result)).toContain('**Web:**');
      const doc = await getCsafMirror().getAdvisory('ICSA-26-001-01');
      const vulnerabilities = structured.sections.find(
        (section) => section.name === 'vulnerabilities',
      );
      expect(vulnerabilities?.bytes).toBe(JSON.stringify(doc?.vulnerabilities).length);
      const text = contentText(result);
      for (const section of structured.sections) {
        expect(text).toContain(`- \`${String(section.name)}\` — ${String(section.bytes)} bytes`);
      }
    });

    it('a follow-up call with sections returns exactly the requested arm', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({
        advisoryId: 'ICSA-26-001-01',
        sections: ['vulnerabilities'],
      });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.kind).toBe('full');
      expect(result.vulnerabilities).toBeDefined();
      expect(result.vulnerabilities?.length).toBeGreaterThan(0);
      expect(result.sections).toBeUndefined();
    });

    describe('cves', () => {
      type Structured = {
        advisory?: unknown;
        kind: string;
        outlineNotice?: string;
        products?: unknown;
        sections?: Array<{ name: string; bytes: number; cves?: string[] }>;
        summary?: unknown;
        vulnerabilities?: Array<{ cve: string }>;
      };
      const ALL_CVES = Array.from({ length: 40 }, (_, index) => `CVE-2026-${10000 + index}`);

      it('the outline lists the vulnerabilities section’s CVE IDs beside its byte size, on both surfaces', async () => {
        const result = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-001-01' });
        const structured = result.structuredContent as Structured;
        const vulnerabilities = structured.sections?.find((s) => s.name === 'vulnerabilities');
        expect(vulnerabilities?.cves).toEqual(ALL_CVES);
        for (const section of structured.sections ?? []) {
          if (section.name !== 'vulnerabilities') expect(section).not.toHaveProperty('cves');
        }
        expect(structured.outlineNotice).toContain('pass cves with IDs from its listed CVEs');
        const text = contentText(result);
        expect(text).toContain(
          `**CVE IDs in the vulnerabilities section (40):** ${ALL_CVES.join(', ')}`,
        );
        expect(text).toContain(structured.outlineNotice as string);
      });

      it('alone, selects the vulnerabilities section narrowed to the named entries', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          cves: ['CVE-2026-10035'],
        });
        expect(result.isError).toBeFalsy();
        const structured = result.structuredContent as Structured;
        expect(structured.kind).toBe('full');
        expect(structured.advisory).toBeDefined();
        expect(structured.vulnerabilities?.map((entry) => entry.cve)).toEqual(['CVE-2026-10035']);
        expect(structured.products).toBeUndefined();
        expect(structured.summary).toBeUndefined();
        expect(structured.sections).toBeUndefined();
        const text = contentText(result);
        expect(text).toContain('### CVE-2026-10035');
        expect(text).not.toContain('### CVE-2026-10000');
        expect(JSON.stringify(structured).length).toBeLessThan(ADVISORY_OUTLINE_BUDGET);
      });

      it('keeps document order, drops duplicates, and normalizes case and whitespace', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          cves: [' cve-2026-10039 ', 'CVE-2026-10001', 'CVE-2026-10039'],
        });
        const structured = result.structuredContent as Structured;
        expect(structured.vulnerabilities?.map((entry) => entry.cve)).toEqual([
          'CVE-2026-10001',
          'CVE-2026-10039',
        ]);
      });

      it('with sections including vulnerabilities, narrows that section and returns the others whole', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          sections: ['summary', 'vulnerabilities'],
          cves: ['CVE-2026-10000'],
        });
        const structured = result.structuredContent as Structured;
        expect(structured.summary).toBeDefined();
        expect(structured.vulnerabilities?.map((entry) => entry.cve)).toEqual(['CVE-2026-10000']);
        expect(structured.products).toBeUndefined();
      });

      it('every CVE requested returns the whole section', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          cves: ALL_CVES,
        });
        expect((result.structuredContent as Structured).vulnerabilities).toHaveLength(40);
      });

      it('an empty cves list behaves as if cves were omitted', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          cves: [],
        });
        expect((result.structuredContent as Structured).kind).toBe('outline');
      });

      it('with sections lacking vulnerabilities, fails as cves_need_vulnerabilities_section with its recovery hint', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          sections: ['products'],
          cves: ['CVE-2026-10000'],
        });
        expect(result.isError).toBe(true);
        const text = contentText(result);
        expect(text).toContain('cves narrows the vulnerabilities section');
        expect(text).toContain('Add "vulnerabilities" to sections');
        expect(JSON.stringify(result.structuredContent)).toContain(
          'cves_need_vulnerabilities_section',
        );
      });

      it('a CVE the advisory does not cover fails as unknown_cve naming only the unknown IDs', async () => {
        const result = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-26-001-01',
          cves: ['CVE-2026-10000', 'CVE-1999-0001', 'CVE-2026-99999'],
        });
        expect(result.isError).toBe(true);
        const text = contentText(result);
        expect(text).toContain('does not cover CVE-1999-0001, CVE-2026-99999');
        expect(text).not.toContain('does not cover CVE-2026-10000');
        expect(text).toContain('the outline lists them');
        expect(JSON.stringify(result.structuredContent)).toContain('unknown_cve');
      });

      it('rejects a malformed CVE ID at the schema', () => {
        expect(() =>
          getAdvisoryTool.input.parse({ advisoryId: 'ICSA-26-001-01', cves: ['2026-10000'] }),
        ).toThrow();
      });
    });

    it('throws unknown_section for a section name the advisory does not carry (no acknowledgments)', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({
        advisoryId: 'ICSA-26-001-01',
        sections: ['acknowledgments'],
      });
      await expect(getAdvisoryTool.handler(input, ctx)).rejects.toMatchObject({
        data: { reason: 'unknown_section' },
      });
    });
  });

  describe('an advisory under budget whose vulnerability entries repeat a CVE', () => {
    beforeEach(async () => {
      const repeated = {
        ...SPARSE_ADVISORY,
        vulnerabilities: [
          SPARSE_ADVISORY.vulnerabilities[0],
          SPARSE_ADVISORY.vulnerabilities[1],
          { ...SPARSE_ADVISORY.vulnerabilities[0], title: 'A second entry for the same CVE' },
        ],
      };
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2014/icsa-14-035-01.json',
          data: JSON.stringify(repeated),
        },
      ]);
    }, 30000);

    it('omitting cves still returns the whole document, not an outline', async () => {
      const result = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-14-035-01' });
      const structured = result.structuredContent as { kind: string; vulnerabilities: unknown[] };
      expect(structured.kind).toBe('full');
      expect(structured.vulnerabilities).toHaveLength(3);
    });

    it('cves returns every entry carrying a named CVE, in document order', async () => {
      const result = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-14-035-01',
        cves: ['CVE-2014-0001'],
      });
      const structured = result.structuredContent as {
        vulnerabilities: Array<{ cve: string; title?: string }>;
      };
      expect(structured.vulnerabilities.map((entry) => [entry.cve, entry.title])).toEqual([
        ['CVE-2014-0001', undefined],
        ['CVE-2014-0001', 'A second entry for the same CVE'],
      ]);
      expect(contentText(result)).toContain('### CVE-2014-0001 — A second entry for the same CVE');
    });
  });

  describe('an advisory with 585 products (the largest in the corpus)', () => {
    beforeEach(async () => {
      const branches = Array.from({ length: 585 }, (_, index) => ({
        category: 'product_name',
        name: `Product ${index}`,
        product: { name: `Product ${index}`, product_id: `CSAFPID-${index}` },
      }));
      const raw = {
        document: {
          title: 'Many Products Advisory',
          csaf_version: '2.0',
          publisher: { name: 'CISA', category: 'coordinator' },
          tracking: {
            id: 'ICSA-26-002-01',
            status: 'final',
            version: '1.0',
            initial_release_date: '2026-01-01T00:00:00Z',
            current_release_date: '2026-01-01T00:00:00Z',
            revision_history: [
              { number: '1.0', date: '2026-01-01T00:00:00Z', summary: 'Initial.' },
            ],
          },
          notes: [],
          references: [],
        },
        product_tree: { branches: [{ category: 'vendor', name: 'BigVendor', branches }] },
        vulnerabilities: [
          {
            cve: 'CVE-2026-90000',
            product_status: {
              known_affected: [],
              fixed: [],
              known_not_affected: [],
              recommended: [],
            },
            scores: [],
            remediations: [],
          },
        ],
      };
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-002-01.json',
          data: JSON.stringify(raw),
        },
      ]);
    }, 30000);

    it('the products re-call returns every row, with no truncation claim', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({
        advisoryId: 'ICSA-26-002-01',
        sections: ['products'],
      });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.products?.productCount).toBe(585);
      expect(result.products?.shownProducts).toBe(585);
      expect(result.products?.truncated).toBeUndefined();
      const versions = result.products?.vendors[0]?.products.flatMap((p) => p.versions) ?? [];
      expect(versions).toHaveLength(585);
      expect(versions.at(-1)).toEqual({
        kind: 'product_name',
        name: 'Product 584',
        value: 'Product 584',
        productId: 'CSAFPID-584',
      });

      const text = firstText(getAdvisoryTool.format?.(result));
      expect(text).toContain('**Products:** 585 · **Shown:** 585');
      expect(text).toContain('**Truncated:** no');
      expect(text).toContain('`CSAFPID-584`');
      expect(text).not.toContain('request the products section alone');
    });

    it('the no-sections call still returns the outline, sizing products at every row', async () => {
      const ctx = createMockContext({ errors: getAdvisoryTool.errors });
      const input = getAdvisoryTool.input.parse({ advisoryId: 'ICSA-26-002-01' });
      const result = await getAdvisoryTool.handler(input, ctx);
      expect(result.kind).toBe('outline');
      const products = result.sections?.find((section) => section.name === 'products');
      const doc = await getCsafMirror().getAdvisory('ICSA-26-002-01');
      expect(products?.bytes).toBe(JSON.stringify(doc?.products).length);
    });
  });

  describe('advisory ID spellings', () => {
    /*
     * The oracle: the advisoryId input pattern and lookup key this tool shipped
     * with while its patterns leaned on the /i flag. Every spelling it accepted
     * must still resolve to the same advisory.
     */
    const PRIOR_INPUT_PATTERN = /^\s*ICS(A|MA)-\d{2}-\d{3}-\d{2}(?:[a-z]|-\d+)?(?:\.json)?\s*$/i;
    const priorLookupKey = (spelling: string) =>
      spelling
        .trim()
        .replace(/\.json$/i, '')
        .toUpperCase();

    const SEEDED = ['ICSA-26-260-07', 'ICSA-10-316-01A', 'ICSA-16-231-01-0', 'ICSMA-19-253-02'];

    /** Every character's case flipped independently, by a bitmask. */
    const recase = (value: string, mask: number) =>
      [...value]
        .map((char, index) => ((mask >> index) & 1 ? char.toLowerCase() : char.toUpperCase()))
        .join('');

    /** The one-to-one spellings a caller plausibly types for a canonical ID. */
    function spellings(canonical: string): string[] {
      const [prefix = '', ...rest] = canonical.split('-');
      const lowerPrefix = [prefix.toLowerCase(), ...rest].join('-');
      const lowerSuffix = canonical.replace(/[A-Z]$/, (letter) => letter.toLowerCase());
      return [
        canonical,
        canonical.toLowerCase(),
        lowerPrefix,
        lowerSuffix,
        `${canonical}.json`,
        `${canonical.toLowerCase()}.json`,
        `${lowerPrefix}.JSON`,
        `${recase(canonical, 0b1010_0101)}.Json`,
        ` ${canonical} `,
        `\t${canonical.toLowerCase()}.json\n`,
        ` ${lowerSuffix} `,
        ` ${canonical}﻿`,
      ];
    }

    beforeEach(async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2010/icsa-10-316-01a.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSA-10-316-01A', '2010-11-12T00:00:00.000000Z')),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2016/icsa-16-231-01-0.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSA-16-231-01-0', '2016-08-18T00:00:00.000000Z')),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2019/icsma-19-253-02.json',
          data: JSON.stringify(sparseAdvisoryAs('ICSMA-19-253-02', '2019-09-10T00:00:00.000000Z')),
        },
      ]);
    }, 30000);

    it.each(SEEDED)(
      'every spelling of %s the prior pattern accepted resolves to it',
      async (canonical) => {
        for (const spelling of spellings(canonical)) {
          expect(PRIOR_INPUT_PATTERN.test(spelling), JSON.stringify(spelling)).toBe(true);
          expect(priorLookupKey(spelling)).toBe(canonical);
          const result = await runToolContract(getAdvisoryTool, {
            advisoryId: spelling,
            sections: ['advisory'],
          });
          const structured = result.structuredContent as {
            advisory?: { advisoryId: string };
            found: boolean;
          };
          expect(structured.found, JSON.stringify(spelling)).toBe(true);
          expect(structured.advisory?.advisoryId).toBe(canonical);
        }
      },
    );

    it('any casing and surrounding whitespace the prior pattern accepted resolves to the same advisory', async () => {
      const whitespace = fc.constantFrom(' ', '\t', '\n', '\r', '\v', '\f', ' ', ' ', '　', '﻿');
      const pad = fc.array(whitespace, { maxLength: 3 }).map((chars) => chars.join(''));
      const spelling = fc
        .tuple(
          fc.constantFrom(...SEEDED),
          fc.integer({ min: 0, max: 0xffff }),
          fc.constantFrom('', '.json', '.JSON', '.Json', '.jSoN'),
          pad,
          pad,
        )
        .map(([canonical, mask, extension, before, after]) => ({
          canonical,
          spelling: `${before}${recase(canonical, mask)}${extension}${after}`,
        }));

      await fc.assert(
        fc.property(spelling, async ({ canonical, spelling: value }) => {
          expect(PRIOR_INPUT_PATTERN.test(value)).toBe(true);
          const result = await runToolContract(getAdvisoryTool, {
            advisoryId: value,
            sections: ['advisory'],
          });
          const structured = result.structuredContent as { advisory?: { advisoryId: string } };
          expect(structured.advisory?.advisoryId).toBe(canonical);
        }),
        { numRuns: 150 },
      );
    });

    it('an uppercase-suffix advisory validates against the emitted, flag-free output schema', async () => {
      for (const spelling of ['ICSA-10-316-01A', 'icsa-10-316-01a']) {
        const result = await runToolContract(getAdvisoryTool, { advisoryId: spelling });
        const structured = result.structuredContent as { advisory?: { advisoryId: string } };
        expect(structured.advisory?.advisoryId).toBe('ICSA-10-316-01A');
        const verdict = strictClientValidator(getAdvisoryTool).safeParse(structured);
        expect(verdict.error?.issues ?? []).toEqual([]);
      }
    });

    it('advertises flag-free canonical patterns on the advisoryId input and output', () => {
      const canonical = '"pattern":"^ICS(A|MA)-\\\\d{2}-\\\\d{3}-\\\\d{2}(?:[A-Z]|-\\\\d+)?$"';
      const input = (
        getAdvisoryTool.input['~standard'] as unknown as {
          jsonSchema: { input: (options: { target: string }) => unknown };
        }
      ).jsonSchema.input({ target: 'draft-2020-12' });
      expect(JSON.stringify(input)).toContain(canonical);
      expect(JSON.stringify(emittedOutputSchema(getAdvisoryTool))).toContain(canonical);
    });
  });

  it('rejects an advisoryId that does not match the ICSA/ICSMA pattern', () => {
    expect(() => getAdvisoryTool.input.parse({ advisoryId: 'NOT-AN-ID' })).toThrow();
  });

  it.each([
    'ICSA-26-260',
    'ICSA-26-260-07 .json',
    'ICSA-26-260-07.json.json',
    'ICSA-26-260-07AB',
    'ICSMA-26-260-07-',
    'ICSX-26-260-07',
    '   ',
  ])('still rejects the malformed advisoryId %j at the schema', (advisoryId) => {
    expect(getAdvisoryTool.input.safeParse({ advisoryId }).success).toBe(false);
  });

  it('rejects an unknown value in sections', () => {
    expect(() =>
      getAdvisoryTool.input.parse({
        advisoryId: 'ICSA-26-260-07',
        sections: ['not-a-real-section'],
      }),
    ).toThrow();
  });

  describe('index freshness metadata on every read (#102)', () => {
    it('returns indexCheckpoint and indexLastSyncedAt on full, section, and outline hits, rendered beside source links', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-001-01.json',
          data: JSON.stringify(buildOversizedAdvisory('ICSA-26-001-01')),
        },
      ]);
      const checkpoint = '2026-09-18T06:00:00.000000Z';
      const syncedAt = '2026-09-19T22:30:29.000Z';
      (await getCsafMirror().mirrorInstance.raw())
        .prepare('UPDATE mirror_sync_state SET checkpoint = ?, completed_at = ? WHERE id = 1')
        .run(checkpoint, syncedAt);

      for (const args of [
        { advisoryId: 'ICSA-26-260-07' },
        { advisoryId: 'ICSA-26-260-07', sections: ['summary' as const] },
        { advisoryId: 'ICSA-26-001-01' },
      ]) {
        const result = await runToolContract(getAdvisoryTool, args);
        expect(result.isError).toBeFalsy();
        expect(result.structuredContent).toMatchObject({
          found: true,
          indexCheckpoint: checkpoint,
          indexLastSyncedAt: syncedAt,
        });
        const text = contentText(result);
        const expectedLine = `**Index checkpoint:** ${checkpoint} · **Index last synced:** ${syncedAt}`;
        expect(text).toContain(expectedLine);
        const webPos = text.indexOf('**Web:**');
        const indexPos = text.indexOf(expectedLine);
        const attrPos = text.indexOf('**Attribution:**');
        expect(webPos).toBeGreaterThan(-1);
        expect(indexPos).toBeGreaterThan(webPos);
        expect(attrPos).toBeGreaterThan(indexPos);
      }
    });

    it('reports indexLastSyncedAt null and high-water indexCheckpoint on a readable partial first seed', async () => {
      const http = createFetchMock([
        {
          match: CSAF_ARCHIVE_URL,
          respond: () =>
            buildTarGzResponse([
              {
                name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
                data: JSON.stringify(FULL_ADVISORY),
              },
              {
                name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-999-01.json',
                data: '{broken',
              },
            ]),
        },
      ]);
      http.install();
      try {
        await expect(getCsafMirror().autoInit()).rejects.toThrow(/partial/);
      } finally {
        http.restore();
      }

      const hit = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-260-07' });
      expect(hit.isError).toBeFalsy();
      expect(hit.structuredContent).toMatchObject({
        found: true,
        indexCheckpoint: '2026-09-18T06:00:00.000000Z',
        indexLastSyncedAt: null,
      });
      expect(contentText(hit)).toContain(
        '**Index checkpoint:** 2026-09-18T06:00:00.000000Z · **Index last synced:** never',
      );

      const miss = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-99-999-99' });
      expect(miss.isError).toBeFalsy();
      expect(miss.structuredContent).toMatchObject({
        found: false,
        indexCheckpoint: '2026-09-18T06:00:00.000000Z',
        indexLastSyncedAt: null,
      });
      expect(contentText(miss)).toContain(
        '**Index checkpoint:** 2026-09-18T06:00:00.000000Z · **Index last synced:** never',
      );
    });
  });

  describe('vulnerabilityDetail and best-effort KEV join (#101)', () => {
    it('vulnerabilityDetail "summary" bypasses outlineOnOverflow, summarizes entries, and joins loaded KEV', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-001-01.json',
          data: JSON.stringify(buildOversizedAdvisory('ICSA-26-001-01')),
        },
      ]);
      await loadKev(['CVE-2026-10035', 'CVE-2026-10002']);

      const outline = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-26-001-01' });
      expect(outline.structuredContent).toMatchObject({
        kind: 'outline',
        advisory: { kevCves: ['CVE-2026-10002', 'CVE-2026-10035'] },
        kevFreshness: { stale: false },
      });
      expect((outline.structuredContent as { outlineNotice?: string }).outlineNotice).toContain(
        'vulnerabilityDetail: "summary"',
      );
      expect(contentText(outline)).toContain('**In KEV (2):** CVE-2026-10002, CVE-2026-10035');
      expect(contentText(outline)).toContain('**KEV freshness:**');

      const summary = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-001-01',
        vulnerabilityDetail: 'summary',
      });
      expect(summary.isError).toBeFalsy();
      const structured = summary.structuredContent as {
        advisory: { kevCves?: string[] };
        kind: string;
        kevFreshness?: { stale: boolean };
        vulnerabilities?: Array<Record<string, unknown>>;
      };
      expect(structured.kind).toBe('full');
      expect(structured.advisory.kevCves).toEqual(['CVE-2026-10002', 'CVE-2026-10035']);
      expect(structured.kevFreshness?.stale).toBe(false);
      expect(structured.vulnerabilities).toHaveLength(40);
      expect(structured.vulnerabilities?.[0]).toEqual({
        cve: 'CVE-2026-10000',
        title: 'Padding vulnerability 0',
        maxScore: 7.5,
        maxSeverity: 'HIGH',
        inKev: false,
        remediationCategories: ['vendor_fix'],
      });
      expect(structured.vulnerabilities?.[2]).toMatchObject({
        cve: 'CVE-2026-10002',
        inKev: true,
      });
      expect(structured.vulnerabilities?.[0]).not.toHaveProperty('severityDerived');
      expect(structured.vulnerabilities?.[0]).not.toHaveProperty('notes');
      expect(
        strictClientValidator(getAdvisoryTool).safeParse(structured).error?.issues ?? [],
      ).toEqual([]);
      const text = contentText(summary);
      expect(text).toContain('## Vulnerabilities (summary)');
      expect(text).toContain('**CVE-2026-10002**');
      expect(text).toContain('**In KEV:** yes');
      expect(text).toContain('**In KEV (2):** CVE-2026-10002, CVE-2026-10035');
    });

    it('rejects vulnerabilityDetail "summary" when explicit sections omits vulnerabilities, while "full" preserves existing behavior', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
      const rejected = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['summary'],
        vulnerabilityDetail: 'summary',
      });
      expect(rejected.isError).toBe(true);
      expect(rejected.structuredContent).toMatchObject({
        error: {
          data: {
            reason: 'vulnerability_detail_needs_vulnerabilities_section',
            recovery: { hint: expect.stringContaining('"vulnerabilities"') },
          },
        },
      });
      expect(contentText(rejected)).toContain('"vulnerabilities"');

      const explicitFull = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['summary'],
        vulnerabilityDetail: 'full',
      });
      const defaultFull = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['summary'],
      });
      expect(explicitFull).toEqual(defaultFull);
      expect(explicitFull.structuredContent).not.toHaveProperty('vulnerabilities');
    });

    it('product-scopes evidence before summarizing and preserves productScoped and productScopeNotice', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
      await loadKev(['CVE-2026-12345']);

      const scopedUnmatched = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        productIds: ['CSAFPID-0002'],
        vulnerabilityDetail: 'summary',
      });
      expect(scopedUnmatched.isError).toBeFalsy();
      expect(scopedUnmatched.structuredContent).toMatchObject({
        kind: 'full',
        productScoped: true,
        productScopeNotice: expect.stringContaining('applicability unknown'),
        products: { selected: true, shownProducts: 1 },
        advisory: { kevCves: ['CVE-2026-12345'] },
        vulnerabilities: [
          {
            cve: 'CVE-2026-12345',
            cweId: 'CWE-20',
            title: 'Improper Input Validation',
            inKev: true,
            remediationCategories: [],
          },
        ],
      });
      const unscoredEntry = (
        scopedUnmatched.structuredContent as { vulnerabilities: Array<Record<string, unknown>> }
      ).vulnerabilities[0];
      expect(unscoredEntry).not.toHaveProperty('maxScore');
      expect(unscoredEntry).not.toHaveProperty('maxSeverity');
      expect(unscoredEntry).not.toHaveProperty('severityDerived');
      expect(contentText(scopedUnmatched)).toContain('**CVSS:** unscored');
      expect(contentText(scopedUnmatched)).toContain('**Remediations:** none');

      const scopedMatched = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        productQuery: 'Widget Controller',
        productIds: ['CSAFPID-0001'],
        vulnerabilityDetail: 'summary',
      });
      expect(scopedMatched.structuredContent).toMatchObject({
        productScoped: true,
        vulnerabilities: [
          {
            cve: 'CVE-2026-12345',
            maxScore: 9.8,
            maxSeverity: 'CRITICAL',
            inKev: true,
            remediationCategories: ['vendor_fix'],
          },
        ],
      });
    });

    it('handles unscored, CVSS v2-derived, deduplicated remediations, cves filter, unloaded KEV, and misses without KEV fetch', async () => {
      const multiRem = {
        ...SPARSE_ADVISORY,
        vulnerabilities: [
          {
            ...SPARSE_ADVISORY.vulnerabilities[0],
            remediations: [
              { category: 'mitigation', details: 'Step 1', product_ids: ['CSAFPID-LEG-1'] },
              { category: 'vendor_fix', details: 'Step 2', product_ids: ['CSAFPID-LEG-1'] },
              { category: 'mitigation', details: 'Step 3', product_ids: ['CSAFPID-LEG-1'] },
            ],
          },
          SPARSE_ADVISORY.vulnerabilities[1],
        ],
      };
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2014/icsa-14-035-01.json',
          data: JSON.stringify(multiRem),
        },
      ]);

      /* KEV is unloaded — must NOT fetch upstream and must omit kevCves, inKev, kevFreshness with a notice. */
      const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('no network'));
      try {
        const unloaded = await runToolContract(getAdvisoryTool, {
          advisoryId: 'ICSA-14-035-01',
          vulnerabilityDetail: 'summary',
        });
        expect(fetchSpy).not.toHaveBeenCalled();
        expect(unloaded.isError).toBeFalsy();
        const structured = unloaded.structuredContent as {
          advisory: Record<string, unknown>;
          kevFreshness?: unknown;
          notice?: string;
          vulnerabilities: Array<Record<string, unknown>>;
        };
        expect(structured.advisory).not.toHaveProperty('kevCves');
        expect(structured).not.toHaveProperty('kevFreshness');
        expect(structured.notice).toContain('KEV membership was not evaluated');
        expect(structured.vulnerabilities).toEqual([
          {
            cve: 'CVE-2014-0001',
            maxScore: 7.8,
            maxSeverity: 'HIGH',
            severityDerived: true,
            remediationCategories: ['mitigation', 'vendor_fix'],
          },
          {
            cve: 'CVE-2014-0002',
            remediationCategories: [],
          },
        ]);
        const text = contentText(unloaded);
        expect(text).toContain('7.8 HIGH (band derived)');
        expect(text).toContain('**CVSS:** unscored');
        expect(text).toContain('KEV membership was not evaluated');
        expect(text).not.toContain('**In KEV:**');

        /* Miss must never consult KEV or emit notice/kevFreshness. */
        const currentViewSpy = vi.spyOn(getKevCatalog(), 'currentView');
        const miss = await runToolContract(getAdvisoryTool, { advisoryId: 'ICSA-99-999-99' });
        expect(currentViewSpy).not.toHaveBeenCalled();
        expect(miss.structuredContent).toMatchObject({ found: false });
        expect(miss.structuredContent).not.toHaveProperty('kevFreshness');
        expect(miss.structuredContent).not.toHaveProperty('notice');
      } finally {
        fetchSpy.mockRestore();
      }

      /* Now load KEV with no matching CVEs: advisory.kevCves is [] (not omitted), cves narrows summary. */
      await loadKev(['CVE-2099-00001']);
      const loaded = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-14-035-01',
        cves: ['CVE-2014-0001'],
        vulnerabilityDetail: 'summary',
      });
      expect(loaded.structuredContent).toMatchObject({
        advisory: { kevCves: [] },
        kevFreshness: { stale: false },
        vulnerabilities: [
          {
            cve: 'CVE-2014-0001',
            maxScore: 7.8,
            maxSeverity: 'HIGH',
            severityDerived: true,
            inKev: false,
            remediationCategories: ['mitigation', 'vendor_fix'],
          },
        ],
      });
      expect(loaded.structuredContent).not.toHaveProperty('notice');
      expect(contentText(loaded)).toContain('**In KEV (0):** none of its CVEs');
      expect(contentText(loaded)).toContain('**In KEV:** no');
    });

    it('combines vulnerabilityDetail "summary" with explicit sections, empty sections, productIds + cves, and stale KEV freshness', async () => {
      await seedMirror([
        {
          name: 'CSAF-develop/csaf_files/OT/white/2026/icsa-26-260-07.json',
          data: JSON.stringify(FULL_ADVISORY),
        },
      ]);
      await loadKev(['CVE-2026-12345']);

      /* Simulate a failed refresh so the held KEV snapshot becomes stale (403 is non-retryable). */
      const failedRefresh = createFetchMock([
        { match: KEV_FEED_URL, respond: new Response(null, { status: 403 }) },
      ]);
      failedRefresh.install();
      try {
        await getKevCatalog().refresh(createMockContext());
      } finally {
        failedRefresh.restore();
      }

      const withExplicitSections = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['summary', 'vulnerabilities'],
        vulnerabilityDetail: 'summary',
      });
      expect(withExplicitSections.isError).toBeFalsy();
      expect(withExplicitSections.structuredContent).toMatchObject({
        summary: { sectors: expect.any(Array) },
        kevFreshness: { stale: true },
        vulnerabilities: [
          {
            cve: 'CVE-2026-12345',
            maxScore: 9.8,
            maxSeverity: 'CRITICAL',
            inKev: true,
            remediationCategories: ['vendor_fix'],
          },
        ],
      });
      expect(contentText(withExplicitSections)).toContain('stale: yes');
      expect(contentText(withExplicitSections)).toContain('The latest check failed.');

      const emptySections = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: [],
        vulnerabilityDetail: 'summary',
      });
      expect(emptySections.isError).toBeFalsy();
      expect(emptySections.structuredContent).not.toHaveProperty('summary');
      expect(emptySections.structuredContent).toMatchObject({
        vulnerabilities: [{ cve: 'CVE-2026-12345', remediationCategories: ['vendor_fix'] }],
      });

      const rejectedWithProducts = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        sections: ['products'],
        productIds: ['CSAFPID-0001'],
        vulnerabilityDetail: 'summary',
      });
      expect(rejectedWithProducts.isError).toBe(true);
      expect(rejectedWithProducts.structuredContent).toMatchObject({
        error: { data: { reason: 'vulnerability_detail_needs_vulnerabilities_section' } },
      });

      const combinedAll = await runToolContract(getAdvisoryTool, {
        advisoryId: 'ICSA-26-260-07',
        productIds: ['CSAFPID-0001'],
        cves: ['CVE-2026-12345'],
        vulnerabilityDetail: 'summary',
      });
      expect(combinedAll.isError).toBeFalsy();
      expect(combinedAll.structuredContent).toMatchObject({
        productScoped: true,
        products: { shownProducts: 1 },
        vulnerabilities: [
          {
            cve: 'CVE-2026-12345',
            maxScore: 9.8,
            maxSeverity: 'CRITICAL',
            inKev: true,
            remediationCategories: ['vendor_fix'],
          },
        ],
      });

      expect(
        getAdvisoryTool.input.safeParse({
          advisoryId: 'ICSA-26-260-07',
          vulnerabilityDetail: 'compact',
        }).success,
      ).toBe(false);
    });
  });
});
