/**
 * @fileoverview Tests for pure CSAF normalization — advisory-ID handling,
 * product-tree flattening, CVSS scoring, attribution, the `changes.csv` parser,
 * and the FTS5 `MATCH` and substring `GLOB` builders. No network, no database.
 * @module tests/services/csaf-mirror/normalize.test
 */

import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { describe, expect, it } from 'vitest';
import {
  ADVISORY_ID_PATTERN,
  advisoryIdDate,
  advisorySeries,
  advisoryWebUrl,
  buildAttribution,
  computeMaxCvss,
  flattenProductTree,
  isCsafSourcePath,
  normalizeAdvisory,
  normalizeAdvisoryId,
  parseChangesCsv,
  readScores,
  toFtsMatch,
  toMirrorRow,
  toSubstringGlob,
} from '@/services/csaf-mirror/normalize.js';
import { MAX_SEARCH_TEXT_LENGTH } from '@/services/search-text.js';
import {
  buildOversizedAdvisory,
  FULL_ADVISORY,
  GROUPED_ADVISORY,
  REPUBLISHED_ADVISORY,
  SPARSE_ADVISORY,
} from '../../fixtures/csaf-documents.js';
import { bestMsBySize } from '../../helpers/linear-time.js';

describe('normalizeAdvisoryId', () => {
  it('keeps unresolved group references without inventing product IDs', () => {
    const raw = { ...GROUPED_ADVISORY, product_tree: {} };
    const entry = normalizeAdvisory(raw, '2026/icsa-26-260-07.json')?.vulnerabilities[0];
    expect(entry?.flags).toEqual([
      { label: 'component_not_present', productIds: [], groupIds: ['second', 'missing', 'first'] },
    ]);
    expect(entry?.remediations[0]?.productIds).toEqual(['D', 'A']);
  });

  it('always writes empty flags and threats when neither exists upstream', () => {
    expect(
      normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')?.vulnerabilities[0],
    ).toMatchObject({ flags: [], threats: [] });
  });
  it('resolves grouped remediation applicability in definition order after direct IDs', () => {
    const entry = normalizeAdvisory(GROUPED_ADVISORY, '2026/icsa-26-260-07.json')
      ?.vulnerabilities[0];
    expect(entry?.remediations[0]).toMatchObject({
      productIds: ['D', 'A', 'B', 'C'],
      groupIds: ['second', 'missing', 'first'],
    });
  });

  it('retains flags and threats with shared applicability and verbatim text', () => {
    const entry = normalizeAdvisory(GROUPED_ADVISORY, '2026/icsa-26-260-07.json')
      ?.vulnerabilities[0];
    expect(entry).toMatchObject({
      flags: [
        {
          label: 'component_not_present',
          productIds: ['A', 'B', 'C'],
          groupIds: ['second', 'missing', 'first'],
        },
      ],
      threats: [
        {
          category: 'impact',
          details: 'No <component> or *execution*.',
          productIds: ['D', 'A', 'B', 'C'],
          groupIds: ['second', 'first'],
        },
      ],
    });
  });
  it('preserves direct-only remediation order and duplicates without group references', () => {
    const raw = {
      ...FULL_ADVISORY,
      vulnerabilities: [
        {
          cve: 'CVE-2026-12345',
          remediations: [{ category: 'vendor_fix', details: 'Fix', product_ids: ['B', 'A', 'B'] }],
        },
      ],
    };
    expect(
      normalizeAdvisory(raw, '2026/icsa-26-260-07.json')?.vulnerabilities[0]?.remediations,
    ).toEqual([{ category: 'vendor_fix', details: 'Fix', productIds: ['B', 'A', 'B'] }]);
  });
  it('characterizes empty product trees without manufacturing definitions', () => {
    expect(
      flattenProductTree({ relationships: [{ product_reference: 'missing' }] }).productCount,
    ).toBe(0);
  });

  it('preserves standalone and relationship definitions once per ID after nested branches', () => {
    const products = flattenProductTree({
      branches: [
        {
          category: 'vendor',
          name: 'Vendor',
          branches: [
            {
              category: 'product_name',
              name: 'Device',
              branches: [
                {
                  category: 'product_version',
                  name: '1',
                  product: { product_id: 'base', name: 'Device 1' },
                },
              ],
            },
          ],
        },
      ],
      full_product_names: [
        { product_id: 'standalone', name: 'Standalone' },
        { product_id: 'base', name: 'Device 1' },
      ],
      relationships: [
        {
          category: 'installed_on',
          product_reference: 'standalone',
          relates_to_product_reference: 'missing',
          full_product_name: { product_id: 'combined', name: 'Standalone on missing' },
        },
      ],
    });
    const rows = products.vendors.flatMap((v) => v.products.flatMap((p) => p.versions));
    expect(rows.map((r) => r.productId)).toEqual(['base', 'standalone', 'combined']);
    expect(products.productCount).toBe(3);
    expect(rows[2]).toMatchObject({
      name: 'Standalone on missing',
      relationshipCategory: 'installed_on',
      productReference: 'standalone',
      relatesToProductReference: 'missing',
    });
  });
  it('uppercases, trims, and strips a trailing .json', () => {
    expect(normalizeAdvisoryId('  icsa-26-260-07.json  ')).toBe('ICSA-26-260-07');
  });

  it('is idempotent on an already-normalized ID', () => {
    expect(normalizeAdvisoryId('ICSA-16-231-01-0')).toBe('ICSA-16-231-01-0');
  });

  it('uppercases a lowercase revision suffix and strips an uppercase extension', () => {
    expect(normalizeAdvisoryId('\ticsa-10-316-01a.JSON\n')).toBe('ICSA-10-316-01A');
  });
});

describe('ADVISORY_ID_PATTERN', () => {
  it('carries no regex flag, since JSON Schema has none to carry it', () => {
    expect(ADVISORY_ID_PATTERN.flags).toBe('');
  });

  it.each([
    'ICSA-26-260-07',
    'ICSA-10-316-01A',
    'ICSA-10-316-01F',
    'ICSA-16-231-01-0',
    'ICSMA-19-253-02',
  ])('matches the canonical form %s', (advisoryId) => {
    expect(ADVISORY_ID_PATTERN.test(advisoryId)).toBe(true);
    expect(new RegExp(ADVISORY_ID_PATTERN.source).test(advisoryId)).toBe(true);
  });

  it.each([
    'icsa-26-260-07',
    'ICSA-10-316-01a',
    'ICSM-19-253-02',
    'ICSA-26-260-07.json',
    ' ICSA-26-260-07',
  ])('rejects the non-canonical %j', (advisoryId) => {
    expect(ADVISORY_ID_PATTERN.test(advisoryId)).toBe(false);
  });

  it('matches every ID normalizeAdvisory stores for the fixture documents', () => {
    for (const [raw, path] of [
      [FULL_ADVISORY, '2026/icsa-26-260-07.json'],
      [SPARSE_ADVISORY, '2014/icsa-14-035-01.json'],
      [REPUBLISHED_ADVISORY, '2025/icsa-25-100-02.json'],
    ] as const) {
      const advisoryId = normalizeAdvisory(raw, path)?.advisory.advisoryId ?? '';
      expect(ADVISORY_ID_PATTERN.test(advisoryId), advisoryId).toBe(true);
    }
  });
});

describe('advisoryIdDate', () => {
  it.each([
    ['ICSA-26-265-09', '2026-09-22'],
    ['ICSMA-26-253-02', '2026-09-10'],
    ['ICSA-10-316-01A', '2010-11-12'],
    ['ICSA-16-231-01-0', '2016-08-18'],
    ['ICSA-26-001-01', '2026-01-01'],
    ['ICSA-24-366-01', '2024-12-31'],
    ['ICSA-26-365-01', '2026-12-31'],
  ])('reads %s as 20YY plus day-of-year: %s', (advisoryId, date) => {
    expect(advisoryIdDate(advisoryId)).toBe(date);
  });

  it.each(['ICSA-26-366-01', 'ICSA-26-000-01', 'ICSA-24-367-01', 'ICSA-26-999-01', 'not-an-id'])(
    'returns null for %s, whose day is out of range for its year or which is no ID',
    (advisoryId) => {
      expect(advisoryIdDate(advisoryId)).toBeNull();
    },
  );
});

describe('advisorySeries / advisoryWebUrl', () => {
  it('classifies ICSMA vs ICSA by prefix', () => {
    expect(advisorySeries('ICSMA-26-253-02')).toBe('ICSMA');
    expect(advisorySeries('ICSA-26-260-07')).toBe('ICSA');
  });

  it('builds the medical-advisory web path for ICSMA', () => {
    expect(advisoryWebUrl('ICSMA-26-253-02')).toBe(
      'https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-253-02',
    );
  });

  it('builds the ICS-advisory web path for ICSA', () => {
    expect(advisoryWebUrl('ICSA-26-260-07')).toBe(
      'https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-07',
    );
  });
});

describe('flattenProductTree', () => {
  it('flattens vendor → product → versions and keeps the CSAFPID token', () => {
    const result = flattenProductTree(FULL_ADVISORY.product_tree);
    expect(result.vendorCount).toBe(1);
    expect(result.productCount).toBe(2);
    expect(result.shownProducts).toBe(2);
    expect(result.truncated).toBeUndefined();
    const vendor = result.vendors[0];
    expect(vendor?.name).toBe('Acme Industries');
    expect(vendor?.products[0]?.name).toBe('Widget Controller X200');
    expect(vendor?.products[0]?.versions).toEqual([
      {
        kind: 'product_version_range',
        value: 'prior to 2.4.1',
        name: 'Widget Controller X200',
        productId: 'CSAFPID-0001',
      },
      {
        kind: 'product_version',
        value: '2.4.1',
        name: 'Widget Controller X200',
        productId: 'CSAFPID-0002',
      },
    ]);
  });

  it('keeps every flattened version row of a 585-leaf, multi-level tree — no cap, no truncation flag', () => {
    /* Three vendors, each vendor → product_family → product_name → product_version,
     * sized to the largest advisory in the corpus (585 leaves). */
    const vendorSizes = [300, 200, 85];
    let id = 0;
    const tree = {
      branches: vendorSizes.map((size, vendorIndex) => ({
        category: 'vendor',
        name: `Vendor ${vendorIndex}`,
        branches: [
          {
            category: 'product_family',
            name: `Family ${vendorIndex}`,
            branches: Array.from({ length: size }, (_, productIndex) => {
              const productId = `CSAFPID-${id++}`;
              return {
                category: 'product_name',
                name: `V${vendorIndex} Product ${productIndex}`,
                branches: [
                  {
                    category: 'product_version',
                    name: `1.${productIndex}`,
                    product: {
                      name: `V${vendorIndex} Product ${productIndex} 1.${productIndex}`,
                      product_id: productId,
                    },
                  },
                ],
              };
            }),
          },
        ],
      })),
    };

    const result = flattenProductTree(tree);
    expect(result.productCount).toBe(585);
    expect(result.shownProducts).toBe(585);
    expect(result.truncated).toBeUndefined();
    expect(result.vendorCount).toBe(3);
    expect(result.vendors.map((vendor) => vendor.products.length)).toEqual(vendorSizes);

    /* The last leaf — past any former row cap — is reachable with its full path. */
    const last = result.vendors[2]?.products[84];
    expect(last).toEqual({
      name: 'V2 Product 84',
      family: 'Family 2',
      versions: [
        {
          kind: 'product_version',
          value: '1.84',
          name: 'V2 Product 84 1.84',
          productId: 'CSAFPID-584',
        },
      ],
    });
    const productIds = result.vendors.flatMap((vendor) =>
      vendor.products.flatMap((product) => product.versions.map((version) => version.productId)),
    );
    expect(new Set(productIds).size).toBe(585);
  });

  it('indexes every product name in productsText, including those past row 200', () => {
    const branches = Array.from({ length: 250 }, (_, index) => ({
      category: 'product_name',
      name: `Product ${index}`,
      product: { name: `Product ${index}`, product_id: `CSAFPID-${index}` },
    }));
    const raw = {
      ...FULL_ADVISORY,
      product_tree: { branches: [{ category: 'vendor', name: 'BigVendor', branches }] },
    };
    const doc = normalizeAdvisory(raw, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const row = toMirrorRow(doc, '2026/icsa-26-260-07.json');
    expect(row.productCount).toBe(250);
    expect(String(row.productsText).split(' | ')).toHaveLength(250);
    expect(row.productsText).toContain('Product 249');
  });

  it('returns an empty products block for a non-object product tree', () => {
    const result = flattenProductTree(undefined);
    expect(result).toEqual({ vendorCount: 0, productCount: 0, vendors: [], shownProducts: 0 });
  });
});

describe('readScores / computeMaxCvss', () => {
  it('reads a cvss_v3 score with an upstream baseSeverity, not derived', () => {
    const vulnerability = FULL_ADVISORY.vulnerabilities[0] as unknown as Record<string, unknown>;
    const scores = readScores(vulnerability);
    expect(scores).toEqual([
      {
        version: '3.1',
        baseScore: 9.8,
        baseSeverity: 'CRITICAL',
        severityDerived: false,
        vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        productIds: ['CSAFPID-0001'],
      },
    ]);
  });

  it('derives the band for a cvss_v2 score, which never carries baseSeverity upstream', () => {
    const vulnerability = SPARSE_ADVISORY.vulnerabilities[0] as unknown as Record<string, unknown>;
    const scores = readScores(vulnerability);
    expect(scores).toEqual([
      {
        version: '2.0',
        baseScore: 7.8,
        baseSeverity: 'HIGH',
        severityDerived: true,
        vectorString: 'AV:N/AC:L/Au:N/C:N/I:N/A:C',
        productIds: ['CSAFPID-LEG-1'],
      },
    ]);
  });

  it('returns an empty score list for a vulnerability with no scores[]', () => {
    const vulnerability = SPARSE_ADVISORY.vulnerabilities[1] as unknown as Record<string, unknown>;
    expect(readScores(vulnerability)).toEqual([]);
  });

  it('computeMaxCvss returns undefined when no vulnerability carries a score', () => {
    expect(
      computeMaxCvss([
        {
          cve: 'CVE-2020-0000',
          scores: [],
          remediations: [],
          notes: [],
          productStatus: { known_affected: [], fixed: [], known_not_affected: [], recommended: [] },
        },
      ]),
    ).toBeUndefined();
  });

  it('computeMaxCvss picks the highest baseScore across all vulnerabilities', () => {
    const max = computeMaxCvss([
      {
        cve: 'CVE-2020-0001',
        scores: [
          {
            version: '3.1',
            baseScore: 5.0,
            baseSeverity: 'MEDIUM',
            severityDerived: false,
            vectorString: '',
            productIds: [],
          },
        ],
        remediations: [],
        notes: [],
        productStatus: { known_affected: [], fixed: [], known_not_affected: [], recommended: [] },
      },
      {
        cve: 'CVE-2020-0002',
        scores: [
          {
            version: '3.1',
            baseScore: 9.1,
            baseSeverity: 'CRITICAL',
            severityDerived: false,
            vectorString: '',
            productIds: [],
          },
        ],
        remediations: [],
        notes: [],
        productStatus: { known_affected: [], fixed: [], known_not_affected: [], recommended: [] },
      },
    ]);
    expect(max).toEqual({
      score: 9.1,
      severity: 'CRITICAL',
      version: '3.1',
      severityDerived: false,
    });
  });
});

describe('buildAttribution', () => {
  it('cites CISA directly for a coordinator-authored advisory', () => {
    const attribution = buildAttribution(
      'CISA',
      'coordinator',
      'https://example.test/doc.json',
      [],
    );
    expect(attribution).toContain('Authored by CISA');
    expect(attribution).toContain('publisher category: coordinator');
    expect(attribution).not.toContain('vendor');
  });

  it('names the originating vendor and its own text for a republication', () => {
    const attribution = buildAttribution(
      'Contoso PLC Co.',
      'other',
      'https://example.test/doc.json',
      [{ number: '1.0', date: '2025-04-10', summary: 'CISA republication of vendor advisory.' }],
    );
    expect(attribution).toContain('Republished by Contoso PLC Co.');
    expect(attribution).toContain("the vendor's own");
    expect(attribution).toContain(
      'Revision history records: "CISA republication of vendor advisory."',
    );
  });
});

describe('normalizeAdvisory — whole document', () => {
  it.each(['4.0', 'v4-0'])('reads an exact vector from FIRST /%s', (path) => {
    const vector = 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
    const doc = normalizeAdvisory(
      {
        ...FULL_ADVISORY,
        vulnerabilities: [
          {
            ...FULL_ADVISORY.vulnerabilities[0],
            references: [{ url: `https://www.first.org/cvss/calculator/${path}#${vector}` }],
          },
        ],
      },
      '2026/icsa-26-260-07.json',
    );
    expect(doc?.vulnerabilities[0]?.cvssV4Vector).toBe(vector);
    expect(doc && toMirrorRow(doc, '2026/icsa-26-260-07.json').maxCvss).toBe(9.8);
  });

  it('preserves document notes in source order with literal whitespace and optional title', () => {
    const notes = [
      { category: 'general', title: 'Workarounds', text: '  Use a VPN. \n\nKeep it patched.\n' },
      { category: 'general', text: 'Leave this one untitled.' },
      { category: 'general', title: 'Workarounds', text: 'Keep network access limited.' },
    ];
    const raw = { ...FULL_ADVISORY, document: { ...FULL_ADVISORY.document, notes } };
    const doc = normalizeAdvisory(raw, '2026/icsa-26-260-07.json');
    expect(doc).toHaveProperty('notes', notes);
  });

  it('derives legacy narrative fields with trimmed text and folded titles', () => {
    const raw = {
      ...FULL_ADVISORY,
      document: {
        ...FULL_ADVISORY.document,
        notes: [
          { category: 'general', title: '  Risk  Evaluation ', text: '  Assess the risk. \n' },
        ],
      },
      vulnerabilities: [
        {
          ...FULL_ADVISORY.vulnerabilities[0],
          notes: [{ category: 'general', text: '  A note.  ' }],
        },
      ],
    };
    const doc = normalizeAdvisory(raw, '2026/icsa-26-260-07.json');
    expect(doc?.summary.riskEvaluation).toBe('Assess the risk.');
    expect(doc?.vulnerabilities[0]?.notes).toEqual([{ category: 'general', text: 'A note.' }]);
  });

  it('preserves vulnerability references and projects one distinct FIRST v4 vector', () => {
    const vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N';
    const calculator = 'https://www.first.org/cvss/calculator/4-0#';
    const references = [
      {
        category: 'external',
        summary: '  www.cve.org  ',
        url: ' https://www.cve.org/CVERecord?id=CVE-2026-95102 ',
      },
      { category: 'external', summary: '', url: calculator + vector },
      {
        category: 'external',
        url: `https://www.first.org/cvss/calculator/4.0#${encodeURIComponent(vector)}`,
      },
      {
        category: 'external',
        url: 'https://www.first.org.example/cvss/calculator/4-0#CVSS:4.0/AV:L',
      },
      { category: 'external', url: 'http://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:L' },
      { category: 'external', url: 'https://www.first.org/cvss/calculator/3.1#CVSS:4.0/AV:L' },
      { category: 'external', url: 'https://www.first.org/cvss/calculator/v4-0#CVSS:4.0/AV:%XX' },
    ];
    const normalize = (refs: typeof references) =>
      normalizeAdvisory(
        {
          ...FULL_ADVISORY,
          vulnerabilities: [{ ...FULL_ADVISORY.vulnerabilities[0], references: refs }],
        },
        '2026/icsa-26-260-07.json',
      )?.vulnerabilities[0];
    expect(normalize(references)).toMatchObject({
      references,
      cvssV4Vector: vector,
      scores: [{ version: '3.1', baseScore: 9.8 }],
    });
    const ambiguous = [
      ...references,
      {
        category: 'external',
        url: `https://www.first.org/cvss/calculator/v4-0#${vector.replace('AV:N', 'AV:L')}`,
      },
    ];
    expect(normalize(ambiguous)?.references).toEqual(ambiguous);
    expect(normalize(ambiguous)?.cvssV4Vector).toBeUndefined();
    expect(normalize([])?.references).toEqual([]);
  });
  it('sets published from advisoryIdDate and preserves tracking.initial_release_date in initialReleaseDate', () => {
    const withDates = (
      id: string,
      initialReleaseDate: string,
      currentReleaseDate: string,
      category: 'coordinator' | 'other' = 'other',
    ) => ({
      ...FULL_ADVISORY,
      document: {
        ...FULL_ADVISORY.document,
        publisher: { name: category === 'other' ? 'Vendor Co' : 'CISA', category },
        tracking: {
          ...FULL_ADVISORY.document.tracking,
          id,
          initial_release_date: initialReleaseDate,
          current_release_date: currentReleaseDate,
        },
      },
    });
    const vendorRepublished = normalizeAdvisory(
      withDates('ICSA-26-316-02', '2026-10-30T00:00:00.000000Z', '2026-11-12T07:00:00.000000Z'),
      '2026/icsa-26-316-02.json',
    );
    expect(vendorRepublished?.advisory.published).toBe('2026-11-12');
    expect(vendorRepublished?.advisory.initialReleaseDate).toBe('2026-10-30T00:00:00.000000Z');
    expect(vendorRepublished?.advisory.revised).toBe('2026-11-12T07:00:00.000000Z');
    const row = toMirrorRow(vendorRepublished!, '2026/icsa-26-316-02.json');
    expect(row.published).toBe('2026-11-12');
    expect(row.initialReleaseDate).toBe('2026-10-30T00:00:00.000000Z');

    // published > revised on a republished vendor advisory (ICSA-25-182-02).
    const publishedAfterRevised = normalizeAdvisory(
      withDates('ICSA-25-182-02', '2023-11-28T07:00:00.000000Z', '2023-12-05T07:00:00.000000Z'),
      '2025/icsa-25-182-02.json',
    );
    expect(publishedAfterRevised?.advisory.published).toBe('2025-07-01');
    expect(publishedAfterRevised?.advisory.initialReleaseDate).toBe('2023-11-28T07:00:00.000000Z');
    expect(publishedAfterRevised?.advisory.revised).toBe('2023-12-05T07:00:00.000000Z');
    expect(
      publishedAfterRevised!.advisory.published > publishedAfterRevised!.advisory.revised,
    ).toBe(true);

    // Pre-2020 coordinator advisory whose CSAF initial_release_date shifted by months.
    const coordinatorShifted = normalizeAdvisory(
      withDates(
        'ICSA-14-058-02',
        '2014-11-30T07:00:00.000000Z',
        '2025-06-09T19:43:40.210642Z',
        'coordinator',
      ),
      '2014/icsa-14-058-02.json',
    );
    expect(coordinatorShifted?.advisory.published).toBe('2014-02-27');
    expect(coordinatorShifted?.advisory.initialReleaseDate).toBe('2014-11-30T07:00:00.000000Z');

    // Out-of-range ID day falls back to tracking.initial_release_date.
    const fallback = normalizeAdvisory(
      withDates('ICSA-26-366-01', '2026-12-31T00:00:00.000000Z', '2026-12-31T00:00:00.000000Z'),
      '2026/icsa-26-366-01.json',
    );
    expect(fallback?.advisory.published).toBe('2026-12-31T00:00:00.000000Z');
    expect(fallback?.advisory.initialReleaseDate).toBe('2026-12-31T00:00:00.000000Z');

    // Missing tracking.initial_release_date yields empty string, with ID date still used when valid.
    const { initial_release_date: _drop, ...trackingWithoutInitial } =
      FULL_ADVISORY.document.tracking;
    const missingInitial = normalizeAdvisory(
      {
        ...FULL_ADVISORY,
        document: {
          ...FULL_ADVISORY.document,
          tracking: { ...trackingWithoutInitial, id: 'ICSA-26-316-02' },
        },
      },
      '2026/icsa-26-316-02.json',
    );
    expect(missingInitial?.advisory.published).toBe('2026-11-12');
    expect(missingInitial?.advisory.initialReleaseDate).toBe('');

    const missingBoth = normalizeAdvisory(
      {
        ...FULL_ADVISORY,
        document: {
          ...FULL_ADVISORY.document,
          tracking: { ...trackingWithoutInitial, id: 'ICSA-26-366-01' },
        },
      },
      '2026/icsa-26-366-01.json',
    );
    expect(missingBoth?.advisory.published).toBe('');
    expect(missingBoth?.advisory.initialReleaseDate).toBe('');
  });

  it('normalizes a full advisory: header, summary, products, vulnerabilities, sectors', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    expect(doc).not.toBeNull();
    expect(doc?.advisory.advisoryId).toBe('ICSA-26-260-07');
    expect(doc?.advisory.series).toBe('ICSA');
    expect(doc?.advisory.publisherCategory).toBe('coordinator');
    expect(doc?.advisory.url).toBe(
      'https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-07',
    );
    expect(doc?.summary.sectors).toEqual([
      'Energy',
      'Healthcare and Public Health',
      'Water and Wastewater Systems',
    ]);
    expect(doc?.summary.sectorsRaw).toBe(
      'Water and Wastewater Systems, Energy, and Healthcare and Public Health',
    );
    expect(doc?.products.vendorCount).toBe(1);
    expect(doc?.vulnerabilities).toHaveLength(1);
    expect(doc?.vulnerabilities[0]?.cve).toBe('CVE-2026-12345');
    expect(doc?.vulnerabilities[0]?.scores[0]?.baseScore).toBe(9.8);
    expect(doc?.revisionHistory).toHaveLength(2);
    expect(doc?.acknowledgments).toEqual([
      {
        organization: 'Acme Security Team',
        names: ['Jane Researcher'],
        summary: 'for reporting this issue',
      },
    ]);
  });

  it('normalizes a sparse pre-2017 advisory with no sector note and a scoreless vulnerability', () => {
    const doc = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json');
    expect(doc?.summary.sectors).toEqual([]);
    expect(doc?.summary.sectorsRaw).toBeUndefined();
    expect(doc?.vulnerabilities[1]?.scores).toEqual([]);
  });

  it('returns null for a document with no tracking.id', () => {
    const doc = normalizeAdvisory({ document: { tracking: {} } }, 'nowhere.json');
    expect(doc).toBeNull();
  });

  it('returns null for a non-object input', () => {
    expect(normalizeAdvisory(null, 'nowhere.json')).toBeNull();
    expect(normalizeAdvisory('not an object', 'nowhere.json')).toBeNull();
  });

  it('ignores an off-host self reference and composes the cisa.gov URL instead', () => {
    const doc = normalizeAdvisory(
      {
        document: {
          title: 'Off-host self reference',
          tracking: { id: 'ICSA-26-260-09' },
          references: [
            {
              category: 'self',
              url: 'https://attacker.example/news-events/ics-advisories/icsa-26-260-09',
            },
          ],
        },
      },
      '2026/icsa-26-260-09.json',
    );

    expect(doc?.advisory.url).toBe(
      'https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-09',
    );
  });

  it('keeps a self reference served from cisa.gov', () => {
    const doc = normalizeAdvisory(
      {
        document: {
          title: 'Legacy self reference path',
          tracking: { id: 'ICSA-16-231-01-0' },
          references: [
            {
              category: 'self',
              url: 'https://www.cisa.gov/news-events/ics-advisories/icsa-16-231-01-0-legacy',
            },
          ],
        },
      },
      '2016/icsa-16-231-01-0.json',
    );

    expect(doc?.advisory.url).toBe(
      'https://www.cisa.gov/news-events/ics-advisories/icsa-16-231-01-0-legacy',
    );
  });
});

describe('toMirrorRow', () => {
  it('projects the normalized document into the flat search row', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const row = toMirrorRow(doc, '2026/icsa-26-260-07.json');
    expect(row.advisoryId).toBe('ICSA-26-260-07');
    expect(row.vendorsText).toBe('Acme Industries');
    expect(row.cveCount).toBe(1);
    expect(row.maxCvss).toBe(9.8);
    expect(row.maxCvssSeverity).toBe('CRITICAL');
    expect(row.sectorsText).toBe(
      'Energy | Healthcare and Public Health | Water and Wastewater Systems',
    );
    expect(row.published).toBe('2026-09-17');
    expect(row.initialReleaseDate).toBe('2026-09-17T12:00:00.000000Z');
    expect(typeof row.document).toBe('string');
    expect(JSON.parse(row.document as string)).toMatchObject({
      advisory: { advisoryId: 'ICSA-26-260-07' },
    });
  });
});

describe('parseChangesCsv', () => {
  it('parses the quoted-microsecond form (OT/VA distributions)', () => {
    const rows = parseChangesCsv(
      '"2026/icsa-26-260-07.json","2026-09-17T06:00:00.000000Z"\n"2026/icsa-26-260-08.json","2026-09-16T00:00:00.000000Z"',
    );
    expect(rows).toEqual([
      { path: '2026/icsa-26-260-07.json', timestamp: '2026-09-17T06:00:00.000000Z' },
      { path: '2026/icsa-26-260-08.json', timestamp: '2026-09-16T00:00:00.000000Z' },
    ]);
  });

  it('parses the unquoted-second form (IT distribution)', () => {
    const rows = parseChangesCsv('2026/va-26-260-01.json,2026-09-17T06:00:00Z');
    expect(rows).toEqual([{ path: '2026/va-26-260-01.json', timestamp: '2026-09-17T06:00:00Z' }]);
  });

  it('skips blank lines and ignores a row with no comma', () => {
    const rows = parseChangesCsv(
      '\n"2026/icsa-26-001-01.json","2026-01-01T00:00:00Z"\n\nmalformed-line-no-comma\n',
    );
    expect(rows).toEqual([{ path: '2026/icsa-26-001-01.json', timestamp: '2026-01-01T00:00:00Z' }]);
  });

  it('returns an empty array for an empty manifest', () => {
    expect(parseChangesCsv('')).toEqual([]);
  });

  it('drops a manifest row whose path escapes the distribution directory', () => {
    const rows = parseChangesCsv(
      [
        '"../../../../.github/workflows/release.json","2026-01-01T00:00:00Z"',
        '"2026/../../../etc/passwd.json","2026-01-01T00:00:00Z"',
        '"2026/icsa-26-001-01.json","2026-01-01T00:00:00Z"',
      ].join('\n'),
    );
    expect(rows).toEqual([{ path: '2026/icsa-26-001-01.json', timestamp: '2026-01-01T00:00:00Z' }]);
  });

  it('drops a manifest row carrying a scheme, a query, or a fragment', () => {
    const rows = parseChangesCsv(
      [
        '"https://evil.example/payload.json","2026-01-01T00:00:00Z"',
        '"2026/icsa-26-001-01.json?token=leak","2026-01-01T00:00:00Z"',
        '"2026/icsa-26-001-01.json#frag","2026-01-01T00:00:00Z"',
      ].join('\n'),
    );
    expect(rows).toEqual([]);
  });
});

describe('isCsafSourcePath', () => {
  it('accepts the year/filename.json shape every distribution publishes', () => {
    expect(isCsafSourcePath('2026/icsa-26-260-07.json')).toBe(true);
    expect(isCsafSourcePath('2019/icsma-19-253-02.json')).toBe(true);
    expect(isCsafSourcePath('2026/va-26-260-01.json')).toBe(true);
  });

  it('rejects traversal, extra segments, and non-JSON names', () => {
    expect(isCsafSourcePath('../2026/icsa-26-260-07.json')).toBe(false);
    expect(isCsafSourcePath('2026/../icsa-26-260-07.json')).toBe(false);
    expect(isCsafSourcePath('2026/sub/icsa-26-260-07.json')).toBe(false);
    expect(isCsafSourcePath('icsa-26-260-07.json')).toBe(false);
    expect(isCsafSourcePath('2026/icsa-26-260-07.json.asc')).toBe(false);
    expect(isCsafSourcePath('')).toBe(false);
  });
});

describe('toFtsMatch', () => {
  it('AND-combines canonically sorted singular/plural OR groups for pure ASCII words', () => {
    expect(toFtsMatch('acme widget')).toBe('("acme" OR "acmes") AND ("widget" OR "widgets")');
    expect(toFtsMatch('infusion pumps')).toBe(
      '("infusion" OR "infusions") AND ("pump" OR "pumps")',
    );
    expect(toFtsMatch('Infusion PUMP')).toBe(toFtsMatch('infusion pumps'));
    expect(toFtsMatch('buffer overflows')).toBe(toFtsMatch('buffer overflow'));
    expect(toFtsMatch('databases')).toBe('("database" OR "databases")');
    expect(toFtsMatch('bypasses')).toBe('("bypass" OR "bypasses")');
    expect(toFtsMatch('protective relays')).toBe(toFtsMatch('protective relay'));
  });

  it('keeps unpaired non-plurals and identifiers single-quoted', () => {
    expect(toFtsMatch('http https window windows bios rtos dtls fips news')).toBe(
      '"http" AND "https" AND "window" AND "windows" AND "bios" AND "rtos" AND "dtls" AND "fips" AND "news"',
    );
    expect(toFtsMatch('S7-1500 CPU 1507S SSA-045512 Genesis64')).toBe(
      '"S7-1500" AND ("cpu" OR "cpus") AND "1507S" AND "SSA-045512" AND "Genesis64"',
    );
    expect(toFtsMatch('UPS DCS SIS')).toBe('"ups" AND "dcs" AND "sis"');
  });

  it('neutralizes FTS5 operators embedded in caller input', () => {
    expect(toFtsMatch('acme* OR "widget" NEAR/2 evil')).toBe(
      '"acme*" AND "OR" AND ("widget" OR "widgets") AND "NEAR/2" AND ("evil" OR "evils")',
    );
    expect(toFtsMatch('infusion (pumps) AND NOT "relays"')).toBe(
      '("infusion" OR "infusions") AND "(pumps)" AND ("and" OR "ands") AND ("not" OR "nots") AND ("relay" OR "relays")',
    );
    expect(toFtsMatch('pump:relays')).toBe('"pump:relays"');
  });

  it.each([
    ['whitespace', '   '],
    ['bare quotes', '""'],
    ['quotes and whitespace', ' "" "" '],
    ['punctuation only', '-- !! /'],
  ])('throws empty_search_text when %s leaves no searchable token', (_label, input) => {
    let thrown: unknown;
    try {
      toFtsMatch(input);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toMatchObject({
      code: JsonRpcErrorCode.ValidationError,
      data: { reason: 'empty_search_text', field: 'q', recovery: { hint: expect.any(String) } },
    });
  });

  it('drops a token with no letter or digit instead of letting it zero out the AND', () => {
    /* FTS5's unicode61 tokenizer reads `--` as no token at all, and an empty
     * phrase in an AND chain matches nothing. */
    expect(toFtsMatch('siemens -- s7')).toBe('("siemen" OR "siemens") AND "s7"');
    expect(toFtsMatch('s7-1500 «»')).toBe('"s7-1500"');
  });

  it('keeps non-ASCII letters and digits as searchable tokens', () => {
    expect(toFtsMatch('Schneider Électrique ２')).toBe(
      '("schneider" OR "schneiders") AND "Électrique" AND "２"',
    );
  });

  it('rejects a query past the search-text ceiling rather than building the expression', () => {
    const oversized = 'siemens '.repeat(MAX_SEARCH_TEXT_LENGTH);
    expect(() => toFtsMatch(oversized)).toThrow(/characters/);
  });

  it('accepts a query exactly at the ceiling, including 128 3-letter words', () => {
    expect(() => toFtsMatch('a'.repeat(MAX_SEARCH_TEXT_LENGTH))).not.toThrow();
    const worstCase = `${'aaa '.repeat(127)}aaa`;
    expect(worstCase).toHaveLength(511);
    const expr = toFtsMatch(worstCase);
    expect(expr.split(' AND ')).toHaveLength(128);
  });
});

describe('toSubstringGlob', () => {
  it.each([
    ['ASCII, lowered to meet LOWER()', 'SIEMENS ag', '*siemens ag*'],
    ['a non-ASCII capital, as a class of both forms', 'GeutebrÃ¼ck', '*geutebr[Ãã]¼ck*'],
    ['a non-ASCII lowercase letter, as a class of both forms', 'ü', '*[Üü]*'],
    ['a letter whose uppercase is two characters, literal', 'Straße', '*straße*'],
    ['a caseless script, literal', '漏洞', '*漏洞*'],
    ['the GLOB syntax characters, as one-character classes', 'a*b?c[d]', '*a[*]b[?]c[[]d]*'],
    ['the LIKE wildcards and backslash, literal', '100%_\\', '*100%_\\*'],
  ])('%s: %j → %j', (_label, value, pattern) => {
    expect(toSubstringGlob(value)).toBe(pattern);
  });

  it('keeps a lone surrogate as an ordinary character', () => {
    expect(toSubstringGlob('a\uD800b')).toBe('*a\uD800b*');
  });

  it('uses one pattern for equivalent letters but preserves distinct GLOB classes', () => {
    expect(toSubstringGlob('üB')).toBe(toSubstringGlob('Üb'));
    expect(toSubstringGlob('Σb')).not.toBe(toSubstringGlob('ςB'));
  });

  it('builds in linear time on its worst case, a class for every character', () => {
    const times = bestMsBySize(toSubstringGlob, (length) => 'Ã'.repeat(length));
    /* 16x the input: linear growth is ~16x, quadratic ~256x. */
    expect(times[80_000] / times[5_000]).toBeLessThan(64);
    expect(times[80_000]).toBeLessThan(200);
  }, 0);
});

describe('buildOversizedAdvisory fixture sanity', () => {
  it('normalizes to a document whose serialized size exceeds the 24 KB outline budget', () => {
    const raw = buildOversizedAdvisory('ICSA-26-001-01');
    const doc = normalizeAdvisory(raw, '2026/icsa-26-001-01.json');
    expect(doc).not.toBeNull();
    expect(JSON.stringify(doc).length).toBeGreaterThan(24_000);
  });
});

describe('normalizeAdvisory — republished vendor advisory', () => {
  it('normalizes publisher category other and a single-sector note', () => {
    const doc = normalizeAdvisory(REPUBLISHED_ADVISORY, '2025/icsa-25-100-02.json');
    expect(doc?.advisory.publisherCategory).toBe('other');
    expect(doc?.advisory.attribution).toContain('Republished by Contoso PLC Co.');
    expect(doc?.summary.sectors).toEqual(['Critical Manufacturing']);
  });
});
