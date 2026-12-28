/**
 * @fileoverview Tests for the shared advisory output schema helpers and
 * markdown renderers — `isEmptySection`, `presentSections`, the shared outline
 * extractor and its CVE listing, and the section renderers `cisa_get_advisory`
 * and the resource both use.
 * @module tests/mcp-server/schemas/advisory.test
 */

import { z } from '@cyanheads/mcp-ts-core';
import { describe, expect, it } from 'vitest';
import {
  AdvisoryHeaderSchema,
  AdvisoryOutlineSectionSchema,
  AdvisoryVulnerabilitySchema,
  AdvisoryVulnerabilitySummarySchema,
  advisoryCves,
  advisoryKevCves,
  cvesNarrowingHint,
  extractAdvisorySections,
  isEmptySection,
  presentSections,
  renderAdvisoryAcknowledgments,
  renderAdvisoryHeader,
  renderAdvisoryIndexMetadata,
  renderAdvisoryNotes,
  renderAdvisoryProducts,
  renderAdvisoryReferences,
  renderAdvisoryRevisions,
  renderAdvisorySummary,
  renderAdvisoryVulnerabilities,
  renderAdvisoryVulnerabilitySummaries,
  renderOutlineCves,
  summarizeAdvisoryVulnerabilities,
} from '@/mcp-server/schemas/advisory.js';
import { normalizeAdvisory } from '@/services/csaf-mirror/normalize.js';
import { FULL_ADVISORY, GROUPED_ADVISORY, SPARSE_ADVISORY } from '../../fixtures/csaf-documents.js';
import { markdownHtml } from '../../helpers/markdown-html.js';

describe('isEmptySection', () => {
  it('treats null and undefined as empty', () => {
    expect(isEmptySection(null)).toBe(true);
    expect(isEmptySection(undefined)).toBe(true);
  });

  it('treats an empty array or object as empty', () => {
    expect(isEmptySection([])).toBe(true);
    expect(isEmptySection({})).toBe(true);
  });

  it('treats a populated array or object as non-empty', () => {
    expect(isEmptySection([1])).toBe(false);
    expect(isEmptySection({ a: 1 })).toBe(false);
  });

  it('treats a non-array, non-object value as non-empty', () => {
    expect(isEmptySection('text')).toBe(false);
    expect(isEmptySection(0)).toBe(false);
  });
});

describe('presentSections', () => {
  it('lists only the sections a full advisory actually carries', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    expect(presentSections(doc)).toEqual([
      'advisory',
      'summary',
      'notes',
      'products',
      'vulnerabilities',
      'revisionHistory',
      'references',
      'acknowledgments',
    ]);
  });

  it('omits references and acknowledgments for the sparse advisory, which carries neither', () => {
    const doc = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json');
    if (!doc) throw new Error('expected a normalized document');
    const present = presentSections(doc);
    expect(present).not.toContain('references');
    expect(present).not.toContain('acknowledgments');
    expect(present).toContain('advisory');
    expect(present).toContain('vulnerabilities');
  });
});

describe('extractAdvisorySections / advisoryCves', () => {
  /* SPARSE_ADVISORY with its second vulnerability entry repeating the first CVE. */
  const repeated = {
    ...SPARSE_ADVISORY,
    vulnerabilities: [
      SPARSE_ADVISORY.vulnerabilities[1],
      SPARSE_ADVISORY.vulnerabilities[0],
      { ...SPARSE_ADVISORY.vulnerabilities[1], title: 'A second entry for the same CVE' },
    ],
  };

  it('sizes every carried section, lists CVE IDs on vulnerabilities only, and skips empty sections', () => {
    const doc = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json');
    if (!doc) throw new Error('expected a normalized document');
    const sections = extractAdvisorySections(doc);
    expect(sections.map((section) => section.name)).toEqual(presentSections(doc));
    for (const section of sections) {
      expect(section.bytes).toBe(JSON.stringify(doc[section.name as keyof typeof doc]).length);
      if (section.name === 'vulnerabilities') {
        expect(section.cves).toEqual(['CVE-2014-0001', 'CVE-2014-0002']);
      } else {
        expect(section).not.toHaveProperty('cves');
      }
    }
  });

  it('lists each CVE once, in first-appearance order, when entries repeat a CVE', () => {
    const doc = normalizeAdvisory(repeated, '2014/icsa-14-035-01.json');
    if (!doc) throw new Error('expected a normalized document');
    expect(doc.vulnerabilities).toHaveLength(3);
    expect(advisoryCves(doc)).toEqual(['CVE-2014-0002', 'CVE-2014-0001']);
  });

  it('survives the outline schema with its CVE list intact — the framework element alone would strip it', () => {
    const doc = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json');
    if (!doc) throw new Error('expected a normalized document');
    const parsed = z.array(AdvisoryOutlineSectionSchema).parse(extractAdvisorySections(doc));
    expect(parsed.find((section) => section.name === 'vulnerabilities')?.cves).toEqual([
      'CVE-2014-0001',
      'CVE-2014-0002',
    ]);
  });
});

describe('cvesNarrowingHint / renderOutlineCves', () => {
  const sections = [
    { name: 'vulnerabilities', bytes: 30_000, cves: ['CVE-2026-0001', 'CVE-2026-0002'] },
    { name: 'products', bytes: 900 },
  ];

  it('points at cves only when the vulnerabilities section alone overflows the budget', () => {
    expect(cvesNarrowingHint(sections, 24_000)).toContain('30000 bytes; pass cves');
    expect(cvesNarrowingHint(sections, 24_000)).not.toContain('vulnerabilityDetail');
    expect(cvesNarrowingHint(sections, 30_000)).toBe('');
    expect(cvesNarrowingHint([{ name: 'products', bytes: 90_000 }], 24_000)).toBe('');
  });

  it('appends vulnerabilityDetail "summary" guidance when the outlined advisory covers more than 20 CVEs', () => {
    const twenty = Array.from({ length: 20 }, (_, i) => `CVE-2026-${10000 + i}`);
    const twentyOne = [...twenty, 'CVE-2026-10020'];

    const atBoundary = cvesNarrowingHint(
      [{ name: 'vulnerabilities', bytes: 30_000, cves: twenty }],
      24_000,
    );
    expect(atBoundary).toContain('30000 bytes; pass cves');
    expect(atBoundary).not.toContain('vulnerabilityDetail');

    const overBoundary = cvesNarrowingHint(
      [{ name: 'vulnerabilities', bytes: 30_000, cves: twentyOne }],
      24_000,
    );
    expect(overBoundary).toContain('30000 bytes; pass cves');
    expect(overBoundary).toContain('vulnerabilityDetail: "summary"');
    expect(overBoundary).toContain('21 CVEs');

    const underBytesOverCves = cvesNarrowingHint(
      [{ name: 'vulnerabilities', bytes: 10_000, cves: twentyOne }],
      24_000,
    );
    expect(underBytesOverCves).not.toContain('10000 bytes');
    expect(underBytesOverCves).toContain('vulnerabilityDetail: "summary"');
  });

  it('renders the vulnerabilities CVE IDs, and nothing for an outline without them', () => {
    expect(renderOutlineCves(sections)).toEqual([
      '**CVE IDs in the vulnerabilities section (2):** CVE-2026-0001, CVE-2026-0002',
    ]);
    expect(renderOutlineCves([{ name: 'products', bytes: 900 }])).toEqual([]);
  });
});

describe('renderAdvisoryHeader', () => {
  it('renders note whitespace, blank lines, and Markdown syntax as source text', () => {
    const text = '  <b>workaround</b> \r\n\r\n- Keep it *patched*.\n';
    const html = markdownHtml(renderAdvisoryNotes([{ category: 'general', text }]).join('\n'));
    expect(html).toContain(
      '<strong>Text:</strong>   &lt;b&gt;workaround&lt;/b&gt; \r<br />\n\r<br />\n- Keep it *patched*.\n',
    );
    expect(html).not.toContain('<ul>');
    expect(html).not.toContain('<strong>Title:</strong>');
  });

  it('renders upstream text literally across every shared section renderer', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected document');
    const literal = '<b>tag</b> [brackets] *stars* _under_ `ticks` \\path';
    doc.advisory.title = literal;
    doc.summary.summaryText = literal;
    doc.products.vendors[0]!.name = literal;
    doc.products.vendors[0]!.products[0]!.name = literal;
    doc.products.vendors[0]!.products[0]!.versions[0]!.value = literal;
    doc.revisionHistory[0]!.summary = literal;
    doc.references[0]!.summary = literal;
    doc.references[0]!.url = 'https://example.com/path_(x)?q=<literal>&x=1';
    doc.acknowledgments[0]!.names = [literal];
    const sections = [
      renderAdvisoryHeader(doc.advisory),
      renderAdvisorySummary(doc.summary),
      renderAdvisoryProducts(doc.products),
      renderAdvisoryRevisions(doc.revisionHistory),
      renderAdvisoryReferences(doc.references),
      renderAdvisoryAcknowledgments(doc.acknowledgments),
    ];
    for (const lines of sections) {
      const html = markdownHtml(lines.join('\n'));
      expect(html).toContain('&lt;b&gt;tag&lt;/b&gt; [brackets] *stars* _under_ `ticks` \\path');
      expect(html).not.toContain('<b>tag</b>');
    }
    const rendered = renderAdvisoryReferences(doc.references).join('\n');
    expect(markdownHtml(rendered)).toContain(
      'href="https://example.com/path_(x)?q=%3Cliteral%3E&amp;x=1"',
    );
    expect(doc.advisory.title).toBe(literal);
  });
  it('renders identity, dates, and attribution', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryHeader(doc.advisory).join('\n');
    expect(lines).toContain('ICSA-26-260-07');
    expect(lines).toContain('Acme Widgets PLC Remote Code Execution');
    expect(lines).toContain('**Published:** 2026-09-17');
    expect(lines).toContain('**Initial release date (CSAF):** 2026-09-17T12:00:00.000000Z');
    expect(lines).toContain('coordinator');
    expect(lines).toContain('Authored by CISA');
    expect(lines).toContain('cite the source when redistributing');
  });

  it('renders and Markdown-escapes initialReleaseDate separately from published', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const header = AdvisoryHeaderSchema.parse({
      ...doc.advisory,
      published: '2026-11-12',
      initialReleaseDate: '2026-10-30T00:00:00Z <vendor> *date*',
      kevCves: ['CVE-2026-12345'],
    });
    const lines = renderAdvisoryHeader(header, {
      indexCheckpoint: '2026-11-12T07:00:00Z *ck*',
      indexLastSyncedAt: null,
    });
    const markdown = lines.join('\n');
    const html = markdownHtml(markdown);
    expect(html).toContain('<strong>Published:</strong> 2026-11-12');
    expect(html).toContain(
      '<strong>Initial release date (CSAF):</strong> 2026-10-30T00:00:00Z &lt;vendor&gt; *date*',
    );
    expect(html).toContain('<strong>In KEV (1):</strong> CVE-2026-12345');
    expect(html).toContain(
      '<strong>Index checkpoint:</strong> 2026-11-12T07:00:00Z *ck* · <strong>Index last synced:</strong> never',
    );
    expect(html).not.toContain('<em>date</em>');
    expect(html).not.toContain('<em>ck</em>');
    const webLine = lines.findIndex((line) => line.startsWith('**Web:**'));
    const indexLine = lines.findIndex((line) => line.startsWith('**Index checkpoint:**'));
    expect(indexLine).toBe(webLine + 1);
  });

  it('renders In KEV (0) when kevCves is empty and omits the line when kevCves is absent', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    expect(renderAdvisoryHeader(doc.advisory).join('\n')).not.toContain('**In KEV');
    expect(renderAdvisoryHeader({ ...doc.advisory, kevCves: [] }).join('\n')).toContain(
      '**In KEV (0):** none of its CVEs',
    );
  });

  it('renderAdvisoryIndexMetadata escapes special characters and formats null as none/never', () => {
    const escaped = markdownHtml(
      renderAdvisoryIndexMetadata({
        indexCheckpoint: '<b>2026</b> *raw*',
        indexLastSyncedAt: '_sync_',
      }),
    );
    expect(escaped).toContain(
      '<strong>Index checkpoint:</strong> &lt;b&gt;2026&lt;/b&gt; *raw* · <strong>Index last synced:</strong> _sync_',
    );
    expect(escaped).not.toContain('<em>');
    expect(renderAdvisoryIndexMetadata({ indexCheckpoint: null, indexLastSyncedAt: null })).toBe(
      '**Index checkpoint:** none · **Index last synced:** never',
    );
  });
});

describe('renderAdvisorySummary', () => {
  it('retains literal setext markers in upstream prose', () => {
    const summary = { sectors: [], summaryText: 'Literal heading\n====' };
    const markdown = renderAdvisorySummary(summary).join('\n');
    const html = markdownHtml(markdown);
    expect(html).not.toContain('<h1>');
    expect(html).toContain('Literal heading<br />\n====');
    expect(summary.summaryText).toBe('Literal heading\n====');
  });
  it('retains literal ordered-list markers in upstream prose', () => {
    const markdown = renderAdvisorySummary({
      sectors: [],
      summaryText: 'Steps:\n\n1. <LABEL>\n2) value',
    }).join('\n');
    const html = markdownHtml(markdown);
    expect(html).not.toContain('<ol>');
    expect(html).toContain('1. &lt;LABEL&gt;');
    expect(html).toContain('2) value');
  });
  it('renders sector text and the verbatim note', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisorySummary(doc.summary).join('\n');
    expect(lines).toContain('Energy');
    expect(lines).toContain('Sector note (verbatim):');
  });

  it('renders "no sector note" when the advisory carries none', () => {
    const doc = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisorySummary(doc.summary).join('\n');
    expect(lines).toContain('no sector note');
  });
});

describe('renderAdvisoryProducts', () => {
  it('keeps backticks inside a product ID code span', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    doc.products.vendors[0]!.products[0]!.versions[0]!.productId = '`abc``';
    expect(markdownHtml(renderAdvisoryProducts(doc.products).join('\n'))).toContain(
      '<code>`abc``</code>',
    );
  });
  it('renders vendor/product/version rows with the CSAFPID token', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryProducts(doc.products).join('\n');
    expect(lines).toContain('Acme Industries');
    expect(lines).toContain('Widget Controller X200');
    expect(lines).toContain('CSAFPID-0001');
    expect(lines).toContain('Truncated:** no');
  });

  it('describes a capped document from an older index build as awaiting re-ingest, not as re-callable', () => {
    const lines = renderAdvisoryProducts({
      vendorCount: 1,
      productCount: 585,
      shownProducts: 200,
      truncated: true,
      vendors: [],
    }).join('\n');
    expect(lines).toContain('**Truncated:** yes');
    expect(lines).toContain('re-ingest');
    expect(lines).not.toContain('request the products section alone');
  });
});

describe('renderAdvisoryVulnerabilities', () => {
  it.each([0, 2])('reports an empty selection from %i published scores', (publishedScoreCount) => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    const parsed = AdvisoryVulnerabilitySchema.parse({
      ...doc.vulnerabilities[0],
      scores: [],
      publishedScoreCount,
    });
    const text = renderAdvisoryVulnerabilities([parsed]).join('\n');
    expect(text).toContain(`**Published scores before selection:** ${publishedScoreCount}`);
    expect(text).toContain(publishedScoreCount ? 'none matching' : 'none published');
    expect(text).not.toContain(publishedScoreCount ? 'none published' : 'none matching');
  });

  it('validates old rows without the new arrays and renders them identically to empty arrays', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    const { flags: _flags, threats: _threats, ...legacy } = doc.vulnerabilities[0]!;
    const parsed = AdvisoryVulnerabilitySchema.parse(legacy);
    expect(parsed).not.toHaveProperty('flags');
    expect(parsed).not.toHaveProperty('threats');
    expect(renderAdvisoryVulnerabilities([parsed])).toEqual(
      renderAdvisoryVulnerabilities(doc.vulnerabilities),
    );
  });

  it('renders resolved applicability and unresolved references while escaping threat details', () => {
    const doc = normalizeAdvisory(GROUPED_ADVISORY, '2026/icsa-26-260-07.json')!;
    const parsed = doc.vulnerabilities.map((entry) => AdvisoryVulnerabilitySchema.parse(entry));
    const text = markdownHtml(renderAdvisoryVulnerabilities(parsed).join('\n'));
    expect(text).toContain('Fix &lt;component&gt; → D, A, B, C (groups: second, missing, first)');
    expect(text).toContain(
      '<strong>Flag (component_not_present):</strong> A, B, C (groups: second, missing, first)',
    );
    expect(text).toContain(
      '<strong>Threat (impact):</strong> No &lt;component&gt; or *execution*. → D, A, B, C',
    );
    expect(parsed[0]?.threats?.[0]?.details).toBe('No <component> or *execution*.');
  });
  it('renders command placeholders and metacharacters as visible literal text', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected document');
    const details =
      'where <LABEL> certificate <LABEL> <install_dir> <b>tag</b> [x] *stars* _under_ `ticks` \\path';
    doc.vulnerabilities[0]!.remediations[0]!.details = details;
    const markdown = renderAdvisoryVulnerabilities(doc.vulnerabilities).join('\n');
    const html = markdownHtml(markdown);
    expect(html).toContain('&lt;LABEL&gt;');
    expect(html).not.toContain('<LABEL>');
    expect(html).toContain('&lt;b&gt;tag&lt;/b&gt;');
    expect(html).toContain('*stars* _under_ `ticks` \\path');
    expect(doc.vulnerabilities[0]!.remediations[0]!.details).toBe(details);
  });
  it('renders CVE, CWE, scores, remediations, and product status', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryVulnerabilities(doc.vulnerabilities).join('\n');
    expect(lines).toContain('CVE-2026-12345');
    expect(lines).toContain('CWE-20');
    expect(lines).toContain('9.8 CRITICAL');
    expect(markdownHtml(lines)).toContain('vendor_fix');
    expect(lines).toContain('known_affected CSAFPID-0001');
  });

  it('renders "none published" for a vulnerability with no scores', () => {
    const doc = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryVulnerabilities(doc.vulnerabilities).join('\n');
    expect(lines).toContain('none published for this entry');
  });
});

describe('advisoryKevCves / summarizeAdvisoryVulnerabilities / renderAdvisoryVulnerabilitySummaries', () => {
  it('returns KEV-listed CVEs deduplicated in ascending order, or [] when none match', () => {
    const doc = normalizeAdvisory(
      {
        ...SPARSE_ADVISORY,
        vulnerabilities: [
          { ...SPARSE_ADVISORY.vulnerabilities[1], cve: 'CVE-2026-99999' },
          { ...SPARSE_ADVISORY.vulnerabilities[0], cve: 'CVE-2025-00001' },
          { ...SPARSE_ADVISORY.vulnerabilities[1], cve: 'CVE-2026-99999' },
        ],
      },
      '2026/icsa-26-260-07.json',
    )!;
    const kev = new Map([
      ['CVE-2026-99999', true],
      ['CVE-2025-00001', true],
    ]);
    expect(advisoryKevCves(doc, kev)).toEqual(['CVE-2025-00001', 'CVE-2026-99999']);
    expect(advisoryKevCves(doc, new Map())).toEqual([]);
  });

  it('projects v3, v2-only, tied v2/v3, unscored, deduplicated remediations, and KEV loaded vs unloaded', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json')!;
    const v3 = doc.vulnerabilities[0]!;
    const sparse = normalizeAdvisory(SPARSE_ADVISORY, '2014/icsa-14-035-01.json')!;
    const v2Only = sparse.vulnerabilities[0]!;
    const unscored = sparse.vulnerabilities[1]!;
    const tiedV2First = {
      ...v3,
      cve: 'CVE-2026-55555',
      title: 'Tied <b>score</b> *test*',
      scores: [
        {
          version: '2.0',
          baseScore: 7.5,
          baseSeverity: 'HIGH',
          severityDerived: true,
          vectorString: 'AV:N/AC:L/Au:N/C:P/I:P/A:P',
          productIds: ['P1'],
        },
        {
          version: '3.1',
          baseScore: 7.5,
          baseSeverity: 'HIGH',
          severityDerived: false,
          vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
          productIds: ['P1'],
        },
      ],
      remediations: [
        { category: 'workaround', details: 'a', productIds: ['P1'] },
        { category: 'vendor_fix', details: 'b', productIds: ['P1'] },
        { category: 'workaround', details: 'c', productIds: ['P1'] },
      ],
    };

    const withKev = summarizeAdvisoryVulnerabilities(
      [v3, v2Only, unscored, tiedV2First],
      new Map([['CVE-2026-12345', true]]),
    );
    for (const item of withKev) AdvisoryVulnerabilitySummarySchema.parse(item);
    expect(withKev).toEqual([
      {
        cve: 'CVE-2026-12345',
        cweId: 'CWE-20',
        title: 'Improper Input Validation',
        maxScore: 9.8,
        maxSeverity: 'CRITICAL',
        inKev: true,
        remediationCategories: ['vendor_fix'],
      },
      {
        cve: 'CVE-2014-0001',
        maxScore: 7.8,
        maxSeverity: 'HIGH',
        severityDerived: true,
        inKev: false,
        remediationCategories: [],
      },
      {
        cve: 'CVE-2014-0002',
        inKev: false,
        remediationCategories: [],
      },
      {
        cve: 'CVE-2026-55555',
        cweId: 'CWE-20',
        title: 'Tied <b>score</b> *test*',
        maxScore: 7.5,
        maxSeverity: 'HIGH',
        inKev: false,
        remediationCategories: ['workaround', 'vendor_fix'],
      },
    ]);

    const withoutKev = summarizeAdvisoryVulnerabilities([v3, v2Only]);
    expect(withoutKev[0]).not.toHaveProperty('inKev');
    expect(withoutKev[1]).not.toHaveProperty('inKev');

    const html = markdownHtml(renderAdvisoryVulnerabilitySummaries(withKev).join('\n'));
    expect(html).toContain('Tied &lt;b&gt;score&lt;/b&gt; *test*');
    expect(html).not.toContain('<b>score</b>');
    expect(html).not.toContain('<em>test</em>');
    expect(html).toContain('7.8 HIGH (band derived)');
    expect(html).toContain('<strong>CVSS:</strong> unscored');
    expect(html).toContain('<strong>In KEV:</strong> yes');
    expect(html).toContain('<strong>In KEV:</strong> no');
    expect(html).toContain('workaround, vendor_fix');
    expect(html).toContain('<strong>Remediations:</strong> none');
  });
});

describe('renderAdvisoryRevisions / renderAdvisoryReferences / renderAdvisoryAcknowledgments', () => {
  it('keeps literal references once, with original labels and usable web destinations', () => {
    const urls = [
      '  https://example.org/*path*  ',
      'mailto:a@example.org',
      '<LABEL>',
      'https://example.org/<id>',
    ];
    const references = urls.map((url) => ({ category: 'external', url, summary: '*see*' }));
    const html = markdownHtml(renderAdvisoryReferences(references).join('\n'));
    expect(html).toContain('href="https://example.org/*path*">  https://example.org/*path*  </a>');
    expect(html.match(/mailto:a@example.org/g)).toHaveLength(1);
    expect(html).toContain('*see*: &lt;LABEL&gt;');
    expect(html).toContain(
      'href="https://example.org/%3Cid%3E">https://example.org/&lt;id&gt;</a>',
    );
    expect(references.map(({ url }) => url)).toEqual(urls);
  });
  it('renders revision history entries', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryRevisions(doc.revisionHistory).join('\n');
    expect(lines).toContain('1.0');
    expect(lines).toContain('1.1');
    expect(lines).toContain('Corrected CVSS vector.');
  });

  it('renders document references', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryReferences(doc.references).join('\n');
    expect(lines).toContain('Vendor advisory');
    expect(lines).toContain('https://acme.example/advisories/2026-01');
  });

  it('renders acknowledgments with organization and names', () => {
    const doc = normalizeAdvisory(FULL_ADVISORY, '2026/icsa-26-260-07.json');
    if (!doc) throw new Error('expected a normalized document');
    const lines = renderAdvisoryAcknowledgments(doc.acknowledgments).join('\n');
    expect(lines).toContain('Acme Security Team');
    expect(lines).toContain('Jane Researcher');
  });

  it('renders "Unattributed" when an acknowledgment has no organization', () => {
    const lines = renderAdvisoryAcknowledgments([{ names: ['Anonymous'], summary: 'thanks' }]).join(
      '\n',
    );
    expect(lines).toContain('Unattributed');
    expect(lines).toContain('Anonymous');
  });
});
