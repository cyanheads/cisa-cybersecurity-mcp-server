/**
 * @fileoverview Tests for pure RSS feed normalization — HTML stripping with
 * entity decoding, two-digit-year pubDate parsing, and the advisory-ID
 * extractor.
 * @module tests/services/cisa-feeds/normalize.test
 */

import { describe, expect, it } from 'vitest';
import {
  advisoryIdFromLink,
  feedHtmlToMarkdown,
  normalizePubDate,
  stripFeedHtml,
} from '@/services/cisa-feeds/normalize.js';
import { markdownHtml } from '../../helpers/markdown-html.js';

describe('stripFeedHtml', () => {
  it('strips tags and collapses block-level tags to spaces', () => {
    expect(stripFeedHtml('<p>Hello</p><p>World</p>')).toBe('Hello World');
  });

  it('decodes entities before and after tag stripping', () => {
    expect(stripFeedHtml('AT&amp;T &lt;b&gt;bold&lt;/b&gt; &quot;quoted&quot;')).toBe(
      'AT&T bold "quoted"',
    );
  });

  it('decodes numeric and hex character references', () => {
    expect(stripFeedHtml('&#65;&#x42;')).toBe('AB');
  });

  it('converts <br> to a space rather than fusing adjacent words', () => {
    expect(stripFeedHtml('Line one<br/>Line two')).toBe('Line one Line two');
  });

  it('collapses repeated whitespace and trims', () => {
    expect(stripFeedHtml('  <div>  spaced   out  </div>  ')).toBe('spaced out');
  });

  it('leaves an out-of-range character reference verbatim instead of throwing', () => {
    /* 0x110000 is one past the last Unicode code point, and a 400-digit value
     * overflows to Infinity; both make String.fromCodePoint throw, and one such
     * reference in one feed item must not take the whole window down. */
    expect(stripFeedHtml('before &#1114112; after')).toBe('before &#1114112; after');
    expect(stripFeedHtml('before &#x110000; after')).toBe('before &#x110000; after');
    expect(stripFeedHtml(`before &#${'9'.repeat(400)}; after`)).toBe(
      `before &#${'9'.repeat(400)}; after`,
    );
  });

  it('still decodes a reference at the top of the valid range', () => {
    expect(stripFeedHtml('&#x10FFFF;')).toBe(String.fromCodePoint(0x10ffff));
  });
});

describe('normalizePubDate', () => {
  it('resolves a two-digit-year RFC 822 date to the correct ISO year', () => {
    const iso = normalizePubDate('Fri, 18 Sep 26 12:00:00 +0000');
    expect(iso).toBe('2026-09-18T12:00:00.000Z');
  });

  it('passes an unparseable value through verbatim rather than fabricating a timestamp', () => {
    expect(normalizePubDate('not a date')).toBe('not a date');
  });

  it('trims surrounding whitespace before parsing', () => {
    expect(normalizePubDate('  Fri, 18 Sep 26 12:00:00 +0000  ')).toBe('2026-09-18T12:00:00.000Z');
  });

  it('normalizes four-digit-year EDT and EST dates to UTC ISO 8601', () => {
    expect(normalizePubDate('Mon, 19 Oct 2026 15:18:07 EDT')).toBe('2026-10-19T19:18:07.000Z');
    expect(normalizePubDate('Wed, 16 Dec 2026 18:20:11 EST')).toBe('2026-12-16T23:20:11.000Z');
    expect(normalizePubDate('Wed, 30 Aug 2023 20:56:44 EDT')).toBe('2023-08-31T00:56:44.000Z');
  });
});

describe('advisoryIdFromLink', () => {
  it('extracts and uppercases the ID from an ics-advisories link', () => {
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-07'),
    ).toBe('ICSA-26-260-07');
  });

  it.each([
    ['icsa-24-100-01a', 'ICSA-24-100-01A'],
    ['ICSA-24-100-01B', 'ICSA-24-100-01B'],
    ['icsa-16-231-01-0', 'ICSA-16-231-01-0'],
  ])('emits the canonical uppercase form for the slug %s', (slug, expected) => {
    expect(advisoryIdFromLink(`https://www.cisa.gov/news-events/ics-advisories/${slug}`)).toBe(
      expected,
    );
  });

  it('extracts from an ics-medical-advisories link', () => {
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-253-02'),
    ).toBe('ICSMA-26-253-02');
  });

  it('returns undefined for a link that is not an ICS advisory page', () => {
    expect(advisoryIdFromLink('https://www.cisa.gov/news-events/alerts/aa26-260a')).toBeUndefined();
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a'),
    ).toBeUndefined();
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/analysis-reports/ar26-113a'),
    ).toBeUndefined();
  });

  it('returns undefined for a slug that is not a well-formed advisory ID', () => {
    /* The value is advertised under the advisory-ID pattern and chains into
     * cisa_get_advisory; a slug that cannot be looked up must not be emitted. */
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-07-update-b'),
    ).toBeUndefined();
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/ics-advisories/ics-alert-17-206-01'),
    ).toBeUndefined();
    expect(
      advisoryIdFromLink('https://www.cisa.gov/news-events/ics-advisories/subscribe'),
    ).toBeUndefined();
  });
});

describe('feedHtmlToMarkdown', () => {
  it('converts headings, nested lists, blockquotes, and code blocks while round-tripping cleanly', () => {
    const raw = [
      '&lt;h2&gt;&lt;strong&gt;Purpose&lt;/strong&gt;&lt;/h2&gt;',
      '&lt;p&gt;Patch &lt;a href="https://www.cve.org/CVERecord?id=CVE-2026-114938"&gt;CVE-2026-114938&lt;/a&gt;.&lt;/p&gt;',
      '&lt;h3&gt;Steps&lt;/h3&gt;',
      '&lt;ul&gt;',
      '&lt;li&gt;Apply vendor patches.',
      '&lt;ul&gt;&lt;li&gt;Restrict Base64 input.&lt;/li&gt;&lt;/ul&gt;',
      '&lt;/li&gt;',
      '&lt;li&gt;&amp;nbsp;Review &lt;a href="https://www.oracle.com/security-alerts/cspunov2026.html"&gt;Oracle&apos;s security advisory&lt;/a&gt;.&lt;/li&gt;',
      '&lt;/ul&gt;',
      '&lt;ol start="3"&gt;&lt;li&gt;Third step&lt;ol&gt;&lt;li&gt;Substep&lt;/li&gt;&lt;/ol&gt;&lt;/li&gt;&lt;/ol&gt;',
      '&lt;blockquote&gt;&lt;p&gt;Quoted guidance.&lt;/p&gt;&lt;/blockquote&gt;',
      '&lt;pre&gt;&lt;code class="language-yara"&gt;rule test {\n  strings:\n    $a = &quot;```foo```&quot;\n}&lt;/code&gt;&lt;/pre&gt;',
      '&lt;p&gt;Inline &lt;code&gt;&amp;lt;group-select&amp;gt;&lt;/code&gt; and line 1&lt;br/&gt;line 2.&lt;/p&gt;',
    ].join('');

    const md = feedHtmlToMarkdown(raw);
    expect(md).toContain('## **Purpose**');
    expect(md).toContain('[CVE-2026-114938](<https://www.cve.org/CVERecord?id=CVE-2026-114938>)');
    expect(md).toContain('- Apply vendor patches.\n  - Restrict Base64 input.');
    expect(md).toContain(
      "- Review [Oracle's security advisory](<https://www.oracle.com/security-alerts/cspunov2026.html>).",
    );
    expect(md).toContain('3. Third step\n   1. Substep');
    expect(md).toContain('> Quoted guidance.');
    expect(md).toContain('````yara\nrule test {');
    expect(md).toContain('`<group-select>`');
    expect(md).toContain('line 1\\\nline 2.');

    const html = markdownHtml(md);
    expect(html).toContain('<h2><strong>Purpose</strong></h2>');
    expect(html).toContain('href="https://www.oracle.com/security-alerts/cspunov2026.html"');
    expect(html).toContain('<ul>\n<li>Restrict Base64 input.</li>');
    expect(html).toContain('<blockquote>');
    expect(html).toContain('<code>&lt;group-select&gt;</code>');
    expect(html).toContain('<pre><code class="language-yara">');
    expect(html).toContain('<br />');
  });

  it('enforces link and image URL resolution and scheme allowlists', () => {
    const raw = [
      '&lt;p&gt;',
      '&lt;a href="/sites/default/files/report.pdf"&gt;PDF&lt;/a&gt; ',
      '&lt;a href="#Mitigations"&gt;Mitigations&lt;/a&gt; ',
      '&lt;a href="mailto:contact@cisa.dhs.gov"&gt;Email CISA&lt;/a&gt; ',
      '&lt;a href="javascript:alert(1)"&gt;Bad JS&lt;/a&gt; ',
      '&lt;a href="data:text/html,hi"&gt;Bad Data&lt;/a&gt; ',
      '&lt;a id="Table1"&gt;&lt;/a&gt;',
      '&lt;a id="Anchor"&gt;Named Anchor *text*&lt;/a&gt;',
      '&lt;/p&gt;',
      '&lt;figure&gt;',
      '&lt;img src="/sites/default/files/fig1.png" alt="Figure 1" title="Chart"&gt;',
      '&lt;figcaption&gt;Figure 1 caption&lt;/figcaption&gt;',
      '&lt;/figure&gt;',
      '&lt;p&gt;&lt;img src="data:image/png;base64,AAA" alt="Inline Data Img"&gt; ',
      '&lt;img src="javascript:alert(1)" alt="JS Img"&gt; ',
      '&lt;img src="mailto:a@b.test" alt="Mail Img"&gt;&lt;/p&gt;',
    ].join('');

    const itemLink = 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a';
    const md = feedHtmlToMarkdown(raw, { itemLink });
    expect(md).toContain('[PDF](<https://www.cisa.gov/sites/default/files/report.pdf>)');
    expect(md).toContain(`[Mitigations](<${itemLink}#Mitigations>)`);
    expect(md).toContain('[Email CISA](<mailto:contact@cisa.dhs.gov>)');
    expect(md).toContain('Bad JS');
    expect(md).toContain('Bad Data');
    expect(md).not.toContain('javascript:');
    expect(md).not.toContain('data:');
    expect(md).toContain('Named Anchor \\*text\\*');
    expect(md).toContain(
      '![Figure 1](<https://www.cisa.gov/sites/default/files/fig1.png> "Chart")\n\nFigure 1 caption',
    );
    expect(md).toContain('Inline Data Img');
    expect(md).toContain('JS Img');
    expect(md).toContain('Mail Img');

    const html = markdownHtml(md);
    expect(html).toContain('href="https://www.cisa.gov/sites/default/files/report.pdf"');
    expect(html).toContain(`href="${itemLink}#Mitigations"`);
    expect(html).toContain('href="mailto:contact@cisa.dhs.gov"');
    expect(html).toContain('<img src="https://www.cisa.gov/sites/default/files/fig1.png"');
    expect(html).not.toContain('javascript:');
    expect(html).not.toContain('data:');

    // Without an HTTP(S) itemLink, `#fragment` renders as escaped text only.
    const noLinkMd = feedHtmlToMarkdown(
      '&lt;p&gt;&lt;a href="#Mitigations"&gt;*Mitigations*&lt;/a&gt;&lt;/p&gt;',
    );
    expect(noLinkMd).toBe('\\*Mitigations\\*');
    const jsLinkMd = feedHtmlToMarkdown(
      '&lt;p&gt;&lt;a href="#Mitigations"&gt;Mitigations&lt;/a&gt;&lt;/p&gt;',
      {
        itemLink: 'javascript:alert(1)',
      },
    );
    expect(jsLinkMd).toBe('Mitigations');
  });

  it('converts headerless tables, captions, colspan/rowspan, multiline cells, escaped pipes, and layout wrappers into valid GFM tables', () => {
    const raw = [
      '&lt;table&gt;&lt;tbody&gt;',
      '&lt;tr&gt;&lt;th&gt;Title&lt;/th&gt;&lt;td&gt;SafePay | v2&lt;/td&gt;&lt;/tr&gt;',
      '&lt;tr&gt;&lt;th&gt;Code&lt;/th&gt;&lt;td&gt;&lt;code&gt;a | b&lt;/code&gt;&lt;/td&gt;&lt;/tr&gt;',
      '&lt;/tbody&gt;&lt;/table&gt;',
      '&lt;table&gt;&lt;caption&gt;&lt;em&gt;Table 12. YARA Rules&lt;/em&gt;&lt;/caption&gt;',
      '&lt;thead&gt;&lt;tr&gt;&lt;th&gt;Rule&lt;/th&gt;&lt;th&gt;Notes&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;',
      '&lt;tbody&gt;',
      '&lt;tr&gt;&lt;td rowspan="2"&gt;&lt;p&gt;rule R1&lt;/p&gt;&lt;p&gt;{&lt;/p&gt;&lt;p&gt;condition: true&lt;/p&gt;&lt;p&gt;}&lt;/p&gt;&lt;/td&gt;&lt;td&gt;Line A&lt;/td&gt;&lt;/tr&gt;',
      '&lt;tr&gt;&lt;td&gt;&lt;ul&gt;&lt;li&gt;Bullet 1&lt;/li&gt;&lt;li&gt;Bullet 2&lt;/li&gt;&lt;/ul&gt;&lt;/td&gt;&lt;/tr&gt;',
      '&lt;tr&gt;&lt;td colspan="2"&gt;Spanning footer&lt;/td&gt;&lt;/tr&gt;',
      '&lt;/tbody&gt;&lt;/table&gt;',
      '&lt;table id="cma-table"&gt;&lt;tbody&gt;&lt;tr&gt;&lt;td&gt;&lt;h3&gt;Summary&lt;/h3&gt;&lt;table&gt;&lt;tbody&gt;&lt;tr&gt;&lt;th&gt;SHA256&lt;/th&gt;&lt;td&gt;abc123&lt;/td&gt;&lt;/tr&gt;&lt;/tbody&gt;&lt;/table&gt;&lt;/td&gt;&lt;/tr&gt;&lt;/tbody&gt;&lt;/table&gt;',
    ].join('');

    const md = feedHtmlToMarkdown(raw);
    expect(md).toContain('| **Title** | SafePay \\| v2 |');
    expect(md).toContain('| **Code** | `a \\| b` |');
    expect(md).toContain('*Table 12. YARA Rules*');
    expect(md).toContain('rule R1<br>{<br>condition: true<br>}');
    expect(md).toContain('- Bullet 1<br>- Bullet 2');
    expect(md).toContain('| Spanning footer |  |');
    expect(md).toContain('### Summary');
    expect(md).toContain('| **SHA256** | abc123 |');

    const html = markdownHtml(md);
    expect(html.match(/<table>/g)?.length).toBe(3);
    expect(html).toContain('<td>SafePay | v2</td>');
    expect(html).toContain('<td><code>a | b</code></td>');
    expect(html).toContain('rule R1<br>{<br>condition: true<br>}');
    expect(html).toContain('<h3>Summary</h3>');
  });

  it('strips scripts, styles, and comments; keeps double-encoded tags and out-of-range refs literal', () => {
    const raw = [
      '&lt;!-- hidden comment --&gt;',
      '&lt;script&gt;alert("xss")&lt;/script&gt;',
      '&lt;style&gt;body { color: red; }&lt;/style&gt;',
      '&lt;p&gt;Literal *probe* and &amp;lt;b&amp;gt;plain&amp;lt;/b&amp;gt; and &amp;lt;&lt;span&gt;i&amp;gt;&lt;/span&gt;split&lt;/p&gt;',
      `&lt;p&gt;Refs &amp;#1114112; &amp;#x110000; &amp;#${'9'.repeat(400)};&lt;/p&gt;`,
    ].join('');

    const md = feedHtmlToMarkdown(raw);
    expect(md).not.toContain('hidden comment');
    expect(md).not.toContain('alert(');
    expect(md).not.toContain('color: red');
    expect(md).toContain('\\*probe\\*');
    expect(md).toContain('\\<b>plain\\</b>');
    expect(md).toContain('\\<i>split');
    expect(md).toContain('&#1114112;');
    expect(md).toContain('&#x110000;');
    expect(md).toContain(`&#${'9'.repeat(400)};`);

    const html = markdownHtml(md);
    expect(html).toContain('*probe*');
    expect(html).toContain('&lt;b&gt;plain&lt;/b&gt;');
    expect(html).toContain('&lt;i&gt;split');
    expect(html).not.toContain('<b>');
    expect(html).not.toContain('<i>');
    expect(html).toContain('&amp;#1114112;');
    expect(html).toContain('&amp;#x110000;');
    expect(html).toContain(`&amp;#${'9'.repeat(400)};`);
  });

  it('caps nested blockquotes and lists, preserves block-wrapping anchors, and keeps GFM table code pipes intact', () => {
    const deepQuote = `${'<blockquote>'.repeat(20)}<p>Deep quote</p>${'</blockquote>'.repeat(20)}`;
    const quoteMd = feedHtmlToMarkdown(deepQuote);
    expect(quoteMd).toBe('> > > > > > > > Deep quote');
    expect((markdownHtml(quoteMd).match(/<blockquote>/g) ?? []).length).toBe(8);

    const deepList = `${'<ul><li>'.repeat(25)}Leaf${'</li></ul>'.repeat(25)}`;
    const listMd = feedHtmlToMarkdown(deepList);
    expect((markdownHtml(listMd).match(/<ul>/g) ?? []).length).toBe(16);
    expect(listMd).toContain('Leaf');

    const blockAnchor =
      '<a href="https://example.com/p"><p>Click here</p></a>' +
      '<a href="https://example.com/card"><div><h3>Card Title</h3><p>Card body</p></div></a>' +
      '<ul><li><a href="https://example.com/li"><p>List link</p></a></li></ul>';
    const anchorMd = feedHtmlToMarkdown(blockAnchor);
    expect(anchorMd).toContain('[Click here](<https://example.com/p>)');
    expect(anchorMd).toContain('### Card Title');
    expect(anchorMd).toContain('[https://example.com/card](<https://example.com/card>)');
    expect(anchorMd).toContain('- [List link](<https://example.com/li>)');
    const anchorHtml = markdownHtml(anchorMd);
    expect(anchorHtml).toContain('href="https://example.com/p"');
    expect(anchorHtml).toContain('href="https://example.com/card"');
    expect(anchorHtml).toContain('href="https://example.com/li"');

    const tableWithBackslashPipe =
      '<table><thead><tr><th>A</th><th>B</th></tr></thead><tbody><tr><td><code>a\\|b</code></td><td>ok</td></tr></tbody></table>';
    const tableMd = feedHtmlToMarkdown(tableWithBackslashPipe);
    const tableHtml = markdownHtml(tableMd);
    expect((tableHtml.match(/<td>/g) ?? []).length).toBe(2);
    expect(tableHtml).toContain('<td>ok</td>');
  });

  it('converts worst-case HTML inputs in linear thread CPU time', { timeout: 0 }, () => {
    const threadCpuUs = (): number => {
      const usage = process.threadCpuUsage();
      return usage.user + usage.system;
    };

    const measurePerCallUs = (input: string, iterations: number): number => {
      const start = threadCpuUs();
      for (let i = 0; i < iterations; i++) {
        feedHtmlToMarkdown(input);
      }
      return (threadCpuUs() - start) / iterations;
    };

    const measurePaired = (small: string, large: string, smallIters: number): [number, number] => {
      // Warmup
      feedHtmlToMarkdown(small);
      feedHtmlToMarkdown(large);
      let bestSmall = Number.POSITIVE_INFINITY;
      let bestLarge = Number.POSITIVE_INFINITY;
      for (let trial = 0; trial < 3; trial++) {
        const s = measurePerCallUs(small, smallIters);
        const l = measurePerCallUs(large, 1);
        if (s < bestSmall) bestSmall = s;
        if (l < bestLarge) bestLarge = l;
      }
      return [bestSmall, bestLarge];
    };

    const shapes: Array<{ name: string; build: (size: number) => string }> = [
      {
        name: 'unclosed tag openers',
        build: (size) =>
          '<a href="https://example.com"'.repeat(Math.ceil(size / 29)).slice(0, size),
      },
      {
        name: 'nested angle openers <a<a<a...>>>',
        build: (size) => {
          const half = Math.max(1, Math.floor(size / 3));
          return `${'<a'.repeat(half)}${'>'.repeat(half)}`;
        },
      },
      {
        name: 'nested table openers',
        build: (size) => '<table><tr><td>'.repeat(Math.ceil(size / 15)).slice(0, size),
      },
      {
        name: 'unclosed quoted attribute and comment',
        build: (size) =>
          `<a title="${'x'.repeat(Math.floor(size / 2))}<!--${'y'.repeat(Math.floor(size / 2))}`,
      },
      {
        name: 'long single line ending in newline',
        build: (size) => `${'§1 x'.repeat(Math.ceil(size / 4)).slice(0, size)}\ny`,
      },
      {
        name: 'line breaks throughout',
        build: (size) => '  \r\n'.repeat(Math.ceil(size / 4)).slice(0, size),
      },
      {
        name: 'long entity runs',
        build: (size) => '&amp;&#999'.repeat(Math.ceil(size / 10)).slice(0, size),
      },
      {
        name: 'deeply nested blockquotes',
        build: (size) => {
          const depth = Math.max(1, Math.floor(size / 25));
          return `${'<blockquote>'.repeat(depth)}<p>x</p>${'</blockquote>'.repeat(depth)}`;
        },
      },
      {
        name: 'deeply nested lists',
        build: (size) => {
          const depth = Math.max(1, Math.floor(size / 18));
          return `${'<ul><li>'.repeat(depth)}x${'</li></ul>'.repeat(depth)}`;
        },
      },
    ];

    const sizes = [5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 320_000] as const;

    for (const shape of shapes) {
      const baseInput = shape.build(sizes[0]);
      // Grow by doubling, checking each size before the next so a superlinear regression fails fast
      let prevUs = 0;
      for (const size of sizes.slice(1)) {
        const input = shape.build(size);
        const [baseUs, curUs] = measurePaired(baseInput, input, 20);
        // Absolute ceiling guards against slow-by-constant blowups
        expect(curUs, `${shape.name} at ${size} chars exceeded 5s thread CPU`).toBeLessThan(
          5_000_000,
        );
        if (size === sizes.at(-1)) {
          // 64x input growth must stay well under 256x CPU (O(n^2) would be ~4,096x)
          const effectiveBase = Math.max(baseUs, 50);
          expect(
            curUs / effectiveBase,
            `${shape.name} 64x CPU ratio (${(curUs / effectiveBase).toFixed(1)}x) exceeded 256x`,
          ).toBeLessThan(256);
        }
        prevUs = curUs;
      }
      expect(prevUs).toBeGreaterThanOrEqual(0);
    }
  });
});
