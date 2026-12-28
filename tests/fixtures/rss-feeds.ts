/**
 * @fileoverview RSS feed fixtures — a two-digit-year pubDate, a trailing-
 * whitespace title, and an oversized ICS-advisory description that exceeds
 * the 1,200-character summary cap.
 * @module tests/fixtures/rss-feeds
 */

export function buildAdvisoriesFeed(): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA Advisories</title>
<item>
  <title>Acme Widget Advisory  </title>
  <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-07</link>
  <description>&lt;p&gt;Acme published a fix.&lt;/p&gt;</description>
  <pubDate>Fri, 18 Sep 26 12:00:00 +0000</pubDate>
  <dc:creator>CISA</dc:creator>
  <guid>/node/25513</guid>
</item>
<item>
  <title>Widget Corp Alert</title>
  <link>https://www.cisa.gov/news-events/alerts/aa26-260a</link>
  <description>An alert with no advisory link.</description>
  <pubDate>Thu, 17 Sep 26 09:00:00 +0000</pubDate>
  <guid>/node/25500</guid>
</item>
</channel></rss>`;
}

export function buildIcsAdvisoriesFeedWithOversizedItem(): string {
  /* Entity-encoded, matching how the real feeds carry HTML inside <description> —
   * unescaped tags here would nest as XML child elements instead of text. */
  const bigDescription = `&lt;p&gt;${'x'.repeat(1400)}&lt;/p&gt;`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA ICS Advisories</title>
<item>
  <title>Big ICS Advisory</title>
  <link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-260-08</link>
  <description>${bigDescription}</description>
  <pubDate>Fri, 18 Sep 26 12:00:00 +0000</pubDate>
  <guid>/node/25514</guid>
</item>
</channel></rss>`;
}

export function buildEmptyChannelFeed(): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA Alerts</title>
</channel></rss>`;
}

/** A rolling feed whose node IDs and dates make continuation order observable. */
export function buildRollingFeed(
  ids = Array.from({ length: 30 }, (_, index) => 30 - index),
): string {
  return `<?xml version="1.0"?><rss version="2.0"><channel><title>CISA Alerts</title>${ids.map((id) => `<item><title>Alert ${id}</title><link>https://www.cisa.gov/news-events/alerts/item-${id}</link><description>Publication ${id}.</description><pubDate>${new Date(Date.UTC(2026, 8, id)).toUTCString()}</pubDate><guid>/node/${id}</guid></item>`).join('')}</channel></rss>`;
}

/**
 * Ten-item cybersecurity-advisories feed matching CISA's live Drupal HTML shapes:
 * four-digit-year EDT dates, headerless key-value table, caption, colspan,
 * relative PDF/image paths, mailto/fragment links, figure/figcaption, blockquote,
 * inline code, and `aa26-*` slugs (no ICS `advisoryId`).
 */
export function buildCybersecurityAdvisoriesFeed(): string {
  const richHtml = [
    '&lt;h2&gt;&lt;strong&gt;Advisory at a Glance&lt;/strong&gt;&lt;/h2&gt;',
    '&lt;table&gt;&lt;tbody&gt;',
    '&lt;tr&gt;&lt;th&gt;Title&lt;/th&gt;&lt;td&gt;#StopRansomware: SafePay Ransomware&lt;/td&gt;&lt;/tr&gt;',
    '&lt;tr&gt;&lt;th&gt;Executive Summary&lt;/th&gt;&lt;td&gt;&lt;p&gt;First paragraph.&lt;/p&gt;&lt;p&gt;Second paragraph with &lt;code&gt;ShareFinder.ps1&lt;/code&gt; and &lt;a href="#Mitigations"&gt;Mitigations&lt;/a&gt;.&lt;/p&gt;&lt;/td&gt;&lt;/tr&gt;',
    '&lt;/tbody&gt;&lt;/table&gt;',
    '&lt;p&gt;Download &lt;a href="/sites/default/files/2026-10/aa26-293a.pdf"&gt;PDF Report&lt;/a&gt; or email &lt;a href="mailto:contact@cisa.dhs.gov"&gt;CISA&lt;/a&gt;.&lt;/p&gt;',
    '&lt;figure&gt;&lt;div&gt;&lt;img src="/sites/default/files/styles/large/public/2026-10/fig1.png" alt="Figure 1. Dashboard"&gt;&lt;/div&gt;&lt;figcaption&gt;&lt;em&gt;&lt;strong&gt;Figure 1. Dashboard&lt;/strong&gt;&lt;/em&gt;&lt;/figcaption&gt;&lt;/figure&gt;',
    '&lt;blockquote&gt;&lt;p&gt;Joint advisory guidance for CVE-2026-44001.&lt;/p&gt;&lt;/blockquote&gt;',
    '&lt;table&gt;&lt;caption&gt;&lt;strong&gt;Table 2: Mappings&lt;/strong&gt;&lt;/caption&gt;&lt;thead&gt;&lt;tr&gt;&lt;th&gt;TTP&lt;/th&gt;&lt;th&gt;ID&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;&lt;tbody&gt;&lt;tr&gt;&lt;td colspan="2"&gt;&lt;em&gt;Resource Development&lt;/em&gt;&lt;/td&gt;&lt;/tr&gt;&lt;tr&gt;&lt;td&gt;Acquire&lt;/td&gt;&lt;td&gt;T1583&lt;/td&gt;&lt;/tr&gt;&lt;/tbody&gt;&lt;/table&gt;',
  ].join('');
  const extraItems = Array.from({ length: 9 }, (_, index) => {
    const num = 9 - index;
    const day = String(10 + num).padStart(2, '0');
    return `<item><title>Cybersecurity Advisory ${num}</title><link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-20${num}a</link><description>&lt;p&gt;Advisory ${num} details.&lt;/p&gt;</description><pubDate>Mon, ${day} Apr 2026 11:03:58 EDT</pubDate><guid>/node/2560${num}</guid></item>`;
  }).join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA Cybersecurity Advisories</title>
<item>
  <title>#StopRansomware: SafePay Ransomware  </title>
  <link>https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-293a</link>
  <description>${richHtml}</description>
  <pubDate>Mon, 19 Oct 2026 15:18:07 EDT</pubDate>
  <guid>/node/25648</guid>
</item>${extraItems}
</channel></rss>`;
}

/**
 * Ten-item analysis-reports feed with four-digit-year EDT/EST dates, multi-`<p>`
 * YARA rule table, and a legacy single-cell layout table wrapping inner data tables.
 */
export function buildAnalysisReportsFeed(): string {
  const yaraHtml = [
    '&lt;table&gt;&lt;caption&gt;&lt;em&gt;Table 12. YARA Rules&lt;/em&gt;&lt;/caption&gt;',
    '&lt;thead&gt;&lt;tr&gt;&lt;th&gt;&lt;a class="ck-anchor" id="Table12"&gt;BRICKSTORM Rule 1&lt;/a&gt;&lt;/th&gt;&lt;/tr&gt;&lt;/thead&gt;',
    '&lt;tbody&gt;&lt;tr&gt;&lt;td&gt;',
    '&lt;p&gt;rule CISA_251165_02 : BRICKSTORM&lt;/p&gt;',
    '&lt;p&gt;{&lt;/p&gt;',
    '&lt;p&gt;author = "CISA Code &amp;amp; Media Analysis"&lt;/p&gt;',
    '&lt;p&gt;cond = a | b&lt;/p&gt;',
    '&lt;p&gt;}&lt;/p&gt;',
    '&lt;/td&gt;&lt;/tr&gt;&lt;/tbody&gt;&lt;/table&gt;',
  ].join('');
  const layoutWrappedHtml = [
    '&lt;table id="cma-table"&gt;&lt;tbody&gt;&lt;tr&gt;&lt;td&gt;',
    '&lt;h3&gt;Summary&lt;/h3&gt;&lt;p&gt;Legacy MAR body.&lt;/p&gt;',
    '&lt;table&gt;&lt;tbody&gt;&lt;tr&gt;&lt;th&gt;Name&lt;/th&gt;&lt;td&gt;a.bat&lt;/td&gt;&lt;/tr&gt;&lt;/tbody&gt;&lt;/table&gt;',
    '&lt;/td&gt;&lt;/tr&gt;&lt;/tbody&gt;&lt;/table&gt;',
  ].join('');
  const middleItems = Array.from({ length: 8 }, (_, index) => {
    const num = 8 - index;
    const day = String(10 + num).padStart(2, '0');
    return `<item><title>Analysis Report ${num}</title><link>https://www.cisa.gov/news-events/analysis-reports/ar25-10${num}a</link><description>&lt;p&gt;Report ${num}.&lt;/p&gt;</description><pubDate>Wed, ${day} Dec 2025 11:46:02 EST</pubDate><guid>/node/2420${num}</guid></item>`;
  }).join('');

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA Analysis Reports</title>
<item>
  <title>BRICKSTORM Backdoor</title>
  <link>https://www.cisa.gov/news-events/analysis-reports/ar25-338a</link>
  <description>${yaraHtml}</description>
  <pubDate>Fri, 17 Apr 2026 10:35:31 EDT</pubDate>
  <guid>/node/24265</guid>
</item>${middleItems}
<item>
  <title>Legacy Malware Report</title>
  <link>https://www.cisa.gov/news-events/analysis-reports/ar23-242a</link>
  <description>${layoutWrappedHtml}</description>
  <pubDate>Wed, 30 Aug 2023 20:56:44 EDT</pubDate>
  <guid>/node/20370</guid>
</item>
</channel></rss>`;
}

/**
 * ICS medical advisories feed with four-digit-year EST dates and `/ics-medical-advisories/icsma-*`
 * links, including an oversized item to exercise the `cisa_get_advisory` guidance path.
 */
export function buildIcsMedicalFeed(): string {
  const bigDescription = `&lt;p&gt;${'m'.repeat(1400)} CVE-2026-55001&lt;/p&gt;`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>CISA ICS Medical Advisories</title>
<item>
  <title>Acme Infusion Pump</title>
  <link>https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-350-01</link>
  <description>${bigDescription}</description>
  <pubDate>Wed, 16 Dec 2026 18:20:11 EST</pubDate>
  <guid>/node/25970</guid>
</item>
<item>
  <title>Patient Monitor Gateway</title>
  <link>https://www.cisa.gov/news-events/ics-medical-advisories/icsma-25-296-01</link>
  <description>&lt;p&gt;Short medical advisory.&lt;/p&gt;</description>
  <pubDate>Thu, 23 Oct 2025 10:31:20 EDT</pubDate>
  <guid>/node/24124</guid>
</item>
</channel></rss>`;
}
