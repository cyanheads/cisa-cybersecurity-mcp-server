/**
 * @fileoverview Pure helpers for the CISA RSS feeds — HTML stripping with entity
 * decoding, linear-time HTML-to-Markdown conversion for full-detail items,
 * `pubDate` normalization, and the advisory-ID extractor that makes a feed item
 * chain into `cisa_get_advisory`. No I/O.
 * @module services/cisa-feeds/normalize
 */

import { escapeMarkdownInline } from '@cyanheads/mcp-ts-core/utils';
import { ADVISORY_ID_PATTERN } from '@/services/csaf-mirror/normalize.js';

/** The highest Unicode code point; `String.fromCodePoint` throws above it. */
const MAX_CODE_POINT = 0x10ffff;

/** Origin used to resolve root-relative links and image sources in CISA feeds. */
const CISA_ORIGIN = 'https://www.cisa.gov';

/** Hard ceiling on HTML element nesting depth so pathological input stays O(n). */
const MAX_TREE_DEPTH = 64;
const MAX_LIST_DEPTH = 16;
const MAX_BLOCKQUOTE_DEPTH = 8;
const MAX_TABLE_COLSPAN = 32;

/**
 * Resolve one numeric character reference, leaving it verbatim when the value is
 * not a code point. `String.fromCodePoint` throws a `RangeError` on anything
 * outside 0–0x10FFFF, and a long enough run of digits parses to `Infinity` — so
 * an upstream feed item carrying `&#1114112;` would otherwise throw out of a
 * pure normalizer, fail the parse, exhaust the retries, and leave every caller
 * of the feed tool with an unavailable feed until the item rolled out of the
 * window.
 */
function fromCodePoint(raw: string, digits: string, radix: number): string {
  const code = Number.parseInt(digits, radix);
  if (!Number.isInteger(code) || code < 0 || code > MAX_CODE_POINT) return raw;
  return String.fromCodePoint(code);
}

/** Named entities the feeds actually emit, plus the numeric forms. */
function decodeEntities(value: string): string {
  return value
    .replace(/&nbsp;/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&#(\d+);/g, (raw, code: string) => fromCodePoint(raw, code, 10))
    .replace(/&#x([0-9a-f]+);/gi, (raw, code: string) => fromCodePoint(raw, code, 16))
    .replace(/&amp;/g, '&');
}

const XML_ENTITIES = new Map<string, string>([
  ['amp', '&'],
  ['lt', '<'],
  ['gt', '>'],
  ['quot', '"'],
  ['apos', "'"],
]);

const HTML_ENTITIES = new Map<string, string>([
  ['amp', '&'],
  ['AMP', '&'],
  ['lt', '<'],
  ['LT', '<'],
  ['gt', '>'],
  ['GT', '>'],
  ['quot', '"'],
  ['QUOT', '"'],
  ['apos', "'"],
  ['nbsp', ' '],
  ['NBSP', ' '],
  ['ndash', '\u2013'],
  ['mdash', '\u2014'],
  ['lsquo', '\u2018'],
  ['rsquo', '\u2019'],
  ['ldquo', '\u201c'],
  ['rdquo', '\u201d'],
  ['hellip', '\u2026'],
  ['copy', '\u00a9'],
  ['reg', '\u00ae'],
  ['trade', '\u2122'],
  ['bull', '\u2022'],
  ['times', '\u00d7'],
  ['deg', '\u00b0'],
  ['plusmn', '\u00b1'],
  ['sect', '\u00a7'],
  ['laquo', '\u00ab'],
  ['raquo', '\u00bb'],
  ['shy', ''],
]);

/**
 * Decode one XML-transport layer in a single linear pass so double-encoded HTML
 * text (`&amp;lt;b&amp;gt;`) becomes `&lt;b&gt;` rather than a live `<b>` tag.
 */
function decodeXmlEntitiesOnce(value: string): string {
  if (!value.includes('&')) return value;
  return value.replace(
    /&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|(amp|lt|gt|quot|apos));/g,
    (raw, dec?: string, hex?: string, named?: string) => {
      if (dec !== undefined) return fromCodePoint(raw, dec, 10);
      if (hex !== undefined) return fromCodePoint(raw, hex, 16);
      return named !== undefined ? (XML_ENTITIES.get(named) ?? raw) : raw;
    },
  );
}

/** Decode HTML entities inside already-tokenized text nodes and attribute values. */
function decodeHtmlEntities(value: string): string {
  if (!value.includes('&')) return value;
  return value.replace(
    /&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|([A-Za-z][A-Za-z0-9]{1,15}));/g,
    (raw, dec?: string, hex?: string, named?: string) => {
      if (dec !== undefined) return fromCodePoint(raw, dec, 10);
      if (hex !== undefined) return fromCodePoint(raw, hex, 16);
      return named !== undefined ? (HTML_ENTITIES.get(named) ?? raw) : raw;
    },
  );
}

/**
 * Turn a feed item's `description` into plain text. The field is HTML, encoded
 * once for XML transport, so entities are decoded before tags are stripped and
 * again afterwards for entities that were double-encoded. Block-level tags
 * collapse to spaces so adjacent words do not fuse.
 */
export function stripFeedHtml(description: string): string {
  const html = decodeEntities(description);
  const text = html
    .replace(/<\s*br\s*\/?\s*>/gi, ' ')
    .replace(/<\s*\/?(p|div|li|ul|ol|h[1-6]|tr|table|blockquote)\b[^>]*>/gi, ' ')
    .replace(/<[^>]*>/g, '');
  return decodeEntities(text).replace(/\s+/g, ' ').trim();
}

// --- Linear-time HTML-to-Markdown converter ---

const RELEVANT_ATTRS = new Set([
  'href',
  'src',
  'alt',
  'title',
  'colspan',
  'rowspan',
  'start',
  'class',
]);

const VOID_TAGS = new Set([
  'area',
  'base',
  'br',
  'col',
  'embed',
  'hr',
  'img',
  'input',
  'link',
  'meta',
  'param',
  'source',
  'track',
  'wbr',
]);

const HEADING_TAGS = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6']);

const BLOCK_TAGS = new Set([
  'address',
  'article',
  'aside',
  'blockquote',
  'caption',
  'dd',
  'details',
  'div',
  'dl',
  'dt',
  'figcaption',
  'figure',
  'footer',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'header',
  'hr',
  'li',
  'main',
  'nav',
  'ol',
  'p',
  'pre',
  'section',
  'summary',
  'table',
  'tbody',
  'td',
  'tfoot',
  'th',
  'thead',
  'tr',
  'ul',
]);

const TABLE_SECTION_TAGS = new Set(['thead', 'tbody', 'tfoot']);

type HtmlToken =
  | { type: 'text'; value: string }
  | { type: 'open'; tag: string; attrs?: Map<string, string>; selfClosing: boolean }
  | { type: 'close'; tag: string };

interface HtmlTextNode {
  kind: 'text';
  value: string;
}

interface HtmlElementNode {
  attrs?: Map<string, string>;
  children: HtmlNode[];
  hasBlock: boolean;
  hasTable: boolean;
  kind: 'element';
  tag: string;
}

type HtmlNode = HtmlTextNode | HtmlElementNode;

function isAsciiAlpha(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isTagNameChar(code: number): boolean {
  return (
    isAsciiAlpha(code) || (code >= 48 && code <= 57) || code === 45 /* - */ || code === 58 /* : */
  );
}

function isAsciiWs(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13 || code === 12;
}

/** Find the closing `</script>` or `</style>` tag linearly from `start`. */
function findRawTextCloseEnd(html: string, start: number, tag: 'script' | 'style'): number {
  const len = html.length;
  const tagLen = tag.length;
  let pos = start;
  while (pos < len) {
    const lt = html.indexOf('<', pos);
    if (lt === -1) return len;
    if (
      lt + 2 + tagLen <= len &&
      html.charCodeAt(lt + 1) === 47 /* / */ &&
      html.slice(lt + 2, lt + 2 + tagLen).toLowerCase() === tag
    ) {
      let after = lt + 2 + tagLen;
      if (
        after < len &&
        (isAsciiWs(html.charCodeAt(after)) ||
          html.charCodeAt(after) === 62 /* > */ ||
          html.charCodeAt(after) === 47) /* / */
      ) {
        while (after < len && html.charCodeAt(after) !== 62 /* > */) after++;
        return after < len ? after + 1 : len;
      }
    }
    pos = lt + 1;
  }
  return len;
}

/**
 * Strictly O(n) single-pass HTML tokenizer. Every iteration advances `i` to at
 * least the furthest index inspected, so malformed openers (`<a<a<a…>>>`),
 * unclosed quotes, and unclosed comments/scripts never backtrack.
 */
function tokenizeHtml(html: string): HtmlToken[] {
  const len = html.length;
  const lastGt = html.lastIndexOf('>');
  const tokens: HtmlToken[] = [];
  let i = 0;

  while (i < len) {
    if (html.charCodeAt(i) !== 60 /* < */) {
      const nextLt = html.indexOf('<', i);
      const end = nextLt === -1 ? len : nextLt;
      tokens.push({ type: 'text', value: html.slice(i, end) });
      i = end;
      continue;
    }

    if (i > lastGt) {
      tokens.push({ type: 'text', value: html.slice(i) });
      break;
    }

    if (html.startsWith('<!--', i)) {
      const close = html.indexOf('-->', i + 4);
      i = close === -1 ? len : close + 3;
      continue;
    }

    if (html.startsWith('<![CDATA[', i)) {
      const close = html.indexOf(']]>', i + 9);
      if (close === -1) {
        tokens.push({ type: 'text', value: html.slice(i + 9) });
        break;
      }
      tokens.push({ type: 'text', value: html.slice(i + 9, close) });
      i = close + 3;
      continue;
    }

    const nextCode = i + 1 < len ? html.charCodeAt(i + 1) : -1;
    if (nextCode === 33 /* ! */ || nextCode === 63 /* ? */) {
      const close = html.indexOf('>', i + 2);
      i = close === -1 ? len : close + 1;
      continue;
    }

    // Closing tag `</tag...>`
    if (nextCode === 47 /* / */ && i + 2 < len && isAsciiAlpha(html.charCodeAt(i + 2))) {
      let j = i + 2;
      while (j < len && isTagNameChar(html.charCodeAt(j))) j++;
      const tag = html.slice(i + 2, j).toLowerCase();
      while (j < len) {
        const ch = html.charCodeAt(j);
        if (ch === 62 /* > */ || ch === 60 /* < */) break;
        j++;
      }
      if (j < len && html.charCodeAt(j) === 62 /* > */) {
        tokens.push({ type: 'close', tag });
        i = j + 1;
      } else {
        tokens.push({ type: 'text', value: html.slice(i, j) });
        i = j;
      }
      continue;
    }

    // Opening tag `<tag ...>`
    if (nextCode !== -1 && isAsciiAlpha(nextCode)) {
      let j = i + 1;
      while (j < len && isTagNameChar(html.charCodeAt(j))) j++;
      const tag = html.slice(i + 1, j).toLowerCase();
      let attrs: Map<string, string> | undefined;
      let selfClosing = false;
      let valid = false;

      while (j < len) {
        while (j < len && isAsciiWs(html.charCodeAt(j))) j++;
        if (j >= len) break;
        const ch = html.charCodeAt(j);
        if (ch === 62 /* > */) {
          valid = true;
          j++;
          break;
        }
        if (ch === 47 /* / */) {
          if (j + 1 < len && html.charCodeAt(j + 1) === 62 /* > */) {
            selfClosing = true;
            valid = true;
            j += 2;
            break;
          }
          j++;
          continue;
        }
        if (ch === 60 /* < */) {
          break;
        }

        const nameStart = j;
        while (j < len) {
          const c = html.charCodeAt(j);
          if (
            isAsciiWs(c) ||
            c === 61 /* = */ ||
            c === 62 /* > */ ||
            c === 47 /* / */ ||
            c === 60 /* < */
          ) {
            break;
          }
          j++;
        }
        if (j === nameStart) {
          j++;
          continue;
        }
        const attrName = html.slice(nameStart, j).toLowerCase();
        while (j < len && isAsciiWs(html.charCodeAt(j))) j++;

        let attrValue = '';
        if (j < len && html.charCodeAt(j) === 61 /* = */) {
          j++;
          while (j < len && isAsciiWs(html.charCodeAt(j))) j++;
          if (j < len) {
            const q = html.charCodeAt(j);
            if (q === 34 /* " */ || q === 39 /* ' */) {
              const closeQuote = html.indexOf(q === 34 ? '"' : "'", j + 1);
              if (closeQuote === -1) {
                j = len;
                break;
              }
              attrValue = html.slice(j + 1, closeQuote);
              j = closeQuote + 1;
            } else {
              const valStart = j;
              while (j < len) {
                const c = html.charCodeAt(j);
                if (isAsciiWs(c) || c === 62 /* > */ || c === 60 /* < */) break;
                j++;
              }
              attrValue = html.slice(valStart, j);
            }
          }
        }

        if (RELEVANT_ATTRS.has(attrName)) {
          attrs ??= new Map<string, string>();
          if (!attrs.has(attrName)) attrs.set(attrName, decodeHtmlEntities(attrValue));
        }
      }

      if (!valid) {
        tokens.push({ type: 'text', value: html.slice(i, j) });
        i = j;
      } else {
        i = j;
        if ((tag === 'script' || tag === 'style') && !selfClosing) {
          i = findRawTextCloseEnd(html, i, tag);
        } else if (tag !== 'script' && tag !== 'style') {
          tokens.push({
            type: 'open',
            tag,
            ...(attrs ? { attrs } : {}),
            selfClosing: selfClosing || VOID_TAGS.has(tag),
          });
        }
      }
      continue;
    }

    tokens.push({ type: 'text', value: '<' });
    i++;
  }

  return tokens;
}

/** Propagate descendant block/table presence to `parent` as `child` closes. */
function closeFrame(stack: HtmlElementNode[]): void {
  const child = stack.pop();
  const parent = stack[stack.length - 1];
  if (!child || !parent) return;
  if (child.hasBlock || BLOCK_TAGS.has(child.tag)) parent.hasBlock = true;
  if (child.hasTable || child.tag === 'table') parent.hasTable = true;
}

/** Pop stack frames up to and including `targetTags`, stopping at `scopeTags`. */
function autoCloseUpTo(
  stack: HtmlElementNode[],
  targetTags: ReadonlySet<string>,
  scopeTags: ReadonlySet<string>,
): void {
  for (let idx = stack.length - 1; idx >= 1; idx--) {
    const frame = stack[idx];
    if (!frame) continue;
    if (targetTags.has(frame.tag)) {
      while (stack.length > idx) closeFrame(stack);
      return;
    }
    if (scopeTags.has(frame.tag)) return;
  }
}

const LI_TARGETS = new Set(['li']);
const LI_SCOPES = new Set(['ul', 'ol', 'table']);
const CELL_TARGETS = new Set(['td', 'th']);
const CELL_SCOPES = new Set(['tr', 'table', 'thead', 'tbody', 'tfoot']);
const ROW_TARGETS = new Set(['tr']);
const TABLE_SCOPE = new Set(['table']);
const ANCHOR_TARGETS = new Set(['a']);
const DT_DD_TARGETS = new Set(['dt', 'dd']);
const DL_SCOPE = new Set(['dl', 'table']);

/** Build a depth-bounded HTML node tree iteratively in O(n) time. */
function buildHtmlTree(tokens: HtmlToken[]): HtmlElementNode {
  const root: HtmlElementNode = {
    kind: 'element',
    tag: 'root',
    children: [],
    hasBlock: false,
    hasTable: false,
  };
  const stack: HtmlElementNode[] = [root];

  for (const token of tokens) {
    if (token.type === 'text') {
      const decoded = decodeHtmlEntities(token.value);
      if (decoded === '') continue;
      const parent = stack[stack.length - 1] ?? root;
      const prev = parent.children.at(-1);
      if (prev?.kind === 'text') {
        prev.value += decoded;
      } else {
        parent.children.push({ kind: 'text', value: decoded });
      }
      continue;
    }

    if (token.type === 'open') {
      const { tag } = token;
      const topTag = stack[stack.length - 1]?.tag;
      if (BLOCK_TAGS.has(tag) && topTag === 'p') {
        closeFrame(stack);
      }
      const nextTopTag = stack[stack.length - 1]?.tag;
      if (HEADING_TAGS.has(tag) && nextTopTag !== undefined && HEADING_TAGS.has(nextTopTag)) {
        closeFrame(stack);
      }
      if (tag === 'li') {
        autoCloseUpTo(stack, LI_TARGETS, LI_SCOPES);
      } else if (tag === 'td' || tag === 'th') {
        autoCloseUpTo(stack, CELL_TARGETS, CELL_SCOPES);
      } else if (tag === 'tr') {
        autoCloseUpTo(stack, ROW_TARGETS, TABLE_SCOPE);
      } else if (TABLE_SECTION_TAGS.has(tag)) {
        autoCloseUpTo(stack, TABLE_SECTION_TAGS, TABLE_SCOPE);
      } else if (tag === 'a') {
        autoCloseUpTo(stack, ANCHOR_TARGETS, TABLE_SCOPE);
      } else if (tag === 'dt' || tag === 'dd') {
        autoCloseUpTo(stack, DT_DD_TARGETS, DL_SCOPE);
      }

      const node: HtmlElementNode = {
        kind: 'element',
        tag,
        ...(token.attrs ? { attrs: token.attrs } : {}),
        children: [],
        hasBlock: false,
        hasTable: false,
      };
      const parent = stack[stack.length - 1] ?? root;
      parent.children.push(node);
      if (!token.selfClosing && stack.length < MAX_TREE_DEPTH) {
        stack.push(node);
      } else {
        if (BLOCK_TAGS.has(tag)) parent.hasBlock = true;
        if (tag === 'table') parent.hasTable = true;
      }
      continue;
    }

    // Close tag
    const { tag } = token;
    for (let idx = stack.length - 1; idx >= 1; idx--) {
      const openTag = stack[idx]?.tag;
      if (openTag === tag) {
        while (stack.length > idx) closeFrame(stack);
        break;
      }
      if (openTag === 'table' && tag !== 'table') break;
    }
  }

  while (stack.length > 1) closeFrame(stack);
  return root;
}

// --- Markdown emitters ---

interface RenderContext {
  blockquoteDepth: number;
  inEm: boolean;
  inStrong: boolean;
  inTableCell: boolean;
  readonly itemLink?: string;
  listDepth: number;
}

/** Whether `value` holds ASCII control bytes that may never enter a Markdown destination. */
function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

/** Entity-shaped ampersands that CommonMark would decode inside destinations or titles. */
const ENTITY_AMPERSAND_RE = /&(?:#[xX][0-9a-fA-F]{1,6};|#[0-9]{1,7};|[A-Za-z][A-Za-z0-9]{1,31};)/g;

function escapeDestination(url: string, inTableCell: boolean): string {
  let escaped = url.replace(/[\\<>]/g, '\\$&').replace(ENTITY_AMPERSAND_RE, '\\&');
  if (inTableCell) escaped = escaped.replaceAll('|', '\\|');
  return `<${escaped}>`;
}

function escapeTitle(title: string, inTableCell: boolean): string {
  let escaped = title
    .replace(/[\\"]/g, '\\$&')
    .replace(ENTITY_AMPERSAND_RE, '\\&')
    .replace(/\r/g, '&#13;')
    .replace(/\n/g, '&#10;');
  if (inTableCell) escaped = escaped.replaceAll('|', '\\|');
  return escaped;
}

function resolveAnchorHref(rawHref: string, itemLink?: string): string | null {
  const href = rawHref.trim();
  if (href === '' || hasControlChar(href)) return null;
  if (href.startsWith('#')) {
    const base = itemLink?.trim() ?? '';
    if (base === '' || hasControlChar(base)) return null;
    const parsedBase = URL.parse(base);
    if (!parsedBase || (parsedBase.protocol !== 'http:' && parsedBase.protocol !== 'https:')) {
      return null;
    }
    const resolved = URL.parse(href, parsedBase.href);
    return resolved && (resolved.protocol === 'http:' || resolved.protocol === 'https:')
      ? resolved.href
      : null;
  }
  const parsed = URL.parse(href, CISA_ORIGIN);
  if (!parsed) return null;
  if (
    parsed.protocol === 'http:' ||
    parsed.protocol === 'https:' ||
    parsed.protocol === 'mailto:'
  ) {
    return parsed.href;
  }
  return null;
}

function resolveImageSrc(rawSrc: string): string | null {
  const src = rawSrc.trim();
  if (src === '' || src.startsWith('#') || hasControlChar(src)) return null;
  const parsed = URL.parse(src, CISA_ORIGIN);
  if (!parsed) return null;
  return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.href : null;
}

function longestBacktickRun(value: string): number {
  let longest = 0;
  let current = 0;
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) === 96 /* ` */) {
      current++;
      if (current > longest) longest = current;
    } else {
      current = 0;
    }
  }
  return longest;
}

function escapeTableCodePipes(value: string): string {
  if (!value.includes('|')) return value;
  let out = '';
  let backslashes = 0;
  for (let i = 0; i < value.length; i++) {
    const ch = value.charCodeAt(i);
    if (ch === 92 /* \ */) {
      backslashes++;
      out += '\\';
    } else if (ch === 124 /* | */) {
      /* In GFM table cells, an even backslash run before `|` splits the cell. */
      out += backslashes % 2 === 0 ? '\\|' : '\\\\|';
      backslashes = 0;
    } else {
      backslashes = 0;
      out += value[i];
    }
  }
  return out;
}

function renderInlineCode(raw: string, inTableCell: boolean): string {
  const collapsed = raw.replace(/\r\n|\r|\n/g, ' ');
  if (collapsed === '') return '';
  const content = inTableCell ? escapeTableCodePipes(collapsed) : collapsed;
  const fence = '`'.repeat(longestBacktickRun(content) + 1);
  const pad =
    content.startsWith('`') ||
    content.endsWith('`') ||
    (content.startsWith(' ') && content.endsWith(' ') && /[^ ]/.test(content))
      ? ' '
      : '';
  return `${fence}${pad}${content}${pad}${fence}`;
}

function renderCodeFence(raw: string, language: string): string {
  let normalized = raw.replace(/\r\n|\r/g, '\n');
  if (normalized.startsWith('\n')) normalized = normalized.slice(1);
  if (normalized.endsWith('\n')) normalized = normalized.slice(0, -1);
  const fence = '`'.repeat(Math.max(3, longestBacktickRun(normalized) + 1));
  return `${fence}${language}\n${normalized}\n${fence}`;
}

/** Collect raw text from a subtree (for `<code>` and `<pre>`). */
function collectRawText(nodes: HtmlNode[], convertBrToNewline: boolean): string {
  const parts: string[] = [];
  const walk = (list: HtmlNode[]): void => {
    for (const node of list) {
      if (node.kind === 'text') {
        parts.push(node.value);
      } else if (convertBrToNewline && node.tag === 'br') {
        parts.push('\n');
      } else if (node.children.length > 0) {
        walk(node.children);
      }
    }
  };
  walk(nodes);
  return parts.join('');
}

/** Extract an optional code language token from `<code class="language-...">`. */
function extractCodeLanguage(el: HtmlElementNode): string {
  const cls = el.attrs?.get('class');
  if (cls) {
    const match = /\blanguage-([A-Za-z0-9_+-]+)\b/.exec(cls);
    if (match?.[1]) return match[1];
  }
  const codeChild = el.children.find(
    (child): child is HtmlElementNode => child.kind === 'element' && child.tag === 'code',
  );
  const childCls = codeChild?.attrs?.get('class');
  if (childCls) {
    const match = /\blanguage-([A-Za-z0-9_+-]+)\b/.exec(childCls);
    if (match?.[1]) return match[1];
  }
  return '';
}

/** Trim ASCII spaces from the ends of one line without using anchored `$` regexes. */
function trimAsciiSpaces(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 32) start++;
  while (end > start && value.charCodeAt(end - 1) === 32) end--;
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

/** Trim outer spaces/tabs from a rendered block line while preserving interior text. */
function trimOuterSpaceAndNewlines(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && isAsciiWs(value.charCodeAt(start))) start++;
  while (end > start && isAsciiWs(value.charCodeAt(end - 1))) end--;
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

/** Escape a merged plain-text run for Markdown inline flow without encoding interior edge spaces. */
function escapeInlinePlainText(raw: string): string {
  const collapsed = raw.replace(/[ \t\r\n\f\v]+/g, ' ');
  if (collapsed === '') return '';
  if (collapsed === ' ') return ' ';
  const lead = collapsed.startsWith(' ') ? ' ' : '';
  const trail = collapsed.endsWith(' ') ? ' ' : '';
  const core = collapsed.slice(lead.length, collapsed.length - trail.length);
  if (core === '') return ' ';
  let escaped = escapeMarkdownInline(core);
  if (escaped.endsWith('<')) escaped = `${escaped.slice(0, -1)}\\<`;
  return `${lead}${escaped}${trail}`;
}

/**
 * Append a piece into an inline output buffer, collapsing redundant spaces at
 * piece boundaries so `<p>See <a>Oracle</a></p>` never doubles spaces.
 */
function pushInlinePiece(pieces: string[], piece: string): void {
  if (piece === '') return;
  const last = pieces.at(-1);
  if (piece === ' ') {
    if (!last || last.endsWith(' ') || last.endsWith('\n') || last.endsWith('<br>')) return;
    pieces.push(' ');
    return;
  }
  if (last === ' ' && piece.startsWith(' ')) {
    pieces[pieces.length - 1] = piece;
    return;
  }
  if (last?.endsWith(' ') && piece.startsWith(' ')) {
    pieces.push(piece.slice(1));
    return;
  }
  pieces.push(piece);
}

function wrapEmphasis(inner: string, marker: '**' | '*'): string {
  if (inner === '') return '';
  const lead = inner.startsWith(' ') ? ' ' : '';
  const trail = inner.endsWith(' ') ? ' ' : '';
  const core = trimAsciiSpaces(inner);
  if (core === '') return lead || trail ? ' ' : '';
  return `${lead}${marker}${core}${marker}${trail}`;
}

/** Render inline nodes, merging adjacent plain-text segments across transparent wrappers. */
function renderInlineNodes(nodes: HtmlNode[], ctx: RenderContext): string {
  const pieces: string[] = [];
  let textBuf = '';

  const flushText = (): void => {
    if (textBuf === '') return;
    pushInlinePiece(pieces, escapeInlinePlainText(textBuf));
    textBuf = '';
  };

  const visit = (list: HtmlNode[]): void => {
    for (const node of list) {
      if (node.kind === 'text') {
        textBuf += node.value;
        continue;
      }
      const { tag } = node;
      if (tag === 'br') {
        flushText();
        if (ctx.inTableCell) {
          pushInlinePiece(pieces, '<br>');
        } else {
          // Strip a trailing space right before a hard break
          const prev = pieces.at(-1);
          if (prev?.endsWith(' ')) pieces[pieces.length - 1] = prev.slice(0, -1);
          pieces.push('\\\n');
        }
        continue;
      }
      if (tag === 'img') {
        flushText();
        const src = resolveImageSrc(node.attrs?.get('src') ?? '');
        const alt = (node.attrs?.get('alt') ?? '').replace(/[ \t\r\n\f\v]+/g, ' ').trim();
        const title = (node.attrs?.get('title') ?? '').trim();
        if (src) {
          const titlePart = title ? ` "${escapeTitle(title, ctx.inTableCell)}"` : '';
          pushInlinePiece(
            pieces,
            `![${escapeMarkdownInline(alt)}](${escapeDestination(src, ctx.inTableCell)}${titlePart})`,
          );
        } else if (alt !== '') {
          pushInlinePiece(pieces, escapeMarkdownInline(alt));
        }
        continue;
      }
      if (tag === 'code') {
        flushText();
        const rawCode = collectRawText(node.children, false);
        pushInlinePiece(pieces, renderInlineCode(rawCode, ctx.inTableCell));
        continue;
      }
      if (tag === 'a') {
        const href = resolveAnchorHref(node.attrs?.get('href') ?? '', ctx.itemLink);
        if (!href) {
          // href-less or disallowed scheme: merge inner text as plain inline content
          visit(node.children);
          continue;
        }
        flushText();
        const rawInner = renderInlineNodes(node.children, ctx);
        const lead = rawInner.startsWith(' ') ? ' ' : '';
        const trail = rawInner.endsWith(' ') ? ' ' : '';
        const label = trimAsciiSpaces(rawInner);
        const dest = escapeDestination(href, ctx.inTableCell);
        const effectiveLabel = label === '' ? escapeMarkdownInline(href) : label;
        pushInlinePiece(pieces, `${lead}[${effectiveLabel}](${dest})${trail}`);
        continue;
      }
      if (tag === 'strong' || tag === 'b') {
        if (ctx.inStrong) {
          visit(node.children);
          continue;
        }
        flushText();
        const prevStrong = ctx.inStrong;
        ctx.inStrong = true;
        const inner = renderInlineNodes(node.children, ctx);
        ctx.inStrong = prevStrong;
        pushInlinePiece(pieces, wrapEmphasis(inner, '**'));
        continue;
      }
      if (tag === 'em' || tag === 'i') {
        if (ctx.inEm) {
          visit(node.children);
          continue;
        }
        flushText();
        const prevEm = ctx.inEm;
        ctx.inEm = true;
        const inner = renderInlineNodes(node.children, ctx);
        ctx.inEm = prevEm;
        pushInlinePiece(pieces, wrapEmphasis(inner, '*'));
        continue;
      }
      // Transparent inline elements (`u`, `span`, `sup`, `sub`, etc.) or unexpected inline tags
      visit(node.children);
    }
  };

  visit(nodes);
  flushText();
  return pieces.join('');
}

/** Collapse a table cell's block/inline subtree into a single GFM table-cell line using `<br>`. */
function renderTableCell(cell: HtmlElementNode, ctx: RenderContext): string {
  const prevInTableCell = ctx.inTableCell;
  ctx.inTableCell = true;
  const segments: string[] = [];
  let inlineAcc: HtmlNode[] = [];

  const flushInline = (): void => {
    if (inlineAcc.length === 0) return;
    const text = trimAsciiSpaces(renderInlineNodes(inlineAcc, ctx));
    inlineAcc = [];
    if (text !== '') segments.push(text);
  };

  const walk = (nodes: HtmlNode[]): void => {
    for (const node of nodes) {
      if (node.kind === 'text') {
        inlineAcc.push(node);
        continue;
      }
      const { tag } = node;
      if (tag === 'pre') {
        flushInline();
        const raw = collectRawText(node.children, true).replace(/\r\n|\r/g, '\n');
        const preLines = raw
          .split('\n')
          .map((line) => trimAsciiSpaces(escapeMarkdownInline(line)))
          .filter((line) => line !== '');
        if (preLines.length > 0) segments.push(preLines.join('<br>'));
        continue;
      }
      if (tag === 'ul' || tag === 'ol') {
        flushInline();
        let itemIndex = parsePositiveIntAttr(node.attrs?.get('start'), 1);
        for (const child of node.children) {
          if (child.kind === 'element' && child.tag === 'li') {
            const liText = renderTableCell(child, ctx);
            if (liText !== '') {
              const marker = tag === 'ol' ? `${itemIndex}. ` : '- ';
              segments.push(`${marker}${liText}`);
            }
            itemIndex++;
          }
        }
        continue;
      }
      if (HEADING_TAGS.has(tag)) {
        flushInline();
        const headingText = trimAsciiSpaces(renderInlineNodes(node.children, ctx));
        if (headingText !== '') {
          segments.push(ctx.inStrong ? headingText : wrapEmphasis(headingText, '**'));
        }
        continue;
      }
      if (tag === 'table') {
        // Nested tables cannot be expressed in GFM; flatten rows as cell lines
        flushInline();
        const rows = collectTableRows(node);
        for (const row of rows) {
          const rowText = row.cells
            .map((c) => renderTableCell(c, ctx))
            .filter((t) => t !== '')
            .join(' — ');
          if (rowText !== '') segments.push(rowText);
        }
        continue;
      }
      if (BLOCK_TAGS.has(tag)) {
        flushInline();
        walk(node.children);
        flushInline();
        continue;
      }
      inlineAcc.push(node);
    }
  };

  walk(cell.children);
  flushInline();
  ctx.inTableCell = prevInTableCell;

  // Normalize any stray newlines inside segments and join block segments with `<br>`
  const joined = segments
    .map((seg) => seg.replace(/\r\n|\r|\n/g, '<br>'))
    .join('<br>')
    .replace(/(?:<br>){3,}/g, '<br><br>');

  // Strip leading or trailing `<br>` produced by leading/trailing empty `<br>` tags
  let result = trimAsciiSpaces(joined);
  while (result.startsWith('<br>')) result = trimAsciiSpaces(result.slice(4));
  while (result.endsWith('<br>')) result = trimAsciiSpaces(result.slice(0, -4));
  return result;
}

function parsePositiveIntAttr(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value.trim(), 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : fallback;
}

interface RawTableRow {
  readonly cells: HtmlElementNode[];
  readonly inThead: boolean;
}

function collectTableRows(table: HtmlElementNode): RawTableRow[] {
  const rows: RawTableRow[] = [];
  const visit = (nodes: HtmlNode[], inThead: boolean): void => {
    for (const node of nodes) {
      if (node.kind !== 'element') continue;
      if (node.tag === 'thead') {
        visit(node.children, true);
      } else if (node.tag === 'tbody' || node.tag === 'tfoot') {
        visit(node.children, false);
      } else if (node.tag === 'tr') {
        const cells = node.children.filter(
          (child): child is HtmlElementNode =>
            child.kind === 'element' && (child.tag === 'th' || child.tag === 'td'),
        );
        if (cells.length > 0) rows.push({ inThead, cells });
      }
    }
  };
  visit(table.children, false);
  return rows;
}

function renderTableBlock(table: HtmlElementNode, ctx: RenderContext): string {
  const parts: string[] = [];

  // Caption, if present, renders as a standalone line right above the GFM table
  const captionNode = table.children.find(
    (child): child is HtmlElementNode => child.kind === 'element' && child.tag === 'caption',
  );
  if (captionNode) {
    const captionText = trimAsciiSpaces(renderInlineNodes(captionNode.children, ctx));
    if (captionText !== '') parts.push(captionText);
  }

  const rawRows = collectTableRows(table);
  const firstRow = rawRows[0];
  if (!firstRow) return parts.join('\n\n');

  /* Legacy CISA MARs wrap the entire report — headings, lists, and inner data
   * tables — inside a single-cell layout table. Unwrap a 1x1 body-only wrapper
   * that contains nested tables so inner structure and data tables render cleanly. */
  const onlyCell =
    rawRows.length === 1 && firstRow.cells.length === 1 ? firstRow.cells[0] : undefined;
  if (!captionNode && !firstRow.inThead && onlyCell?.tag === 'td' && onlyCell.hasTable) {
    return renderBlocks(onlyCell.children, ctx);
  }

  const rawCellCount = rawRows.reduce((sum, row) => sum + row.cells.length, 0);
  const maxExpandedCells = Math.max(1000, rawCellCount * 4);
  let expandedCells = 0;

  // Expand colspan/rowspan onto a bounded 2D grid
  const grid: string[][] = Array.from({ length: rawRows.length }, () => []);
  const cellIsHeader: boolean[][] = Array.from({ length: rawRows.length }, () => []);
  const occupied: boolean[][] = Array.from({ length: rawRows.length }, () => []);

  for (let r = 0; r < rawRows.length; r++) {
    const row = rawRows[r];
    const occupiedRow = occupied[r];
    if (!row || !occupiedRow) continue;
    let col = 0;
    for (const cell of row.cells) {
      while (occupiedRow[col]) col++;
      const text = renderTableCell(cell, ctx);
      const isTh = cell.tag === 'th';
      const colspan = Math.min(
        parsePositiveIntAttr(cell.attrs?.get('colspan'), 1),
        MAX_TABLE_COLSPAN,
      );
      const rowspan = Math.min(
        parsePositiveIntAttr(cell.attrs?.get('rowspan'), 1),
        rawRows.length - r,
      );

      for (let dr = 0; dr < rowspan; dr++) {
        const targetRow = r + dr;
        const occTarget = occupied[targetRow];
        const gridTarget = grid[targetRow];
        const hdrTarget = cellIsHeader[targetRow];
        if (!occTarget || !gridTarget || !hdrTarget) break;
        for (let dc = 0; dc < colspan; dc++) {
          if (expandedCells >= maxExpandedCells && (dr > 0 || dc > 0)) break;
          const targetCol = col + dc;
          occTarget[targetCol] = true;
          gridTarget[targetCol] = dr === 0 && dc === 0 ? text : '';
          hdrTarget[targetCol] = dr === 0 && dc === 0 ? isTh : false;
          expandedCells++;
        }
      }
      col += colspan;
    }
  }

  let colCount = 0;
  for (const row of grid) {
    if (row.length > colCount) colCount = row.length;
  }
  if (colCount === 0) return parts.join('\n\n');

  const formatRow = (rowIdx: number, boldThCells: boolean): string => {
    const rowCells = grid[rowIdx];
    const rowHeaders = cellIsHeader[rowIdx];
    const cells: string[] = [];
    for (let c = 0; c < colCount; c++) {
      let value = rowCells?.[c] ?? '';
      if (boldThCells && rowHeaders?.[c] && value !== '' && !value.startsWith('**')) {
        value = wrapEmphasis(value, '**');
      }
      cells.push(value);
    }
    return `| ${cells.join(' | ')} |`;
  };

  const hasExplicitHeader = firstRow.inThead || firstRow.cells.every((cell) => cell.tag === 'th');

  const tableLines: string[] = [];
  const separator = `| ${Array.from({ length: colCount }, () => '---').join(' | ')} |`;

  if (hasExplicitHeader) {
    tableLines.push(formatRow(0, false));
    tableLines.push(separator);
    for (let r = 1; r < grid.length; r++) {
      tableLines.push(formatRow(r, true));
    }
  } else {
    // Headerless key-value or tbody-only table: empty header keeps all data rows in tbody
    tableLines.push(`| ${Array.from({ length: colCount }, () => '').join(' | ')} |`);
    tableLines.push(separator);
    for (let r = 0; r < grid.length; r++) {
      tableLines.push(formatRow(r, true));
    }
  }

  parts.push(tableLines.join('\n'));
  return parts.join('\n\n');
}

/** Render a `<li>`'s children, keeping an immediately nested `<ul>`/`<ol>` tight. */
function renderListItem(nodes: HtmlNode[], ctx: RenderContext): string {
  const parts: Array<{ text: string; tight: boolean }> = [];
  let inlineAcc: HtmlNode[] = [];

  const flushInline = (): void => {
    if (inlineAcc.length === 0) return;
    const text = trimOuterSpaceAndNewlines(renderInlineNodes(inlineAcc, ctx));
    inlineAcc = [];
    if (text !== '') parts.push({ text, tight: true });
  };

  for (const node of nodes) {
    if (node.kind === 'text') {
      inlineAcc.push(node);
      continue;
    }
    if (node.tag === 'ul' || node.tag === 'ol') {
      flushInline();
      const nested = renderListBlock(node, ctx);
      if (nested !== '') parts.push({ text: nested, tight: true });
      continue;
    }
    if (BLOCK_TAGS.has(node.tag) || node.hasBlock) {
      flushInline();
      const rendered = renderBlocks([node], ctx);
      if (rendered !== '') parts.push({ text: rendered, tight: false });
      continue;
    }
    inlineAcc.push(node);
  }
  flushInline();

  const firstPart = parts[0];
  if (!firstPart) return '';
  let out = firstPart.text;
  for (let i = 1; i < parts.length; i++) {
    const prev = parts[i - 1];
    const curr = parts[i];
    if (!prev || !curr) continue;
    out += prev.tight && curr.tight ? `\n${curr.text}` : `\n\n${curr.text}`;
  }
  return out;
}

function renderListBlock(list: HtmlElementNode, ctx: RenderContext): string {
  const ordered = list.tag === 'ol';
  const depth = ctx.listDepth;
  if (depth >= MAX_LIST_DEPTH) {
    const flattened: string[] = [];
    for (const child of list.children) {
      if (child.kind !== 'element' || child.tag !== 'li') continue;
      const renderedItem = renderListItem(child.children, ctx);
      if (renderedItem !== '') flattened.push(renderedItem);
    }
    return flattened.join('\n');
  }
  ctx.listDepth = depth + 1;

  let itemNumber = ordered ? parsePositiveIntAttr(list.attrs?.get('start'), 1) : 1;
  const lines: string[] = [];

  for (const child of list.children) {
    if (child.kind !== 'element' || child.tag !== 'li') continue;
    const marker = ordered ? `${itemNumber}. ` : '- ';
    itemNumber++;
    const renderedItem = renderListItem(child.children, ctx);
    if (renderedItem === '') continue;
    const continuationIndent = ' '.repeat(marker.length);
    const itemLines = renderedItem.split('\n');
    lines.push(`${marker}${itemLines[0] ?? ''}`);
    for (let idx = 1; idx < itemLines.length; idx++) {
      const line = itemLines[idx] ?? '';
      lines.push(line === '' ? '' : `${continuationIndent}${line}`);
    }
  }

  ctx.listDepth = depth;
  return lines.join('\n');
}

function renderBlockquoteBlock(blockquote: HtmlElementNode, ctx: RenderContext): string {
  const depth = ctx.blockquoteDepth;
  if (depth >= MAX_BLOCKQUOTE_DEPTH) {
    return renderBlocks(blockquote.children, ctx);
  }
  ctx.blockquoteDepth = depth + 1;
  const inner = renderBlocks(blockquote.children, ctx);
  ctx.blockquoteDepth = depth;
  if (inner === '') return '';
  return inner
    .split('\n')
    .map((line) => (line === '' ? '>' : `> ${line}`))
    .join('\n');
}

/** Render an HTML5 block-containing `<a href="...">` without dropping its destination URL. */
function renderAnchorBlock(anchor: HtmlElementNode, ctx: RenderContext): string {
  const href = resolveAnchorHref(anchor.attrs?.get('href') ?? '', ctx.itemLink);
  if (!href) return renderBlocks(anchor.children, ctx);

  const nonBlankChildren = anchor.children.filter(
    (child) => !(child.kind === 'text' && trimOuterSpaceAndNewlines(child.value) === ''),
  );
  const onlyChild = nonBlankChildren.length === 1 ? nonBlankChildren[0] : undefined;
  const dest = escapeDestination(href, ctx.inTableCell);

  /* Common `<a href="..."><p>Link text</p></a>` or `<a href="..."><div>Link text</div></a>`
   * collapses cleanly into one inline Markdown link. */
  if (
    onlyChild?.kind === 'element' &&
    (onlyChild.tag === 'p' || onlyChild.tag === 'div') &&
    !onlyChild.hasBlock
  ) {
    const label = trimOuterSpaceAndNewlines(renderInlineNodes(onlyChild.children, ctx));
    const effectiveLabel = label === '' ? escapeMarkdownInline(href) : label;
    return `[${effectiveLabel}](${dest})`;
  }

  const inner = renderBlocks(anchor.children, ctx);
  const linkLine = `[${escapeMarkdownInline(href)}](${dest})`;
  return inner === '' ? linkLine : `${inner}\n\n${linkLine}`;
}

/** Render a list of block/inline HTML nodes into Markdown blocks separated by blank lines. */
function renderBlocks(nodes: HtmlNode[], ctx: RenderContext): string {
  const blocks: string[] = [];
  let inlineAcc: HtmlNode[] = [];

  const flushInline = (): void => {
    if (inlineAcc.length === 0) return;
    const text = trimOuterSpaceAndNewlines(renderInlineNodes(inlineAcc, ctx));
    inlineAcc = [];
    if (text !== '') blocks.push(text);
  };

  for (const node of nodes) {
    if (node.kind === 'text') {
      inlineAcc.push(node);
      continue;
    }

    const { tag } = node;

    if (HEADING_TAGS.has(tag)) {
      flushInline();
      const level = Number.parseInt(tag.slice(1), 10);
      const headingText = trimAsciiSpaces(
        renderInlineNodes(node.children, ctx).replace(/\\\n|\r\n|\r|\n/g, ' '),
      );
      if (headingText !== '') {
        blocks.push(`${'#'.repeat(level)} ${headingText}`);
      }
      continue;
    }

    if (tag === 'p' || tag === 'figcaption') {
      flushInline();
      if (node.hasBlock) {
        const inner = renderBlocks(node.children, ctx);
        if (inner !== '') blocks.push(inner);
      } else {
        const para = trimOuterSpaceAndNewlines(renderInlineNodes(node.children, ctx));
        if (para !== '') blocks.push(para);
      }
      continue;
    }

    if (tag === 'hr') {
      flushInline();
      blocks.push('---');
      continue;
    }

    if (tag === 'pre') {
      flushInline();
      const raw = collectRawText(node.children, true);
      if (raw.trim() !== '') {
        blocks.push(renderCodeFence(raw, extractCodeLanguage(node)));
      }
      continue;
    }

    if (tag === 'ul' || tag === 'ol') {
      flushInline();
      const rendered = renderListBlock(node, ctx);
      if (rendered !== '') blocks.push(rendered);
      continue;
    }

    if (tag === 'blockquote') {
      flushInline();
      const rendered = renderBlockquoteBlock(node, ctx);
      if (rendered !== '') blocks.push(rendered);
      continue;
    }

    if (tag === 'table') {
      flushInline();
      const rendered = renderTableBlock(node, ctx);
      if (rendered !== '') blocks.push(rendered);
      continue;
    }

    if (tag === 'dt') {
      flushInline();
      const term = trimOuterSpaceAndNewlines(renderInlineNodes(node.children, ctx));
      if (term !== '') blocks.push(wrapEmphasis(term, '**'));
      continue;
    }

    if (tag === 'a' && node.hasBlock) {
      flushInline();
      const rendered = renderAnchorBlock(node, ctx);
      if (rendered !== '') blocks.push(rendered);
      continue;
    }

    // Block containers, or inline elements wrapping malformed block children (e.g. `<strong><p>...</p></strong>`)
    if (BLOCK_TAGS.has(tag) || node.hasBlock) {
      flushInline();
      const inner = renderBlocks(node.children, ctx);
      if (inner !== '') blocks.push(inner);
      continue;
    }

    inlineAcc.push(node);
  }

  flushInline();
  return blocks.join('\n\n');
}

/** Options for {@link feedHtmlToMarkdown}. */
export interface FeedHtmlToMarkdownOptions {
  /** Item canonical URL used to resolve `#fragment` anchors when HTTP(S). */
  itemLink?: string;
}

/**
 * Convert one RSS `<description>` body (HTML encoded once for XML transport)
 * into CommonMark + GFM Markdown in linear time with zero external dependencies.
 *
 * Preserves headings, nested lists, GFM tables (including headerless key-value
 * tables, captions, spans, and multiline cells), blockquotes, code blocks,
 * inline code, links (`http`, `https`, `mailto`), images (`http`, `https`), and
 * figures while stripping `<script>`, `<style>`, and comments and escaping all
 * upstream text so it round-trips cleanly through CommonMark without raw HTML
 * leakage.
 */
export function feedHtmlToMarkdown(
  description: string,
  options?: FeedHtmlToMarkdownOptions,
): string {
  if (description === '') return '';
  const html = decodeXmlEntitiesOnce(description);
  const tokens = tokenizeHtml(html);
  const tree = buildHtmlTree(tokens);
  const ctx: RenderContext = {
    ...(options?.itemLink ? { itemLink: options.itemLink } : {}),
    blockquoteDepth: 0,
    inEm: false,
    inStrong: false,
    inTableCell: false,
    listDepth: 0,
  };
  return renderBlocks(tree.children, ctx);
}

/**
 * Normalize a feed `pubDate` to an ISO 8601 UTC timestamp. The feeds emit RFC
 * 822 dates in two shapes — two-digit years with numeric offsets
 * (`Fri, 18 Sep 26 12:00:00 +0000`) and four-digit years with named US time
 * zones (`Mon, 19 Oct 2026 15:18:07 EDT`, `Wed, 16 Dec 2026 18:20:11 EST`) —
 * both of which `Date` resolves accurately; an unparseable value is passed
 * through verbatim rather than replaced with a fabricated timestamp.
 */
export function normalizePubDate(pubDate: string): string {
  const parsed = new Date(pubDate.trim());
  return Number.isNaN(parsed.getTime()) ? pubDate.trim() : parsed.toISOString();
}

/**
 * Extract the advisory ID from a feed item link, uppercased so it chains straight
 * into `cisa_get_advisory`. Returns `undefined` for a link that is not an ICS
 * advisory page, and for one whose slug is not an advisory ID.
 *
 * The slug is whatever cisa.gov put in the URL — a landing page, a re-issue
 * suffix, an older `ics-alert-` document — while the field this feeds is
 * published under the advisory-ID pattern and is advertised as ready to pass to
 * `cisa_get_advisory`. A slug that does not match cannot be looked up, and
 * returning it would fail validation for the whole window rather than for itself.
 */
export function advisoryIdFromLink(link: string): string | undefined {
  const match = /\/(?:ics-advisories|ics-medical-advisories)\/([a-z0-9-]+)/i.exec(link);
  if (!match?.[1]) return undefined;
  const advisoryId = match[1].toUpperCase();
  return ADVISORY_ID_PATTERN.test(advisoryId) ? advisoryId : undefined;
}
