/**
 * @fileoverview Unit and linear-time CPU tests for search-text length checks
 * and shared singular/plural word pairing.
 * @module tests/services/search-text.test
 */

import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { describe, expect, it } from 'vitest';
import {
  assertSearchTextLength,
  MAX_SEARCH_TEXT_LENGTH,
  wordNumberVariants,
} from '@/services/search-text.js';

const TIMING_SIZES = [5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 320_000] as const;

function threadCpuMs(fn: () => void, runs: number): number {
  const before = process.threadCpuUsage();
  for (let i = 0; i < runs; i++) fn();
  const after = process.threadCpuUsage();
  return (after.user - before.user + (after.system - before.system)) / 1000 / runs;
}

function assertLinearCpu(
  fn: (input: string) => unknown,
  build: (length: number) => string,
  maxCpuMs = 500,
): void {
  const baseSize = TIMING_SIZES[0];
  const baseInput = build(baseSize);
  fn(baseInput);

  let baseRuns = 32;
  while (threadCpuMs(() => fn(baseInput), baseRuns) * baseRuns < 1 && baseRuns < 4096) {
    baseRuns *= 2;
  }

  let bestFullRatio = Number.POSITIVE_INFINITY;
  let bestMaxMs = Number.POSITIVE_INFINITY;

  for (const size of TIMING_SIZES.slice(1)) {
    const input = build(size);
    fn(input);
    const scale = size / baseSize;
    const runs = Math.max(1, Math.round(baseRuns / scale));
    let bestPairedRatio = Number.POSITIVE_INFINITY;
    let bestSizeMs = Number.POSITIVE_INFINITY;

    for (let round = 0; round < 5; round++) {
      const baseMs = Math.max(
        threadCpuMs(() => fn(baseInput), baseRuns),
        0.005,
      );
      const sizeMs = threadCpuMs(() => fn(input), runs);
      bestSizeMs = Math.min(bestSizeMs, sizeMs);
      bestPairedRatio = Math.min(bestPairedRatio, sizeMs / baseMs);
    }

    expect(bestSizeMs).toBeLessThan(maxCpuMs);
    if (size === TIMING_SIZES.at(-1)) {
      bestFullRatio = bestPairedRatio;
      bestMaxMs = bestSizeMs;
    }
  }

  expect(bestFullRatio).toBeLessThan(256);
  expect(bestMaxMs).toBeLessThan(maxCpuMs);
}

describe('assertSearchTextLength', () => {
  it('accepts values up to MAX_SEARCH_TEXT_LENGTH and rejects longer values', () => {
    expect(() => assertSearchTextLength('a'.repeat(MAX_SEARCH_TEXT_LENGTH), 'q')).not.toThrow();
    let thrown: unknown;
    try {
      assertSearchTextLength('a'.repeat(MAX_SEARCH_TEXT_LENGTH + 1), 'q');
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toMatchObject({
      code: JsonRpcErrorCode.ValidationError,
      data: {
        reason: 'search_text_too_long',
        field: 'q',
        length: MAX_SEARCH_TEXT_LENGTH + 1,
        limit: MAX_SEARCH_TEXT_LENGTH,
        recovery: { hint: expect.stringContaining('Shorten q') },
      },
    });
  });
});

describe('wordNumberVariants', () => {
  it.each([
    ['-ss singular and -sses plural', 'bypass', 'bypasses', ['bypass', 'bypasses']],
    ['-ss process', 'process', 'processes', ['process', 'processes']],
    ['-ss address', 'address', 'addresses', ['address', 'addresses']],
    ['-ss access', 'access', 'accesses', ['access', 'accesses']],
    [
      'consonant+y / consonant+ies',
      'vulnerability',
      'vulnerabilities',
      ['vulnerabilities', 'vulnerability'],
    ],
    ['community / communities', 'community', 'communities', ['communities', 'community']],
    ['proxy / proxies', 'proxy', 'proxies', ['proxies', 'proxy']],
    ['4-char consonant+ies', 'fly', 'flies', ['flies', 'fly']],
    ['-ch / -ches', 'switch', 'switches', ['switch', 'switches']],
    ['-sh / -shes', 'crash', 'crashes', ['crash', 'crashes']],
    ['-x / -xes (5+ chars)', 'fix', 'fixes', ['fix', 'fixes']],
    ['4-char -xes drops -s only', 'axe', 'axes', ['axe', 'axes']],
    ['single-s -se / -ses database', 'database', 'databases', ['database', 'databases']],
    ['single-s -se / -ses release', 'release', 'releases', ['release', 'releases']],
    ['single-s -se / -ses response', 'response', 'responses', ['response', 'responses']],
    ['single-s -se / -ses case', 'case', 'cases', ['case', 'cases']],
    ['single-s -se / -ses base', 'base', 'bases', ['base', 'bases']],
    ['single-s -se / -ses use', 'use', 'uses', ['use', 'uses']],
    ['vowel+y relay / relays', 'relay', 'relays', ['relay', 'relays']],
    ['regular pump / pumps', 'pump', 'pumps', ['pump', 'pumps']],
    ['regular overflow / overflows', 'overflow', 'overflows', ['overflow', 'overflows']],
    ['acronym api / apis', 'api', 'apis', ['api', 'apis']],
    ['acronym hmi / hmis', 'hmi', 'hmis', ['hmi', 'hmis']],
    ['acronym plc / plcs', 'plc', 'plcs', ['plc', 'plcs']],
    ['acronym cve / cves', 'cve', 'cves', ['cve', 'cves']],
    ['acronym cwe / cwes', 'cwe', 'cwes', ['cwe', 'cwes']],
  ])('pairs %s symmetrically and canonically (%s ↔ %s)', (_label, singular, plural, expected) => {
    expect(wordNumberVariants(singular)).toEqual(expected);
    expect(wordNumberVariants(plural)).toEqual(expected);
    expect(wordNumberVariants(singular.toUpperCase())).toEqual(expected);
    expect(wordNumberVariants(plural.toUpperCase())).toEqual(expected);
  });

  it('keeps three-letter words ending in -s single-form instead of shortening or expanding with -es', () => {
    expect(wordNumberVariants('UPS')).toEqual(['ups']);
    expect(wordNumberVariants('DCS')).toEqual(['dcs']);
    expect(wordNumberVariants('SIS')).toEqual(['sis']);
    expect(wordNumberVariants('CAS')).toEqual(['cas']);
    expect(wordNumberVariants('PoS')).toEqual(['pos']);
    expect(wordNumberVariants('BAS')).toEqual(['bas']);
    expect(wordNumberVariants('DoS')).toEqual(['dos']);
    expect(wordNumberVariants('iOS')).toEqual(['ios']);
    expect(wordNumberVariants('xss')).toEqual(['xss']);
  });

  it.each([
    'http',
    'https',
    'new',
    'news',
    'window',
    'windows',
    'bio',
    'bios',
    'rto',
    'rtos',
    'dtl',
    'dtls',
    'fip',
    'fips',
    'doe',
    'does',
    'thu',
    'thus',
  ])('keeps unpaired non-plural %j single-form in both cases', (word) => {
    expect(wordNumberVariants(word)).toEqual([word]);
    expect(wordNumberVariants(word.toUpperCase())).toEqual([word]);
  });

  it.each([
    's7',
    '1507s',
    'genesis64',
    'S7-1500',
    'SSA-045512',
    'OR',
    'io',
    'a',
    'Électrique',
    '２',
    'acme*',
    'NEAR/2',
  ])('keeps non-letter, mixed, or short token %j unchanged', (token) => {
    expect(wordNumberVariants(token)).toEqual([token]);
  });

  it('documents known suffix boundaries cleanly without throwing or over-stripping', () => {
    expect(wordNumberVariants('cookie')).toEqual(['cookie', 'cookies']);
    expect(wordNumberVariants('cookies')).toEqual(['cookies', 'cooky']);
    expect(wordNumberVariants('cache')).toEqual(['cache', 'caches']);
    expect(wordNumberVariants('caches')).toEqual(['cach', 'caches']);
    expect(wordNumberVariants('siemens')).toEqual(['siemen', 'siemens']);
  });

  it('runs in linear thread CPU time across 64x growth on worst-case shapes', () => {
    assertLinearCpu(wordNumberVariants, (n) => `${'a'.repeat(n - 4)}sses`);
    assertLinearCpu(wordNumberVariants, (n) => `${'b'.repeat(n - 3)}ies`);
    assertLinearCpu(wordNumberVariants, (n) => '('.repeat(n));
    assertLinearCpu(wordNumberVariants, (n) => `${'§1 x'.repeat(n / 4)}\ny`);
    assertLinearCpu(wordNumberVariants, (n) => '  \r\n'.repeat(n / 4));
  }, 0);
});
