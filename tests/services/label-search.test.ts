/**
 * @fileoverview Unit tests for folded label matching, validation, ranked
 * suggestions, and overflow wording.
 * @module tests/services/label-search.test
 */

import { JsonRpcErrorCode } from '@cyanheads/mcp-ts-core/errors';
import { describe, expect, it } from 'vitest';
import {
  foldLabel,
  labelNeedle,
  labelOverflowNotice,
  MAX_LABEL_SUGGESTIONS,
  rankLabels,
} from '@/services/label-search.js';

const asciiTokens = (text: string) => text.match(/[\p{L}\p{N}]+/gu) ?? [];

describe('foldLabel', () => {
  it('folds case, accents, combining marks, final sigma, dashes, curly quotes, and spaces', () => {
    expect(foldLabel('Dassault Systèmes')).toBe('dassault systemes');
    expect(foldLabel('Dra\u0308ger')).toBe('drager');
    expect(foldLabel('“Commerce”\u202f– ‘Built‑in’ ς')).toBe('"commerce" - \'built-in\' σ');
  });
});

describe('labelNeedle', () => {
  it('returns the folded needle when visible characters remain', () => {
    expect(labelNeedle('  Siemens AG  ', 'vendor')).toBe('  siemens ag  ');
  });

  it.each(['vendor', 'product', 'vendorProject', 'productQuery'] as const)(
    'throws empty_search_text for mark-only %s',
    (field) => {
      let thrown: unknown;
      try {
        labelNeedle('\u0301\u0302', field);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toMatchObject({
        code: JsonRpcErrorCode.ValidationError,
        data: {
          reason: 'empty_search_text',
          field,
          recovery: { hint: expect.stringContaining(field) },
        },
      });
    },
  );
});

describe('rankLabels', () => {
  it('returns empty labels and zero total when no token matches or query has no tokens', () => {
    const counts = new Map([['Siemens', 10]]);
    expect(rankLabels('NoMatch', counts, asciiTokens)).toEqual({ labels: [], total: 0 });
    expect(rankLabels('---', counts, asciiTokens)).toEqual({ labels: [], total: 0 });
  });

  it('orders candidates by shared whole tokens desc, count desc, then en locale asc', () => {
    const counts = new Map([
      ['Zebra Maple', 1],
      ['Acme Corp', 2],
      ['Blue Acme', 1],
      ['Ácme-Maple', 1],
      ['Acme Maple Maple', 1],
    ]);
    expect(rankLabels('Ácme Maple extra', counts, asciiTokens)).toEqual({
      total: 5,
      labels: [
        { label: 'Acme Maple Maple', count: 1, shared: 2 },
        { label: 'Ácme-Maple', count: 1, shared: 2 },
        { label: 'Acme Corp', count: 2, shared: 1 },
        { label: 'Blue Acme', count: 1, shared: 1 },
        { label: 'Zebra Maple', count: 1, shared: 1 },
      ],
    });
  });

  it('keeps all 10 candidates uncapped when total equals 10', () => {
    const counts = new Map(
      Array.from({ length: 10 }, (_, i) => [`Widget ${String(i + 1).padStart(2, '0')}`, i + 1]),
    );
    const ranked = rankLabels('Widget missing', counts, asciiTokens);
    expect(ranked.total).toBe(10);
    expect(ranked.labels).toHaveLength(10);
    expect(ranked.labels[0]).toEqual({ label: 'Widget 10', count: 10, shared: 1 });
    expect(ranked.labels[9]).toEqual({ label: 'Widget 01', count: 1, shared: 1 });
  });

  it('caps labels at 10 while reporting full total for 11 and 3,100 matching candidates', () => {
    const eleven = new Map(
      Array.from({ length: 11 }, (_, i) => [
        `SIMATIC Model ${String(i + 1).padStart(2, '0')}`,
        i + 1,
      ]),
    );
    const ranked11 = rankLabels('SIMATIC Missing', eleven, asciiTokens);
    expect(ranked11.total).toBe(11);
    expect(ranked11.labels).toHaveLength(10);
    expect(ranked11.labels[0]?.label).toBe('SIMATIC Model 11');
    expect(ranked11.labels[9]?.label).toBe('SIMATIC Model 02');

    const many = new Map<string, number>();
    for (let i = 1; i <= 3100; i++) {
      many.set(`SIMATIC S7-${String(i).padStart(4, '0')}`, i);
    }
    const rankedMany = rankLabels('SIMATIC S7-9999 CPU', many, asciiTokens);
    expect(rankedMany.total).toBe(3100);
    expect(rankedMany.labels).toHaveLength(MAX_LABEL_SUGGESTIONS);
    expect(rankedMany.labels[0]).toEqual({ label: 'SIMATIC S7-3100', count: 3100, shared: 2 });
    expect(rankedMany.labels[9]).toEqual({ label: 'SIMATIC S7-3091', count: 3091, shared: 2 });
  });
});

describe('labelOverflowNotice', () => {
  it('returns undefined when all matching labels were shown', () => {
    expect(labelOverflowNotice(0, 0, 'product')).toBeUndefined();
    expect(labelOverflowNotice(4, 4, 'vendorProject')).toBeUndefined();
    expect(labelOverflowNotice(10, 10, 'product')).toBeUndefined();
  });

  it('uses singular agreement when total is 11 (1 remaining)', () => {
    expect(labelOverflowNotice(10, 11, 'product')).toBe(
      '1 more label shares a word; search a shorter part of the name (a model or family word) to match it.',
    );
    expect(labelOverflowNotice(10, 11, 'vendor')).toBe(
      '1 more label shares a word; search a shorter part of the name to match it.',
    );
  });

  it('uses thousands-grouped plural agreement when more than 1 label remains', () => {
    expect(labelOverflowNotice(10, 3100, 'product')).toBe(
      '3,090 more labels share a word; search a shorter part of the name (a model or family word) to match them.',
    );
    expect(labelOverflowNotice(10, 58, 'product')).toBe(
      '48 more labels share a word; search a shorter part of the name (a model or family word) to match them.',
    );
    expect(labelOverflowNotice(10, 70, 'vendor')).toBe(
      '60 more labels share a word; search a shorter part of the name to match them.',
    );
  });
});
