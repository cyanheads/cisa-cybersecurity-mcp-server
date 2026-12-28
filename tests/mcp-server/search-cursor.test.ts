/**
 * @fileoverview Query scope and legacy search cursor compatibility.
 * @module tests/mcp-server/search-cursor.test
 */

import { describe, expect, it } from 'vitest';
import { searchCursor } from '@/mcp-server/search-cursor.js';

const encode = (state: unknown) => Buffer.from(JSON.stringify(state)).toString('base64');
const rejectCursor = (): never => {
  throw new Error('invalid_cursor');
};

describe('searchCursor', () => {
  const scope = searchCursor('cisa_search_kev', { vendorProject: 'microsoft', ransomware: false });

  it('continues the same effective query and binds the cursor to one tool', () => {
    const token = scope.next(17, 5);
    expect(scope.offset(token, rejectCursor)).toBe(17);
    expect(Buffer.from(token, 'base64url').toString()).not.toContain('microsoft');
    const reordered = searchCursor('cisa_search_kev', {
      ransomware: false,
      vendorProject: 'microsoft',
    });
    expect(reordered.offset(token, rejectCursor)).toBe(17);

    const changed = searchCursor('cisa_search_kev', { vendorProject: 'microsoft' });
    const otherTool = searchCursor('cisa_search_ics_advisories', {
      vendorProject: 'microsoft',
      ransomware: false,
    });
    expect(() => changed.offset(token, rejectCursor)).toThrow('invalid_cursor');
    expect(() => otherTool.offset(token, rejectCursor)).toThrow('invalid_cursor');
  });

  it('continues padded legacy tokens with a safe offset, even beyond the current result set', () => {
    expect(scope.offset(encode({ offset: 17, limit: 5 }), rejectCursor)).toBe(17);
    expect(scope.offset(encode({ offset: Number.MAX_SAFE_INTEGER, limit: 5 }), rejectCursor)).toBe(
      Number.MAX_SAFE_INTEGER,
    );
    expect(scope.offset(undefined, rejectCursor)).toBe(0);
    expect(scope.offset('', rejectCursor)).toBe(0);
  });

  it('accepts a pre-folding scope only for the original filters', () => {
    // Captured from 0.6.2 for vendorProject=systèmes and ransomware=false.
    const old =
      'eyJvZmZzZXQiOjE3LCJsaW1pdCI6NSwic2NvcGUiOiIyOGZhMTdiMWQ3YTQwMGY3NzJiODBjNzQ3MWIwYjhjZjNjZWYwOTVmZmYyNzMyYzRkMTBlN2M2MGJjNzVjMmRhIn0';
    const cursor = (ransomware: boolean) =>
      searchCursor(
        'cisa_search_kev',
        { vendorProject: 'systemes', ransomware },
        { vendorProject: 'systèmes' },
      );
    expect(cursor(false).offset(old, rejectCursor)).toBe(17);
    expect(() => cursor(true).offset(old, rejectCursor)).toThrow('invalid_cursor');
  });

  it.each([null, {}, [], 42, '', '0'.repeat(63), 'X'.repeat(64)])(
    'rejects a malformed scope %j instead of treating it as legacy',
    (malformed) => {
      expect(() =>
        scope.offset(encode({ offset: 17, limit: 5, scope: malformed }), rejectCursor),
      ).toThrow('invalid_cursor');
    },
  );

  it.each([
    ' ',
    'invalid',
    encode({ offset: -1, limit: 5 }),
    encode({ offset: Number.MAX_SAFE_INTEGER + 1, limit: 5 }),
    encode({ offset: 1, limit: 0 }),
    encode({ offset: 1.5, limit: 5 }),
    `${encode({ offset: 17, limit: 5 })}!`,
  ])('rejects invalid encoding or position %s', (token) => {
    expect(() => scope.offset(token, rejectCursor)).toThrow('invalid_cursor');
  });

  it('binds changedFrom and changedTo into cisa_search_kev cursor scopes', () => {
    const windowed = searchCursor('cisa_search_kev', {
      changedFrom: '2025-10-01',
      changedTo: '2025-10-31',
      sortBy: 'dateAdded',
      order: 'desc',
    });
    const token = windowed.next(25, 25);
    expect(windowed.offset(token, rejectCursor)).toBe(25);

    const differentFrom = searchCursor('cisa_search_kev', {
      changedFrom: '2025-10-02',
      changedTo: '2025-10-31',
      sortBy: 'dateAdded',
      order: 'desc',
    });
    const differentTo = searchCursor('cisa_search_kev', {
      changedFrom: '2025-10-01',
      changedTo: '2025-11-01',
      sortBy: 'dateAdded',
      order: 'desc',
    });
    const omittedWindow = searchCursor('cisa_search_kev', {
      sortBy: 'dateAdded',
      order: 'desc',
    });
    expect(() => differentFrom.offset(token, rejectCursor)).toThrow('invalid_cursor');
    expect(() => differentTo.offset(token, rejectCursor)).toThrow('invalid_cursor');
    expect(() => omittedWindow.offset(token, rejectCursor)).toThrow('invalid_cursor');
  });
});
