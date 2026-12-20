/**
 * @fileoverview Position cursors scoped to a CISA search tool and its effective query.
 * @module mcp-server/search-cursor
 */

import { createHash } from 'node:crypto';
import { z } from '@cyanheads/mcp-ts-core';
import { encodeCursor } from '@cyanheads/mcp-ts-core/utils';
import { decodeCursorJson } from '@/mcp-server/decode-cursor-json.js';

const CursorState = z.object({
  offset: z.int().nonnegative(),
  limit: z.int().positive(),
  scope: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
});

type QueryValue = string | number | boolean | readonly string[] | undefined;

type SearchQuery = Readonly<Record<string, QueryValue>>;

function cursorScope(tool: string, query: SearchQuery): string {
  const fields = Object.keys(query)
    .sort()
    .flatMap((key) => (query[key] === undefined ? [] : [[key, query[key]]]));
  return createHash('sha256')
    .update(JSON.stringify([tool, fields]))
    .digest('hex');
}

/** Bind continuations to the current filters and order. Older tokens used different label keys. */
export function searchCursor(
  tool: 'cisa_search_kev' | 'cisa_search_ics_advisories',
  query: SearchQuery,
  legacyOverrides?: SearchQuery,
) {
  const scope = cursorScope(tool, query);
  return {
    offset(token: string | undefined, invalid: () => never): number {
      if (token === undefined || token === '') return 0;
      const state = CursorState.safeParse(decodeCursorJson(token));
      if (!state.success) return invalid();
      const { scope: issued, offset } = state.data;
      if (issued === undefined || issued === scope) return offset;
      if (legacyOverrides && issued === cursorScope(tool, { ...query, ...legacyOverrides })) {
        return offset;
      }
      return invalid();
    },
    next(offset: number, limit: number): string {
      return encodeCursor({ offset, limit, scope });
    },
  };
}
