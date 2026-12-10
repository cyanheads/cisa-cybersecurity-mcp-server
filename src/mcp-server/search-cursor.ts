/**
 * @fileoverview Position cursors scoped to a CISA search tool and its effective query.
 * @module mcp-server/search-cursor
 */

import { createHash } from 'node:crypto';
import { z } from '@cyanheads/mcp-ts-core';
import { encodeCursor } from '@cyanheads/mcp-ts-core/utils';

const CursorState = z.object({
  offset: z.int().nonnegative(),
  limit: z.int().positive(),
  scope: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
});

function readJson(token: string): unknown {
  const encoded = token.replace(/\s/g, '');
  if (
    !/^[A-Za-z0-9+/_-]+={0,2}$/.test(encoded) ||
    (encoded.endsWith('=') ? encoded.length % 4 !== 0 : encoded.length % 4 === 1)
  ) {
    return;
  }
  try {
    return JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'));
  } catch (error) {
    if (error instanceof SyntaxError) return;
    throw error;
  }
}

type QueryValue = string | number | boolean | readonly string[] | undefined;

/** Bind continuations to the effective filters and order, excluding presentation and paging inputs. */
export function searchCursor(
  tool: 'cisa_search_kev' | 'cisa_search_ics_advisories',
  query: Readonly<Record<string, QueryValue>>,
) {
  const fields = Object.keys(query)
    .sort()
    .flatMap((key) => (query[key] === undefined ? [] : [[key, query[key]]]));
  const scope = createHash('sha256')
    .update(JSON.stringify([tool, fields]))
    .digest('hex');
  return {
    offset(token: string | undefined, invalid: () => never): number {
      if (token === undefined) return 0;
      const state = CursorState.safeParse(readJson(token));
      if (!state.success || (state.data.scope !== undefined && state.data.scope !== scope)) {
        return invalid();
      }
      return state.data.offset;
    },
    next(offset: number, limit: number): string {
      const state = { offset, limit, scope };
      return encodeCursor(state);
    },
  };
}
