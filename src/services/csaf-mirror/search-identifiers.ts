/**
 * @fileoverview Exact identifier syntax and detection for advisory search.
 * @module services/csaf-mirror/search-identifiers
 */

import { CVE_ID_REGEX, CWE_ID_REGEX } from '@/reference/vulnerability-identifiers.js';
import { ADVISORY_ID_PATTERN } from './normalize.js';
import type { AdvisoryIdentifierRoute } from './types.js';

/** Extract distinct standalone identifiers without changing the text search. */
export function findSearchIdentifiers(q: string): AdvisoryIdentifierRoute[] {
  const identifiers: AdvisoryIdentifierRoute[] = [];
  const seen = new Set<string>();
  /* Take a whole word with its hyphenated segments, so a malformed ID or
   * vendor identifier cannot be mistaken for the valid ID it wraps. */
  for (const [token] of q.matchAll(/[\p{L}\p{N}\p{M}_]+(?:-[\p{L}\p{N}\p{M}_]+)*/gu)) {
    const id = token.toUpperCase();
    if (seen.has(id)) continue;
    if (CVE_ID_REGEX.test(id)) identifiers.push({ id, via: 'cve' });
    else if (CWE_ID_REGEX.test(id)) identifiers.push({ id, via: 'cwe' });
    else if (ADVISORY_ID_PATTERN.test(id)) identifiers.push({ id, via: 'cisa_get_advisory' });
    else continue;
    seen.add(id);
  }
  return identifiers;
}
