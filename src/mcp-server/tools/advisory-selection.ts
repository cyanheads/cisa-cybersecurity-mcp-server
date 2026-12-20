/**
 * @fileoverview Read-time product selection and evidence projection for one advisory.
 * @module mcp-server/tools/advisory-selection
 */

import type { AdvisoryProducts, AdvisoryVulnerability } from '@/services/csaf-mirror/types.js';
import { foldLabel, labelNeedle } from '@/services/label-search.js';

/** Search string values only. Keys, JSON escapes and non-string scalars are not identifiers. */
function helperMatches(json: string, query: string): boolean {
  const pending: unknown[] = [JSON.parse(json)];
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === 'string' && foldLabel(value).includes(query)) return true;
    if (value && typeof value === 'object') {
      for (const child of Object.values(value)) pending.push(child);
    }
  }
  return false;
}

/** Exact IDs have already been checked against the complete advisory. */
export function selectProducts(
  products: AdvisoryProducts,
  exactIds?: ReadonlySet<string>,
  productQuery?: string,
) {
  const query = productQuery === undefined ? undefined : labelNeedle(productQuery, 'productQuery');
  const ids = new Set<string>();
  let shownProducts = 0;
  const vendors = products.vendors.flatMap((vendor) => {
    const matches = vendor.products.flatMap((product) => {
      const matchName =
        !query ||
        foldLabel(product.name).includes(query) ||
        (product.family && foldLabel(product.family).includes(query));
      const versions = product.versions.filter((version) => {
        if (exactIds && !exactIds.has(version.productId)) return false;
        if (
          query &&
          !matchName &&
          !(version.name && foldLabel(version.name).includes(query)) &&
          !(version.identificationHelper && helperMatches(version.identificationHelper, query))
        )
          return false;
        ids.add(version.productId);
        shownProducts++;
        return true;
      });
      return versions.length ? [{ ...product, versions }] : [];
    });
    return matches.length ? [{ ...vendor, products: matches }] : [];
  });
  return { ids, products: { ...products, vendors, selected: true, shownProducts } };
}

/** Keep CVE metadata and source order. Group expansion belongs to ingest, so only resolved IDs count. */
export function scopeEvidence(entries: AdvisoryVulnerability[], ids: ReadonlySet<string>) {
  const matches = (id: string) => ids.has(id);
  function project<T extends { productIds: string[] }>(rows: T[]) {
    return rows.flatMap((row) => {
      const productIds = row.productIds.filter(matches);
      return productIds.length ? [{ ...row, productIds }] : [];
    });
  }
  return entries.map((entry) => ({
    ...entry,
    productStatus: {
      fixed: entry.productStatus.fixed.filter(matches),
      known_affected: entry.productStatus.known_affected.filter(matches),
      known_not_affected: entry.productStatus.known_not_affected.filter(matches),
      recommended: entry.productStatus.recommended.filter(matches),
    },
    publishedScoreCount: entry.scores.length,
    scores: project(entry.scores),
    remediations: project(entry.remediations),
    ...(entry.flags && { flags: project(entry.flags) }),
    ...(entry.threats && { threats: project(entry.threats) }),
  }));
}
