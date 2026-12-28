/**
 * @fileoverview Domain types for the CISA RSS feed tier — the feed identifiers,
 * one normalized item, and the rolling window envelope.
 * @module services/cisa-feeds/types
 */

/** Canonical feed identifiers exposed by `cisa_get_alerts`, in catalog order. */
export const FEED_IDS = [
  'advisories',
  'alerts',
  'ics',
  'cybersecurity_advisories',
  'analysis_reports',
  'ics_medical',
] as const;

/** The six published feeds, by the identifier `cisa_get_alerts` exposes. */
export type FeedId = (typeof FEED_IDS)[number];

/** Upstream URL and rolling window ceiling for one CISA RSS feed. */
export interface FeedMetadata {
  readonly url: string;
  readonly windowItems: number;
}

/** One normalized feed item. */
export interface FeedItem {
  /** Present when the item links to an ICS advisory page; chains into `cisa_get_advisory`. */
  advisoryId?: string;
  /** Distinct citations from the title and uncapped description, in source order. */
  cves: string[];
  /** Full Markdown description retained for every non-advisory item (short or truncated). */
  fullDescription?: string;
  /** The upstream node path (e.g. `/node/25513`) — not a URL and not a permalink. */
  guid: string;
  link: string;
  pubDate: string;
  summary: string;
  summaryTruncated: boolean;
  title: string;
}

/** One feed's current rolling window. */
export interface FeedWindow {
  feed: FeedId;
  feedTitle: string;
  feedUrl: string;
  fetchedAt: string;
  items: FeedItem[];
  newest: string | null;
  oldest: string | null;
  stale: boolean;
}

/** What `cisa_list_reference` topic `sources` reports about the feed tier. */
export interface FeedsState {
  cached: Array<{ feed: FeedId; fetchedAt: string; newest: string | null; oldest: string | null }>;
  windowItems: number;
}
