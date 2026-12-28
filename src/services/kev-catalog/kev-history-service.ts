/**
 * @fileoverview Runtime KEV revision and removal history service.
 *
 * Serves bundled `cisagov/kev-data` history immediately at zero upstream cost
 * and keeps it current in the background by polling `develop` commits via the
 * GitHub REST API and downloading new snapshots from `raw.githubusercontent.com`.
 *
 * All read methods are synchronous and never block on network or disk I/O. Any
 * GitHub or cache-write failure degrades silently to the bundled/in-memory
 * history and marks `kevHistory.stale: true` without affecting current KEV
 * answers.
 * @module services/kev-catalog/kev-history-service
 */

import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import { z } from '@cyanheads/mcp-ts-core';
import { logger } from '@cyanheads/mcp-ts-core/utils';
import { BUNDLED_KEV_HISTORY } from '@/reference/kev-history-data.js';
import { assertNotHtml, fetchUpstream, readUpstreamText } from '@/services/upstream-http.js';
import {
  compactHistoryBaseline,
  diffKevHistorySnapshots,
  expandHistoryBaseline,
  type KevHistoryEntry,
  parseRawKevHistorySnapshot,
} from './parse.js';
import {
  type BundledKevHistoryData,
  KEV_HISTORY_START,
  KEV_REVISION_FIELDS,
  type KevHistoryMeta,
  type KevHistoryState,
  type KevRemovedEntry,
  type KevRevision,
} from './types.js';

/** Default branch of `cisagov/kev-data` — the repository has no `main` branch. */
export const KEV_HISTORY_BRANCH = 'develop';

/** Catalog path tracked inside `cisagov/kev-data`. */
export const KEV_HISTORY_FILE = 'known_exploited_vulnerabilities.json';

/** GitHub REST commits endpoint for `cisagov/kev-data`. */
export const KEV_HISTORY_COMMITS_URL = 'https://api.github.com/repos/cisagov/kev-data/commits';

/** Raw snapshot base URL for `cisagov/kev-data` (separate from GitHub REST API quota). */
export const KEV_HISTORY_RAW_BASE_URL = 'https://raw.githubusercontent.com/cisagov/kev-data';

/** Maximum new commits downloaded and diffed in a single background refresh pass. */
export const KEV_HISTORY_MAX_COMMITS_PER_PASS = 25;

/** Maximum commit listing pages (`per_page=100`) walked to reach `lastCommitSha`. */
const KEV_HISTORY_MAX_COMMIT_PAGES = 10;

const COMMITS_PER_PAGE = 100;
const COMMITS_MAX_BYTES = 2 * 1024 * 1024;
const SNAPSHOT_MAX_BYTES = 64 * 1024 * 1024;
const DEFAULT_RATE_LIMIT_BACKOFF_MS = 15 * 60 * 1000;
const USER_AGENT = 'cisa-cybersecurity-mcp-server';

const SHA_REGEX = /^[0-9a-f]{40}$/i;
const ISO_DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

/** Build the GitHub REST commits URL for incremental polling since `since` (inclusive). */
export function kevHistoryCommitsUrl(since: string, page?: number): string {
  const url = new URL(KEV_HISTORY_COMMITS_URL);
  url.searchParams.set('sha', KEV_HISTORY_BRANCH);
  url.searchParams.set('path', KEV_HISTORY_FILE);
  url.searchParams.set('since', since);
  url.searchParams.set('per_page', String(COMMITS_PER_PAGE));
  if (page !== undefined && page > 1) url.searchParams.set('page', String(page));
  return url.toString();
}

/** Build the `raw.githubusercontent.com` URL for one commit's KEV JSON snapshot. */
export function kevHistoryRawUrl(sha: string): string {
  return `${KEV_HISTORY_RAW_BASE_URL}/${sha}/${KEV_HISTORY_FILE}`;
}

const GitHubCommitSchema = z.object({
  sha: z.string().regex(SHA_REGEX),
  commit: z.object({
    committer: z.object({ date: z.string() }).optional(),
    author: z.object({ date: z.string() }).optional(),
  }),
});

const GitHubCommitsResponseSchema = z.array(GitHubCommitSchema);

const CachedRevisionSchema = z.object({
  catalogVersion: z.string(),
  changedOn: z.string().regex(ISO_DATE_REGEX),
  field: z.enum(KEV_REVISION_FIELDS),
  from: z.string(),
  to: z.string(),
});

const CachedRemovedSchema = z.object({
  cveId: z.string(),
  removedOn: z.string().regex(ISO_DATE_REGEX),
  lastDueDate: z.string(),
});

const CompactBaselineSchema = z.object({
  actions: z.array(z.string()),
  entries: z.record(
    z.string(),
    z.tuple([
      z.string().nullable(),
      z.number().int(),
      z.string().nullable(),
      z.string().nullable(),
    ]),
  ),
});

const KevHistoryCacheSchema = z.object({
  schemaVersion: z.literal(1),
  bundleBaselineSha: z.string().regex(SHA_REGEX),
  baselineSha: z.string().regex(SHA_REGEX),
  baselineCommitDate: z.string(),
  lastCommitSha: z.string().regex(SHA_REGEX),
  lastCommitDate: z.string(),
  through: z.string().regex(ISO_DATE_REGEX),
  etag: z.string().optional(),
  removed: z.array(CachedRemovedSchema),
  deltaRevisions: z.record(z.string(), z.array(CachedRevisionSchema)),
  baseline: CompactBaselineSchema,
});

type KevHistoryCacheFile = z.infer<typeof KevHistoryCacheSchema>;

/** Options for {@link initKevHistory}. */
export interface KevHistoryOptions {
  /** Override bundled data — test seam. */
  bundledData?: BundledKevHistoryData;
  /** Atomic disk cache file path (normally `dirname(csafMirrorPath)/kev-history-cache.json`). */
  cachePath?: string;
  /** Injected clock — test seam. */
  now?: () => Date;
  /** Per-request upstream timeout in milliseconds. */
  timeoutMs: number;
}

function toCanonicalUtcIso(rawIso: string): string | null {
  const ms = Date.parse(rawIso);
  if (!Number.isFinite(ms)) return null;
  return new Date(ms).toISOString().replace('.000Z', 'Z');
}

function parseRateLimitResetMs(headers: Headers, nowMs: number): number {
  const retryAfter = headers.get('retry-after')?.trim();
  if (retryAfter) {
    if (/^\d+$/.test(retryAfter)) {
      const secs = Number(retryAfter);
      if (Number.isFinite(secs) && secs > 0) return nowMs + secs * 1000;
    } else {
      const parsed = Date.parse(retryAfter);
      if (Number.isFinite(parsed) && parsed > nowMs) return parsed;
    }
  }

  const reset = headers.get('x-ratelimit-reset')?.trim();
  if (reset && /^\d+$/.test(reset)) {
    const resetMs = Number(reset) * 1000;
    if (Number.isFinite(resetMs) && resetMs > nowMs) return resetMs;
  }

  return nowMs + DEFAULT_RATE_LIMIT_BACKOFF_MS;
}

function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === 'AbortError';
}

export class KevHistoryService {
  private baseline: Map<string, KevHistoryEntry> | null = null;
  private baselineCommitDate: string;
  private baselineSha: string;
  private readonly bundled: BundledKevHistoryData;
  private readonly cachePath: string | undefined;
  private readonly deltaRevisions = new Map<string, KevRevision[]>();
  private etag: string | undefined;
  private inFlight:
    | { controller: AbortController; promise: Promise<void>; waiters: number }
    | undefined;
  private lastAttemptedAt: string | null = null;
  private lastCommitDate: string;
  private lastCommitSha: string;
  private lastVerifiedAt: string | null = null;
  private readonly now: () => Date;
  private rateLimitedUntilMs: number | null = null;
  private readonly removedByCve = new Map<string, KevRemovedEntry>();
  private readonly revisionsByCve = new Map<string, KevRevision[]>();
  private readonly shutdownController = new AbortController();
  private stale = false;
  private through: string;
  private readonly timeoutMs: number;

  constructor(options: KevHistoryOptions) {
    this.bundled = options.bundledData ?? BUNDLED_KEV_HISTORY;
    this.cachePath = options.cachePath;
    this.now = options.now ?? (() => new Date());
    this.timeoutMs = options.timeoutMs;

    this.baselineSha = this.bundled.baselineSha;
    this.baselineCommitDate = this.bundled.baselineCommitDate;
    this.lastCommitSha = this.bundled.lastCommitSha;
    this.lastCommitDate = this.bundled.lastCommitDate;
    this.through = this.bundled.through;

    this.loadBundledState();
    if (this.cachePath) this.loadCacheSync(this.cachePath);
  }

  /** Coverage window and staleness for KEV tools and `cisa://kev/{cveId}`. */
  meta(): KevHistoryMeta {
    return {
      start: KEV_HISTORY_START,
      through: this.through,
      stale: this.stale,
    };
  }

  /** Extended diagnostic snapshot (timestamps, commit SHA, revision and removal counts). */
  state(): KevHistoryState {
    let revisionCount = 0;
    for (const list of this.revisionsByCve.values()) revisionCount += list.length;
    return {
      start: KEV_HISTORY_START,
      through: this.through,
      stale: this.stale,
      lastAttemptedAt: this.lastAttemptedAt,
      lastVerifiedAt: this.lastVerifiedAt,
      lastCommitSha: this.lastCommitSha,
      revisionCount,
      removedCount: this.removedByCve.size,
    };
  }

  /** Oldest-first revisions for a CVE, or an empty array when none were recorded. */
  revisionsFor(cveId: string): readonly KevRevision[] {
    return this.revisionsByCve.get(cveId)?.slice() ?? [];
  }

  /** Oldest-first revisions for a CVE whose `changedOn` falls within `[from, to]` inclusive. */
  revisionsInRange(cveId: string, from?: string, to?: string): readonly KevRevision[] {
    const all = this.revisionsByCve.get(cveId);
    if (!all || all.length === 0) return [];
    if (!from && !to) return all.slice();
    return all.filter((rev) => (!from || rev.changedOn >= from) && (!to || rev.changedOn <= to));
  }

  /** Whether a CVE has at least one revision whose `changedOn` falls within `[from, to]` inclusive. */
  hasRevisionInRange(cveId: string, from?: string, to?: string): boolean {
    const all = this.revisionsByCve.get(cveId);
    if (!all || all.length === 0) return false;
    if (!from && !to) return true;
    return all.some((rev) => (!from || rev.changedOn >= from) && (!to || rev.changedOn <= to));
  }

  /** Removal record when the CVE is currently removed from the catalog, else `undefined`. */
  removedEntry(cveId: string): KevRemovedEntry | undefined {
    return this.removedByCve.get(cveId);
  }

  /**
   * Currently removed CVEs filtered by `removedOn` in `[from, to]` inclusive,
   * sorted by `removedOn` ascending then `cveId` ascending. Pass `excludeIds`
   * (such as the live `snapshot.byId`) to exclude any CVE already back in the
   * current catalog snapshot.
   */
  removedInRange(
    from?: string,
    to?: string,
    excludeIds?: ReadonlySet<string> | ReadonlyMap<string, unknown>,
  ): KevRemovedEntry[] {
    const results: KevRemovedEntry[] = [];
    for (const entry of this.removedByCve.values()) {
      if (excludeIds?.has(entry.cveId)) continue;
      if (from && entry.removedOn < from) continue;
      if (to && entry.removedOn > to) continue;
      results.push({ ...entry });
    }
    results.sort(
      (a, b) => a.removedOn.localeCompare(b.removedOn) || a.cveId.localeCompare(b.cveId),
    );
    return results;
  }

  /** Sorted list of CVE IDs currently marked removed. */
  removedCveIds(): string[] {
    return [...this.removedByCve.keys()].sort();
  }

  /**
   * Poll `cisagov/kev-data` (`develop`) for commits newer than `lastCommitSha`,
   * diff up to 25 new snapshots, and atomically update the disk cache. Never
   * throws on upstream or filesystem failures; re-throws only when an explicit
   * caller `signal` aborts.
   */
  async refresh(signal?: AbortSignal): Promise<void> {
    if (this.shutdownController.signal.aborted) return;
    signal?.throwIfAborted();

    if (!this.inFlight || this.inFlight.controller.signal.aborted) {
      const controller = new AbortController();
      const promise = this.runRefresh(controller.signal).finally(() => {
        if (this.inFlight?.controller === controller) this.inFlight = undefined;
      });
      this.inFlight = { controller, promise, waiters: 0 };
    }

    const active = this.inFlight;
    active.waiters += 1;
    const cancelled = Promise.withResolvers<never>();
    const onAbort = () => cancelled.reject(signal?.reason);
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      await (signal ? Promise.race([active.promise, cancelled.promise]) : active.promise);
    } finally {
      signal?.removeEventListener('abort', onAbort);
      active.waiters -= 1;
      /* A single caller leaving must not abort a refresh another caller still awaits. */
      if (this.inFlight === active && active.waiters === 0) active.controller.abort();
    }
  }

  /** Abort any in-flight history refresh synchronously without awaiting. */
  abort(): void {
    this.shutdownController.abort();
  }

  /** Abort any in-flight history refresh and wait for it to settle. */
  async close(): Promise<void> {
    this.shutdownController.abort();
    if (this.inFlight) {
      try {
        await this.inFlight.promise;
      } catch {
        /* Shutdown abort — ignore. */
      }
    }
  }

  private loadBundledState(): void {
    this.revisionsByCve.clear();
    this.removedByCve.clear();
    this.deltaRevisions.clear();

    for (const [cveId, list] of Object.entries(this.bundled.revisions)) {
      if (list.length > 0) {
        this.revisionsByCve.set(
          cveId,
          list.map((rev) => ({ ...rev })),
        );
      }
    }
    for (const rem of this.bundled.removed) {
      this.removedByCve.set(rem.cveId, { ...rem });
    }
  }

  private loadCacheSync(cachePath: string): void {
    let raw: string;
    try {
      raw = readFileSync(cachePath, 'utf8');
    } catch (error) {
      const code = error instanceof Error && 'code' in error ? error.code : undefined;
      if (code !== 'ENOENT') {
        logger.warning(
          `Could not read KEV history cache at ${cachePath}; continuing with bundled history: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
      return;
    }

    try {
      const parsed = KevHistoryCacheSchema.safeParse(JSON.parse(raw));
      if (!parsed.success) {
        logger.warning(
          `Ignoring invalid KEV history cache at ${cachePath}; continuing with bundled history.`,
        );
        return;
      }
      const cache = parsed.data;
      if (
        cache.bundleBaselineSha !== this.bundled.baselineSha ||
        cache.lastCommitDate < this.bundled.lastCommitDate
      ) {
        return;
      }

      this.baselineSha = cache.baselineSha;
      this.baselineCommitDate = cache.baselineCommitDate;
      this.lastCommitSha = cache.lastCommitSha;
      this.lastCommitDate = cache.lastCommitDate;
      this.through = cache.through;
      this.etag = cache.etag;
      this.baseline = expandHistoryBaseline(cache.baseline);

      this.removedByCve.clear();
      for (const rem of cache.removed) {
        this.removedByCve.set(rem.cveId, { ...rem });
      }
      for (const [cveId, delta] of Object.entries(cache.deltaRevisions)) {
        if (delta.length === 0) continue;
        this.deltaRevisions.set(
          cveId,
          delta.map((rev) => ({ ...rev })),
        );
        const existing = this.revisionsByCve.get(cveId);
        if (existing) existing.push(...delta.map((rev) => ({ ...rev })));
        else {
          this.revisionsByCve.set(
            cveId,
            delta.map((rev) => ({ ...rev })),
          );
        }
      }
    } catch (error) {
      logger.warning(
        `Could not parse KEV history cache at ${cachePath}; continuing with bundled history: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  private async runRefresh(runSignal: AbortSignal): Promise<void> {
    const effectiveSignal = AbortSignal.any([this.shutdownController.signal, runSignal]);

    const nowMs = this.now().getTime();
    if (this.rateLimitedUntilMs !== null && nowMs < this.rateLimitedUntilMs) {
      this.stale = true;
      return;
    }

    const attemptedAt = this.now().toISOString();

    try {
      const commitsNewestFirst: Array<{ commitDate: string; sha: string }> = [];
      let responseEtag: string | undefined;
      let foundLastCommit = false;
      let hitPageCapWithoutAnchor = false;

      let pagesFetched = 0;

      for (let page = 1; page <= KEV_HISTORY_MAX_COMMIT_PAGES; page++) {
        pagesFetched = page;
        const pollUrl = kevHistoryCommitsUrl(this.lastCommitDate, page);
        const headers: Record<string, string> = {
          accept: 'application/vnd.github+json',
          'user-agent': USER_AGENT,
        };
        if (page === 1 && this.etag) headers['if-none-match'] = this.etag;

        const response = await fetchUpstream(pollUrl, {
          service: 'GitHub KEV history',
          timeoutMs: this.timeoutMs,
          acceptStatuses: page === 1 ? [304, 403, 429] : [403, 429],
          headers,
          signal: effectiveSignal,
        });

        this.lastAttemptedAt = attemptedAt;

        if (response.status === 403 || response.status === 429) {
          const resetMs = parseRateLimitResetMs(response.headers, this.now().getTime());
          this.rateLimitedUntilMs = resetMs;
          this.stale = true;
          logger.warning(
            `GitHub KEV history poll returned HTTP ${response.status}; backing off until ${new Date(resetMs).toISOString()}.`,
          );
          return;
        }

        if (page === 1 && response.status === 304) {
          this.rateLimitedUntilMs = null;
          this.lastVerifiedAt = this.now().toISOString();
          this.stale = false;
          return;
        }

        const body = await readUpstreamText(response, {
          maxBytes: COMMITS_MAX_BYTES,
          service: 'GitHub KEV history',
          url: pollUrl,
        });
        assertNotHtml(body, response.headers.get('content-type'), 'json', pollUrl);

        const parsedCommits = GitHubCommitsResponseSchema.safeParse(JSON.parse(body));
        if (!parsedCommits.success) {
          this.stale = true;
          logger.warning('GitHub KEV history commits response had an unexpected shape.');
          return;
        }

        if (page === 1) responseEtag = response.headers.get('etag') ?? undefined;

        for (const item of parsedCommits.data) {
          if (item.sha === this.lastCommitSha) {
            foundLastCommit = true;
            break;
          }
          const rawDate = item.commit.committer?.date ?? item.commit.author?.date;
          const commitDate = rawDate ? toCanonicalUtcIso(rawDate) : null;
          if (!commitDate) continue;
          commitsNewestFirst.push({ sha: item.sha, commitDate });
        }

        if (foundLastCommit) break;
        if (parsedCommits.data.length < COMMITS_PER_PAGE) break;
        if (page === KEV_HISTORY_MAX_COMMIT_PAGES) {
          hitPageCapWithoutAnchor = true;
        }
      }

      if (!foundLastCommit && (hitPageCapWithoutAnchor || pagesFetched > 1)) {
        this.stale = true;
        logger.warning(
          `GitHub KEV history poll did not reach ${this.lastCommitSha.slice(0, 10)} across ${pagesFetched} page(s); keeping held history to avoid skipping intermediate commits.`,
        );
        return;
      }

      if (commitsNewestFirst.length === 0) {
        this.etag = responseEtag ?? this.etag;
        this.rateLimitedUntilMs = null;
        this.lastVerifiedAt = this.now().toISOString();
        this.stale = false;
        return;
      }

      const newCommits = commitsNewestFirst.reverse();
      const capped = newCommits.length > KEV_HISTORY_MAX_COMMITS_PER_PASS;
      const batch = newCommits.slice(0, KEV_HISTORY_MAX_COMMITS_PER_PASS);

      if (this.baseline === null) {
        const bootstrapped = await this.fetchSnapshot(this.baselineSha, effectiveSignal);
        if (bootstrapped.kind !== 'parsed') {
          this.stale = true;
          logger.warning(
            `Could not bootstrap KEV history baseline at ${this.baselineSha.slice(0, 10)}; keeping bundled history.`,
          );
          return;
        }
        this.baseline = bootstrapped.snapshot.entries;
      }

      let stateMutated = false;
      let interruptedByError = false;

      for (const commit of batch) {
        if (effectiveSignal.aborted) break;
        const fetched = await this.fetchSnapshot(commit.sha, effectiveSignal);
        if (fetched.kind === 'error') {
          interruptedByError = true;
          logger.warning(
            `Failed fetching KEV history snapshot at ${commit.sha.slice(0, 10)}; stopping pass early.`,
          );
          break;
        }
        if (fetched.kind === 'unparseable') {
          this.lastCommitSha = commit.sha;
          this.lastCommitDate = commit.commitDate;
          stateMutated = true;
          logger.warning(
            `Skipping unparseable KEV history snapshot at commit ${commit.sha.slice(0, 10)}.`,
          );
          continue;
        }

        const changedOn = commit.commitDate.slice(0, 10);
        const diff = diffKevHistorySnapshots(
          this.baseline,
          fetched.snapshot.entries,
          this.removedByCve,
          fetched.snapshot.catalogVersion,
          changedOn,
        );
        this.applyDiff(diff);

        this.baseline = fetched.snapshot.entries;
        this.baselineSha = commit.sha;
        this.baselineCommitDate = commit.commitDate;
        this.through = changedOn;
        this.lastCommitSha = commit.sha;
        this.lastCommitDate = commit.commitDate;
        stateMutated = true;
      }

      if (effectiveSignal.aborted) {
        if (stateMutated && this.cachePath) await this.persistCacheBestEffort(this.cachePath);
        return;
      }

      /* `since` advances whenever `lastCommitDate` moves, so the old URL's ETag is no longer valid. */
      if (stateMutated || capped) this.etag = undefined;

      if (stateMutated && this.cachePath) {
        await this.persistCacheBestEffort(this.cachePath);
      }

      if (capped || interruptedByError) {
        this.stale = true;
      } else {
        this.rateLimitedUntilMs = null;
        this.lastVerifiedAt = this.now().toISOString();
        this.stale = false;
      }
    } catch (error) {
      if (this.shutdownController.signal.aborted || runSignal.aborted) return;
      this.lastAttemptedAt = attemptedAt;
      this.stale = true;
      logger.warning(
        `KEV history refresh failed; serving history through ${this.through}: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  private async fetchSnapshot(
    sha: string,
    signal: AbortSignal,
  ): Promise<
    | { kind: 'parsed'; snapshot: NonNullable<ReturnType<typeof parseRawKevHistorySnapshot>> }
    | { kind: 'unparseable' }
    | { kind: 'error' }
  > {
    const url = kevHistoryRawUrl(sha);
    try {
      const response = await fetchUpstream(url, {
        service: 'GitHub raw KEV history',
        timeoutMs: this.timeoutMs,
        headers: { 'user-agent': USER_AGENT },
        signal,
      });
      const body = await readUpstreamText(response, {
        maxBytes: SNAPSHOT_MAX_BYTES,
        service: 'GitHub raw KEV history',
        url,
      });
      assertNotHtml(body, response.headers.get('content-type'), 'json', url);
      const parsed = parseRawKevHistorySnapshot(body);
      return parsed ? { kind: 'parsed', snapshot: parsed } : { kind: 'unparseable' };
    } catch (error) {
      if (signal.aborted || isAbortError(error)) throw error;
      return { kind: 'error' };
    }
  }

  private applyDiff(diff: ReturnType<typeof diffKevHistorySnapshots>): void {
    for (const rem of diff.removed) {
      this.removedByCve.set(rem.cveId, rem);
    }
    for (const cveId of diff.readded) {
      this.removedByCve.delete(cveId);
    }
    for (const { cveId, revision } of diff.revisions) {
      const existing = this.revisionsByCve.get(cveId);
      if (existing) existing.push(revision);
      else this.revisionsByCve.set(cveId, [revision]);

      const delta = this.deltaRevisions.get(cveId);
      if (delta) delta.push(revision);
      else this.deltaRevisions.set(cveId, [revision]);
    }
  }

  private async persistCacheBestEffort(cachePath: string): Promise<void> {
    if (!this.baseline) return;

    const deltaObj: Record<string, KevRevision[]> = Object.create(null);
    for (const cveId of [...this.deltaRevisions.keys()].sort()) {
      const list = this.deltaRevisions.get(cveId);
      if (list && list.length > 0) deltaObj[cveId] = list;
    }

    const removed = [...this.removedByCve.values()].sort(
      (a, b) => a.removedOn.localeCompare(b.removedOn) || a.cveId.localeCompare(b.cveId),
    );

    const payload: KevHistoryCacheFile = {
      schemaVersion: 1,
      bundleBaselineSha: this.bundled.baselineSha,
      baselineSha: this.baselineSha,
      baselineCommitDate: this.baselineCommitDate,
      lastCommitSha: this.lastCommitSha,
      lastCommitDate: this.lastCommitDate,
      through: this.through,
      ...(this.etag ? { etag: this.etag } : {}),
      removed,
      deltaRevisions: deltaObj,
      baseline: compactHistoryBaseline(this.baseline),
    };

    const tempPath = `${cachePath}.${process.pid}.${randomUUID()}.tmp`;
    try {
      await mkdir(dirname(cachePath), { recursive: true });
      await writeFile(tempPath, JSON.stringify(payload), 'utf8');
      await rename(tempPath, cachePath);
    } catch (error) {
      await unlink(tempPath).catch(() => {});
      logger.warning(
        `Could not persist KEV history cache at ${cachePath}; continuing in memory: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }
}

// --- Init/accessor pattern ---

let _historyService: KevHistoryService | undefined;

/** Construct the KEV history service. Call once from `createApp`'s `setup()`. */
export function initKevHistory(options: KevHistoryOptions): KevHistoryService {
  _historyService = new KevHistoryService(options);
  return _historyService;
}

/**
 * Access the KEV history service. Falls back to an in-memory bundled-only
 * instance when `initKevHistory()` has not been called (e.g. unit tests that
 * initialize only `KevCatalogService`).
 */
export function getKevHistory(): KevHistoryService {
  if (!_historyService) {
    _historyService = new KevHistoryService({ timeoutMs: 30_000 });
  }
  return _historyService;
}

/** Abort any active KEV history refresh and wait for it to settle. */
export async function closeKevHistory(): Promise<void> {
  await _historyService?.close();
}

/** Reset the singleton — test-only. */
export function resetKevHistory(): void {
  _historyService?.abort();
  _historyService = undefined;
}
