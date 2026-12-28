/**
 * @fileoverview Deterministically generates `src/reference/kev-history-data.ts`
 * from the `develop` branch of `cisagov/kev-data` (CC0-1.0).
 *
 * Usage:
 *   bun run kev-history:generate
 *   bun run kev-history:generate --repo /path/to/kev-data
 *
 * Walks every first-parent commit touching `known_exploited_vulnerabilities.json`
 * in chronological order, parses raw trimmed fields (never `KevRecord` defaults),
 * skips unparseable snapshots and diffs across them, and writes a sorted,
 * deterministic TypeScript module that `tsc` emits to `dist/reference/`.
 * @module scripts/generate-kev-history
 */

import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  diffKevHistorySnapshots,
  type KevHistoryEntry,
  parseRawKevHistorySnapshot,
} from '@/services/kev-catalog/parse.js';
import {
  type BundledKevHistoryData,
  KEV_HISTORY_START,
  type KevRemovedEntry,
  type KevRevision,
} from '@/services/kev-catalog/types.js';

const ROOT_DIR = join(import.meta.dirname, '..');
const OUTPUT_PATH = join(ROOT_DIR, 'src/reference/kev-history-data.ts');
const REPO_URL = 'https://github.com/cisagov/kev-data.git';
const BRANCH = 'develop';
const CATALOG_FILE = 'known_exploited_vulnerabilities.json';
const MAX_BUFFER_BYTES = 64 * 1024 * 1024;

interface CliOptions {
  outPath: string;
  repoPath?: string;
}

function parseArgs(argv: string[]): CliOptions {
  const args = argv.slice(2);
  let repoPath = process.env.KEV_DATA_REPO;
  let outPath = OUTPUT_PATH;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--repo') {
      const next = args[++i];
      if (!next) throw new Error('Missing path after --repo.');
      repoPath = resolve(next);
    } else if (arg?.startsWith('--repo=')) {
      const val = arg.slice('--repo='.length);
      if (!val) throw new Error('Missing path after --repo=.');
      repoPath = resolve(val);
    } else if (arg === '--out') {
      const next = args[++i];
      if (!next) throw new Error('Missing path after --out.');
      outPath = resolve(next);
    } else if (arg?.startsWith('--out=')) {
      const val = arg.slice('--out='.length);
      if (!val) throw new Error('Missing path after --out=.');
      outPath = resolve(val);
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: bun run kev-history:generate [--repo <local-kev-data-clone>] [--out <output-ts-path>]',
      );
      process.exit(0);
    } else if (arg) {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return { outPath, ...(repoPath ? { repoPath } : {}) };
}

function git(repoDir: string, args: string[]): string {
  return execFileSync('git', ['-C', repoDir, ...args], {
    encoding: 'utf8',
    maxBuffer: MAX_BUFFER_BYTES,
  });
}

function toCanonicalUtcIso(rawIso: string): string {
  const parsed = new Date(rawIso);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`Invalid commit timestamp: ${rawIso}`);
  }
  return parsed.toISOString().replace('.000Z', 'Z');
}

function generateFromRepo(repoDir: string): {
  data: BundledKevHistoryData;
  parsedSnapshots: number;
  skippedSnapshots: number;
  totalCommits: number;
} {
  const logOutput = git(repoDir, [
    'log',
    BRANCH,
    '--first-parent',
    '--reverse',
    '--format=%H%x09%cI',
    '--',
    CATALOG_FILE,
  ]).trim();

  const commits = logOutput
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const [sha, committerIso] = line.split('\t');
      if (!sha || !committerIso) throw new Error(`Malformed git log line: ${line}`);
      return { sha, commitDate: toCanonicalUtcIso(committerIso) };
    });

  if (commits.length === 0) {
    throw new Error(`No commits touching ${CATALOG_FILE} found on branch ${BRANCH}.`);
  }

  let prevEntries: Map<string, KevHistoryEntry> | null = null;
  let baselineSha = '';
  let baselineCommitDate = '';
  let lastCommitSha = '';
  let lastCommitDate = '';
  let parsedSnapshots = 0;
  let skippedSnapshots = 0;

  const revisionsByCve = new Map<string, KevRevision[]>();
  const currentlyRemoved = new Map<string, KevRemovedEntry>();

  for (const commit of commits) {
    lastCommitSha = commit.sha;
    lastCommitDate = commit.commitDate;

    let rawText: string;
    try {
      rawText = git(repoDir, ['show', `${commit.sha}:${CATALOG_FILE}`]);
    } catch {
      skippedSnapshots += 1;
      continue;
    }

    const snapshot = parseRawKevHistorySnapshot(rawText);
    if (!snapshot) {
      skippedSnapshots += 1;
      continue;
    }

    parsedSnapshots += 1;
    const changedOn = commit.commitDate.slice(0, 10);

    if (prevEntries !== null) {
      const diff = diffKevHistorySnapshots(
        prevEntries,
        snapshot.entries,
        currentlyRemoved,
        snapshot.catalogVersion,
        changedOn,
      );

      for (const rem of diff.removed) {
        currentlyRemoved.set(rem.cveId, rem);
      }
      for (const cveId of diff.readded) {
        currentlyRemoved.delete(cveId);
      }
      for (const { cveId, revision } of diff.revisions) {
        const list = revisionsByCve.get(cveId);
        if (list) list.push(revision);
        else revisionsByCve.set(cveId, [revision]);
      }
    }

    prevEntries = snapshot.entries;
    baselineSha = commit.sha;
    baselineCommitDate = commit.commitDate;
  }

  if (!baselineSha || !baselineCommitDate) {
    throw new Error(`No parseable ${CATALOG_FILE} snapshots found on branch ${BRANCH}.`);
  }

  const sortedRevisions: Record<string, KevRevision[]> = Object.create(null);
  for (const cveId of [...revisionsByCve.keys()].sort()) {
    const list = revisionsByCve.get(cveId);
    if (list && list.length > 0) sortedRevisions[cveId] = list;
  }

  const sortedRemoved = [...currentlyRemoved.values()].sort(
    (a, b) => a.removedOn.localeCompare(b.removedOn) || a.cveId.localeCompare(b.cveId),
  );

  const data: BundledKevHistoryData = {
    start: KEV_HISTORY_START,
    through: baselineCommitDate.slice(0, 10),
    baselineSha,
    baselineCommitDate,
    lastCommitSha,
    lastCommitDate,
    removed: sortedRemoved,
    revisions: sortedRevisions,
  };

  return { data, parsedSnapshots, skippedSnapshots, totalCommits: commits.length };
}

function formatModule(data: BundledKevHistoryData, outPath: string): string {
  const json = JSON.stringify(data, null, 2);
  const raw = [
    '/**',
    ' * @fileoverview Bundled CISA KEV revision and removal log generated from',
    ' * `cisagov/kev-data` (branch `develop`, `known_exploited_vulnerabilities.json`,',
    ' * CC0-1.0). Regenerate with `bun run kev-history:generate`.',
    ' * @module reference/kev-history-data',
    ' */',
    '',
    "import type { BundledKevHistoryData } from '@/services/kev-catalog/types.js';",
    '',
    '/** Bundled KEV revision and removal history starting at 2025-01-27. */',
    `export const BUNDLED_KEV_HISTORY: BundledKevHistoryData = ${json};`,
    '',
  ].join('\n');

  const biomeBin = join(ROOT_DIR, 'node_modules', '.bin', 'biome');
  if (!existsSync(biomeBin)) return raw;
  return execFileSync(biomeBin, ['format', '--stdin-file-path', outPath], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
    input: raw,
    maxBuffer: MAX_BUFFER_BYTES,
  });
}

function main(): void {
  const options = parseArgs(process.argv);
  let tempDir: string | undefined;
  const repoDir =
    options.repoPath ??
    (() => {
      tempDir = mkdtempSync(join(tmpdir(), 'kev-history-gen-'));
      const cloneDir = join(tempDir, 'kev-data');
      execFileSync('git', ['clone', '--branch', BRANCH, '--single-branch', REPO_URL, cloneDir], {
        stdio: 'inherit',
      });
      return cloneDir;
    })();

  try {
    const { data, parsedSnapshots, skippedSnapshots, totalCommits } = generateFromRepo(repoDir);
    const source = formatModule(data, options.outPath);
    writeFileSync(options.outPath, source, 'utf8');

    const byField = new Map<string, number>();
    let totalRevisions = 0;
    for (const list of Object.values(data.revisions)) {
      for (const rev of list) {
        totalRevisions += 1;
        byField.set(rev.field, (byField.get(rev.field) ?? 0) + 1);
      }
    }

    console.log(
      [
        `Generated ${options.outPath} (${Buffer.byteLength(source, 'utf8')} bytes)`,
        `  commits: ${totalCommits} (${parsedSnapshots} parsed, ${skippedSnapshots} skipped)`,
        `  window:  ${data.start} through ${data.through} (baseline ${data.baselineSha.slice(0, 10)})`,
        `  revisions: ${totalRevisions} across ${Object.keys(data.revisions).length} CVEs`,
        ...[...byField.entries()]
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([field, count]) => `    ${field}: ${count}`),
        `  currently removed: ${data.removed.length} (${data.removed.map((r) => r.cveId).join(', ')})`,
      ].join('\n'),
    );
  } finally {
    if (tempDir) rmSync(tempDir, { recursive: true, force: true });
  }
}

main();
