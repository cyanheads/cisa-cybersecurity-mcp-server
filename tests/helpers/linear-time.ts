/**
 * @fileoverview Thread CPU-time measurement for linear-time checks on functions
 * that scan caller- or upstream-sized text: best per-call CPU time at 5k, 20k,
 * and 80k characters, over interleaved rounds.
 * @module tests/helpers/linear-time
 */

/** The input lengths a linear-time check measures. */
export const SIZES = [5_000, 20_000, 80_000] as const;

/** Mean per-call thread CPU time (ms) over `runs` calls. */
function meanMs(run: () => void, runs: number): number {
  const start = process.threadCpuUsage();
  for (let i = 0; i < runs; i++) run();
  const delta = process.threadCpuUsage(start);
  return (delta.user + delta.system) / 1_000 / runs;
}

/**
 * Best per-call thread CPU time for `fn` on `build(n)` at each of {@link SIZES}.
 * Using `process.threadCpuUsage()` isolates worker execution from OS
 * descheduling under concurrent machine load, while interleaving rounds spreads
 * sizes across performance/efficiency core shifts. The 5k time is floored at
 * 0.02 ms so a timer-resolution zero cannot inflate the ratio.
 */
export function bestMsBySize(
  fn: (input: string) => unknown,
  build: (length: number) => string,
): Record<(typeof SIZES)[number], number> {
  const inputs = SIZES.map((size) => build(size));
  for (const input of inputs) fn(input);
  const best = SIZES.map(() => Number.POSITIVE_INFINITY);
  for (let round = 0; round < 5; round++) {
    inputs.forEach((input, i) => {
      const runs = Math.max(2, Math.round(20 / 4 ** i));
      best[i] = Math.min(
        best[i] ?? Number.POSITIVE_INFINITY,
        meanMs(() => fn(input), runs),
      );
    });
  }
  const [ms5k = 0, ms20k = 0, ms80k = 0] = best;
  return { 5000: Math.max(ms5k, 0.02), 20000: ms20k, 80000: ms80k };
}
