/**
 * @fileoverview Parse tool Markdown with the same parser on Node and Bun.
 * @module tests/helpers/markdown-html
 */

import { execFileSync } from 'node:child_process';

/** Use stdin so upstream text stays data and preserves whitespace. */
export function markdownHtml(input: string): string {
  return execFileSync(
    'bun',
    ['-e', 'process.stdout.write(Bun.markdown.html(await Bun.stdin.text()))'],
    { input, encoding: 'utf8' },
  );
}
