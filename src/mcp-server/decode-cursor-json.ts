/**
 * @fileoverview Base64 and base64url decoding for search and feed cursors.
 * @module mcp-server/decode-cursor-json
 */

/** Check the alphabet and padding before Buffer silently discards invalid bytes. */
export function decodeCursorJson(token: string): unknown {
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
