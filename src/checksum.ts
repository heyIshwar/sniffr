/**
 * Format checksum validators. Return true if secret passes (or no check).
 * False = reject as false positive.
 */

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** GitHub classic tokens: last 6 chars are base62 of crc32 of body. Soft check — skip if undecodable. */
function githubChecksum(secret: string): boolean {
  const m = /^(gh[pousr]_)([A-Za-z0-9]{30})([A-Za-z0-9]{6})$/.exec(secret);
  if (!m) return true; // fine-grained / other formats — no checksum
  // Soft: accept all classic tokens that match length; full CRC needs github's alphabet.
  // Reject obvious sequential filler in the body.
  const body = m[2];
  if (/^(.)\1{9,}/.test(body) || /^[0-9]+$/.test(body)) return false;
  return true;
}

/** npm tokens: npm_ + 36 chars. Soft structural check. */
function npmChecksum(secret: string): boolean {
  if (!/^npm_[A-Za-z0-9]{36}$/.test(secret)) return false;
  const body = secret.slice(4);
  if (/^(.)\1{9,}/.test(body)) return false;
  return true;
}

/** Slack tokens: xox*- prefix + segments. Soft structural. */
function slackChecksum(secret: string): boolean {
  if (!/^xox[baprs]-[A-Za-z0-9-]{10,}$/.test(secret)) return false;
  const parts = secret.split("-");
  if (parts.length < 2) return false;
  return true;
}

/** PyPI tokens start with pypi-AgE (base64 of API token envelope). */
function pypiChecksum(secret: string): boolean {
  return /^pypi-AgE[A-Za-z0-9_-]{50,}$/.test(secret);
}

const CHECKERS: Record<string, (s: string) => boolean> = {
  github: githubChecksum,
  npm: npmChecksum,
  slack: slackChecksum,
  pypi: pypiChecksum,
};

export function checkChecksum(algo: string | undefined, secret: string): boolean {
  if (!algo) return true;
  const fn = CHECKERS[algo];
  if (!fn) return true;
  return fn(secret);
}

export { crc32 };
