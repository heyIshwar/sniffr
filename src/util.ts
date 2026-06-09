import { createHash } from "node:crypto";

/** Shannon entropy of a string (bits per char). */
export function entropy(s: string): number {
  if (!s) return 0;
  const freq: Record<string, number> = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  const len = s.length;
  for (const ch in freq) {
    const p = freq[ch] / len;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Mask a secret: keep a short head + tail, hide the middle. */
export function mask(secret: string): string {
  const s = secret.trim();
  if (s.length <= 12) return s.slice(0, 2) + "\u2026" + s.slice(-2);
  // Preserve a recognisable prefix (e.g. sk-or-v1-) up to first run of entropy.
  const head = s.slice(0, 10);
  const tail = s.slice(-6);
  return `${head}\u2026${tail}`;
}

export function fingerprint(...parts: (string | number)[]): string {
  return createHash("sha256").update(parts.join("\u0000")).digest("hex").slice(0, 16);
}

export function nowIso(): string {
  return new Date().toISOString();
}
