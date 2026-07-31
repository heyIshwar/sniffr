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

/** Mask a secret: keep short head + tail. Prefer first4…last2 for privacy. */
export function mask(secret: string): string {
  const s = secret.trim();
  if (s.length <= 8) return s.slice(0, 2) + "\u2026" + s.slice(-1);
  if (s.length <= 16) return s.slice(0, 4) + "\u2026" + s.slice(-2);
  // Recognisable prefix (sk-proj-, ghp_, AKIA…) up to 8 chars + last 2
  const head = s.slice(0, Math.min(8, Math.floor(s.length / 3)));
  return `${head}\u2026${s.slice(-2)}`;
}

export function fingerprint(...parts: (string | number)[]): string {
  return createHash("sha256").update(parts.join("\u0000")).digest("hex").slice(0, 16);
}

export function nowIso(): string {
  return new Date().toISOString();
}
