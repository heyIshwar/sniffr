import { entropy } from "./util.js";
import type { SecretRule } from "./rules.js";

const LOCKFILE_RE = /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock)$/i;
const TEST_DIR_RE = /(^|\/)(tests?|__tests__|spec|fixtures?|testdata|mocks?|examples?)(\/|$)/i;
const MIN_JS_RE = /\.min\.(js|css)$/i;
const DOCS_RE = /(^|\/)(docs?|documentation)(\/|$)/i;

/** Strong provider prefixes — body may look sequential in docs/fixtures; still trust the prefix. */
const STRONG_PREFIX =
  /^(sk-(proj-|ant-|or-v1-)?|sk_live_|sk_test_|rk_live_|rk_test_|xai-|pplx-|gsk_|hf_|r8_|fw_|csk-|lsv2_|pcsk_|pa-|gh[pousr]_|github_pat_|gl(pat|rt|dt|ptt|soat)-|AKIA|ASIA|npm_|pypi-|rubygems_|dckr_pat_|xox[baprs]-|SG\.|whsec_|sbp_|pscale_tkn_|napi_|sntrys_|glsa_|ph[cx]_|NRAK-|fo1_|dop_v1_|co_|oy2|rzp_|sq0|FLWSECK|AGE-SECRET-KEY-|re_)/;

/** Algorithmic placeholder — sequential, filler, doc hosts. */
export function isAlgorithmicPlaceholder(secret: string, tags?: string[]): boolean {
  const s = secret.trim();
  if (s.length < 8) return true;
  const isGeneric = !tags || tags.includes("generic");

  // Provider-prefixed OR non-generic rule: only reject obvious filler
  if (STRONG_PREFIX.test(s) || !isGeneric) {
    const body = STRONG_PREFIX.test(s) ? s.replace(STRONG_PREFIX, "") : s;
    if (/^(.)\1{9,}/.test(body) || /x{8,}/i.test(body)) return true;
    if (/^(your|example|sample|placeholder|changeme)/i.test(body)) return true;
    return false;
  }

  // Sequential runs (abcd, 1234) — generic only
  let seq = 0;
  for (let i = 1; i < Math.min(s.length, 24); i++) {
    if (s.charCodeAt(i) === s.charCodeAt(i - 1) + 1) seq++;
    else seq = 0;
    if (seq >= 5) return true;
  }
  // Char filler
  if (/^(.)\1{7,}/.test(s) || /(.)\1{7,}/.test(s)) return true;
  // Keyboard walks (whole secret)
  if (/^(qwerty|asdfgh|zxcvbn|1234567890)/i.test(s)) return true;
  return false;
}

export type ContextKind = "normal" | "test" | "lockfile" | "minified" | "docs";

export function contextKind(relPath: string): ContextKind {
  if (LOCKFILE_RE.test(relPath)) return "lockfile";
  if (MIN_JS_RE.test(relPath)) return "minified";
  if (TEST_DIR_RE.test(relPath)) return "test";
  if (DOCS_RE.test(relPath)) return "docs";
  return "normal";
}

const CONTEXT_MULT: Record<ContextKind, number> = {
  normal: 1.0,
  test: 0.55,
  docs: 0.5,
  lockfile: 0.2,
  minified: 0.4,
};

export interface ConfidenceInput {
  rule: SecretRule;
  secret: string;
  checksumOk: boolean;
  companionBoost: boolean;
  relPath: string;
  keywordDistance?: number;
}

/**
 * Confidence 0..1 from entropy margin, checksum, companion, context.
 */
export function scoreConfidence(input: ConfidenceInput): number {
  const { rule, secret, checksumOk, companionBoost, relPath } = input;
  if (!checksumOk) return 0;
  if (isAlgorithmicPlaceholder(secret, rule.tags)) return 0;

  let conf = 0.55;

  if (rule.entropy > 0) {
    const h = entropy(secret);
    const margin = h - rule.entropy;
    conf += Math.min(0.25, Math.max(0, margin) * 0.12);
  } else {
    conf += 0.15;
  }

  if (rule.tags?.includes("generic")) conf -= 0.1;
  else conf += 0.1;

  if (checksumOk && rule.checksum) conf += 0.1;
  if (companionBoost) conf += 0.12;

  conf *= CONTEXT_MULT[contextKind(relPath)];

  if (rule.confidenceCap !== undefined) conf = Math.min(conf, rule.confidenceCap);

  return Math.max(0, Math.min(1, Math.round(conf * 100) / 100));
}
