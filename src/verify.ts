/**
 * Opt-in live verification. Raw secret used ONLY in request Authorization header.
 * Never logged, never stored, never in URL. Results: verified|revoked|unverified|error.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding, VerificationState } from "./types.js";
import type { DB } from "./db.js";
import { setVerified } from "./db.js";

export type VerifyResult = {
  fingerprint: string;
  state: VerificationState;
  checkedAt: string;
  provider?: string;
};

type Verifier = (secret: string, timeoutMs: number) => Promise<VerificationState>;

async function fetchStatus(
  url: string,
  init: RequestInit,
  timeoutMs: number
): Promise<number> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: ctrl.signal });
    return res.status;
  } finally {
    clearTimeout(t);
  }
}

function statusToState(status: number, ok: number[] = [200]): VerificationState {
  if (ok.includes(status)) return "verified";
  if (status === 401 || status === 403) return "revoked";
  if (status === 0) return "error";
  return "unverified";
}

const PROVIDERS: Record<string, Verifier> = {
  github: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://api.github.com/user",
      {
        headers: {
          Authorization: `Bearer ${secret}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "sniffr-verify",
        },
      },
      timeoutMs
    );
    return statusToState(s);
  },
  gitlab: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://gitlab.com/api/v4/user",
      { headers: { "PRIVATE-TOKEN": secret } },
      timeoutMs
    );
    return statusToState(s);
  },
  stripe: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://api.stripe.com/v1/account",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    return statusToState(s);
  },
  openai: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://api.openai.com/v1/models",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    return statusToState(s);
  },
  anthropic: async (secret, timeoutMs) => {
    // Models list requires x-api-key; 200/401 distinguish live vs dead
    const s = await fetchStatus(
      "https://api.anthropic.com/v1/models",
      {
        headers: {
          "x-api-key": secret,
          "anthropic-version": "2023-06-01",
        },
      },
      timeoutMs
    );
    return statusToState(s, [200]);
  },
  slack: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://slack.com/api/auth.test",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${secret}` },
      },
      timeoutMs
    );
    return statusToState(s);
  },
  sendgrid: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://api.sendgrid.com/v3/user/profile",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    return statusToState(s);
  },
  npm: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://registry.npmjs.org/-/whoami",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    return statusToState(s);
  },
  pypi: async (secret, timeoutMs) => {
    // Soft: hit warehouse; 401 = revoked-ish, 200 rare for tokens
    const s = await fetchStatus(
      "https://pypi.org/manage/account/token/",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    if (s === 401 || s === 403) return "revoked";
    if (s === 200) return "verified";
    return "unverified";
  },
  huggingface: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://huggingface.co/api/whoami-v2",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    return statusToState(s);
  },
  datadog: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://api.datadoghq.com/api/v1/validate",
      { headers: { "DD-API-KEY": secret } },
      timeoutMs
    );
    return statusToState(s);
  },
  supabase: async (_secret, _timeoutMs) => "unverified",
  vercel: async (secret, timeoutMs) => {
    const s = await fetchStatus(
      "https://api.vercel.com/v2/user",
      { headers: { Authorization: `Bearer ${secret}` } },
      timeoutMs
    );
    return statusToState(s);
  },
  posthog: async (_secret, _timeoutMs) => "unverified",
  twilio: async (_secret, _timeoutMs) => "unverified",
};

const CACHE_MS = 24 * 60 * 60 * 1000;

export function listVerifyProviders(): string[] {
  return Object.keys(PROVIDERS);
}

/**
 * Verify findings that have meta.verifyProvider.
 * `secretResolver` maps fingerprint → raw secret (caller must supply; never persist).
 * For audit CLI we re-read from file at resource:line — see resolveSecretFromFinding.
 */
export async function verifyFindings(
  db: DB,
  findings: Finding[],
  opts: {
    timeoutMs?: number;
    concurrency?: number;
    resolveSecret: (f: Finding) => string | undefined;
    force?: boolean;
    log?: (m: string) => void;
  }
): Promise<VerifyResult[]> {
  const timeoutMs = opts.timeoutMs ?? 5000;
  const concurrency = opts.concurrency ?? 4;
  const log = opts.log ?? (() => {});
  const results: VerifyResult[] = [];
  const queue = findings.filter((f) => {
    const provider = String(f.meta?.verifyProvider || "");
    if (!provider || !PROVIDERS[provider]) return false;
    if (!opts.force && f.verification?.checkedAt) {
      const age = Date.now() - new Date(f.verification.checkedAt).getTime();
      if (age < CACHE_MS && f.verification.state !== "error") return false;
    }
    return true;
  });

  let i = 0;
  async function worker() {
    while (i < queue.length) {
      const f = queue[i++];
      const provider = String(f.meta!.verifyProvider);
      const secret = opts.resolveSecret(f);
      const checkedAt = new Date().toISOString();
      if (!secret) {
        const r = { fingerprint: f.fingerprint, state: "unverified" as const, checkedAt, provider };
        results.push(r);
        setVerified(db, f.fingerprint, r.state, checkedAt);
        continue;
      }
      try {
        const state = await PROVIDERS[provider](secret, timeoutMs);
        const r = { fingerprint: f.fingerprint, state, checkedAt, provider };
        results.push(r);
        f.verification = { state, checkedAt };
        setVerified(db, f.fingerprint, state, checkedAt);
        log(`  verify ${provider}: ${state} (${f.resource})`);
      } catch {
        const r = { fingerprint: f.fingerprint, state: "error" as const, checkedAt, provider };
        results.push(r);
        setVerified(db, f.fingerprint, "error", checkedAt);
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length || 1) }, () => worker()));
  return results;
}

/** Re-read masked-location file to recover raw secret for verify (ephemeral). */
export function resolveSecretFromFinding(f: Finding, root: string): string | undefined {
  if (!f.line || !f.resource) return undefined;
  try {
    const abs = join(root, f.resource);
    const lines = readFileSync(abs, "utf8").split("\n");
    const line = lines[(f.line || 1) - 1];
    if (!line) return undefined;
    const masked = f.evidenceMasked;
    const head = masked.split("\u2026")[0];
    const tail = masked.split("\u2026")[1] || "";
    const tokenRe = /[A-Za-z0-9_\-+/=.$:]{12,}/g;
    let m: RegExpExecArray | null;
    while ((m = tokenRe.exec(line)) !== null) {
      const t = m[0];
      if (t.startsWith(head) && (!tail || t.endsWith(tail))) return t;
    }
    return undefined;
  } catch {
    return undefined;
  }
}
