import { readFileSync } from "node:fs";
import { basename, extname } from "node:path";
import type { Finding, Probe, ProbeContext, Severity } from "../types.js";
import { SEVERITY_RANK } from "../types.js";
import { loadRules, type SecretRule } from "../rules.js";
import { BINARY_EXT } from "../walker.js";
import { entropy, mask, fingerprint } from "../util.js";
import { checkChecksum } from "../checksum.js";
import {
  isAlgorithmicPlaceholder,
  scoreConfidence,
  contextKind,
} from "../confidence.js";

const MAX_BYTES = 2 * 1024 * 1024;
const MAX_LINE = 4000;
const MIN_CONFIDENCE = 0.25;

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 1024);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function severityFor(base: Severity, file: string): Severity {
  const ext = extname(file);
  const inSource = [".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".dart", ".yaml", ".yml"].includes(ext);
  if (inSource && base === "high") return "critical";
  if (inSource && base === "medium") return "high";
  return base;
}

function extractSecret(m: RegExpExecArray): string {
  // Prefer longest capture group ≥8 chars (named secret), else full match.
  // Avoid tiny groups like (sk|rk) from alternating prefixes.
  let best = m[0];
  for (let i = 1; i < m.length; i++) {
    const g = m[i];
    if (g && g.length >= 8 && g.length >= best.length * 0.5 && /[A-Za-z0-9]/.test(g)) {
      if (g.length > best.length || (g.length >= 16 && best === m[0] && m[0].length - g.length < 12)) {
        // Prefer capture when it's the secret body (assignment rules)
        if (g.length >= 16 || g.length > best.length) best = g;
      }
    }
  }
  // For assignment rules the last long group is usually the secret
  const last = m[m.length - 1];
  if (last && last.length >= 16 && last.length >= (best.length * 0.8)) return last;
  if (best.length >= 8) return best;
  return m[0];
}

/** First pass: collect rule hits per file for companion boost. */
function companionHits(text: string, rules: SecretRule[]): Set<string> {
  const hit = new Set<string>();
  const lower = text.toLowerCase();
  for (const rule of rules) {
    if (!rule.keywords.some((k) => lower.includes(k.toLowerCase()))) continue;
    rule.re!.lastIndex = 0;
    if (rule.re!.test(text)) hit.add(rule.id);
  }
  return hit;
}

export const secretsProbe: Probe = {
  id: "secrets",
  category: "Credentials",
  platforms: ["*"],
  description: "Leaked AI/cloud/VCS keys, tokens and private keys in files",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const pack = loadRules();
    const findings: Finding[] = [];
    const seen = new Map<string, number>();
    let scanned = 0;

    for (const entry of ctx.files) {
      const file = entry.abs;
      if (entry.size > MAX_BYTES || entry.size === 0) continue;
      if (BINARY_EXT.has(extname(file).toLowerCase())) continue;

      let buf: Buffer;
      try {
        buf = readFileSync(file);
      } catch {
        continue;
      }
      if (looksBinary(buf)) continue;
      scanned++;
      if (scanned % 2000 === 0) ctx.log(`  scanned ${scanned} files\u2026`);

      const text = buf.toString("utf8");
      if (text.length > MAX_BYTES) continue;
      const lines = text.split("\n");
      const companions = companionHits(text, pack.rules);
      const ctxKind = contextKind(entry.rel);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > MAX_LINE) continue;

        for (const rule of pack.rules) {
          const lineLower = line.toLowerCase();
          if (!rule.keywords.some((k) => lineLower.includes(k.toLowerCase()))) continue;
          if (rule.contextRequired && !line.includes(rule.contextRequired) && !text.includes(rule.contextRequired)) {
            // supabase-service-role needs service_role nearby
            if (rule.id === "supabase-service-role") {
              const win = lines.slice(Math.max(0, i - 2), i + 3).join("\n");
              if (!win.includes("service_role")) continue;
            } else continue;
          }

          rule.re!.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = rule.re!.exec(line)) !== null) {
            const secret = extractSecret(m);
            if (rule.entropy > 0 && entropy(secret) < rule.entropy) continue;
            if (ctx.isAllowlisted(secret) || ctx.isAllowlisted(line.trim())) continue;
            if (isAlgorithmicPlaceholder(secret, rule.tags)) continue;

            const checksumOk = checkChecksum(rule.checksum, secret);
            if (!checksumOk) continue;

            const companionBoost =
              !!rule.companion && companions.has(rule.companion);

            const conf = scoreConfidence({
              rule,
              secret,
              checksumOk,
              companionBoost,
              relPath: entry.rel,
            });
            if (conf < MIN_CONFIDENCE) continue;

            const rel = entry.rel;
            const masked = mask(secret);
            const fp = fingerprint(rule.id, rel, masked);
            if (ctx.ignored.has(fp)) continue;

            let sev = severityFor(rule.severity, file);
            // Demote severity in test/docs/lockfile context (still report)
            if (ctxKind === "test" || ctxKind === "docs") {
              if (sev === "critical") sev = "high";
              else if (sev === "high") sev = "medium";
            } else if (ctxKind === "lockfile") {
              sev = "low";
            }

            const dedupKey = `${rel}:${i + 1}:${masked}`;
            const finding: Finding = {
              probeId: "secrets",
              category: rule.category,
              severity: sev,
              title: `${rule.provider} ${rule.category} exposed`,
              resource: rel,
              line: i + 1,
              evidenceMasked: masked,
              remediation: `Rotate this ${rule.provider} credential, remove it from ${basename(file)}, and load it from a secret manager or untracked .env.`,
              fingerprint: fp,
              confidence: conf,
              meta: {
                ruleId: rule.id,
                provider: rule.provider,
                checksum: !!rule.checksum && checksumOk,
                context: ctxKind,
                ...(rule.verifyProvider ? { verifyProvider: rule.verifyProvider } : {}),
              },
            };
            const prev = seen.get(dedupKey);
            if (prev === undefined) {
              seen.set(dedupKey, findings.length);
              findings.push(finding);
            } else if (SEVERITY_RANK[sev] < SEVERITY_RANK[findings[prev].severity]) {
              findings[prev] = finding;
            }
            if (rule.re!.lastIndex === m.index) rule.re!.lastIndex++;
          }
        }
      }
    }
    ctx.log(`  secrets: scanned ${scanned} files, ${findings.length} findings`);
    return findings;
  },
};

/** Scan a single text blob (staged protect / unit tests). */
export function scanText(
  text: string,
  rel: string,
  opts?: { ignored?: Set<string>; isAllowlisted?: (v: string) => boolean }
): Finding[] {
  const pack = loadRules();
  const allow = opts?.isAllowlisted ?? ((v: string) => pack.allowlistRe.some((re) => re.test(v)));
  const ignored = opts?.ignored ?? new Set<string>();
  const findings: Finding[] = [];
  const companions = companionHits(text, pack.rules);
  const lines = text.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > MAX_LINE) continue;
    for (const rule of pack.rules) {
      const lineLower = line.toLowerCase();
      if (!rule.keywords.some((k) => lineLower.includes(k.toLowerCase()))) continue;
      if (rule.contextRequired) {
        if (rule.id === "supabase-service-role") {
          const win = lines.slice(Math.max(0, i - 2), i + 3).join("\n");
          if (!win.includes("service_role")) continue;
        }
      }
      rule.re!.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = rule.re!.exec(line)) !== null) {
        const secret = extractSecret(m);
        if (rule.entropy > 0 && entropy(secret) < rule.entropy) continue;
        if (allow(secret) || allow(line.trim())) continue;
        if (isAlgorithmicPlaceholder(secret, rule.tags)) continue;
        const checksumOk = checkChecksum(rule.checksum, secret);
        if (!checksumOk) continue;
        const conf = scoreConfidence({
          rule,
          secret,
          checksumOk,
          companionBoost: !!rule.companion && companions.has(rule.companion),
          relPath: rel,
        });
        if (conf < MIN_CONFIDENCE) continue;
        const masked = mask(secret);
        const fp = fingerprint(rule.id, rel, masked);
        if (ignored.has(fp)) continue;
        findings.push({
          probeId: "secrets",
          category: rule.category,
          severity: severityFor(rule.severity, rel),
          title: `${rule.provider} ${rule.category} exposed`,
          resource: rel,
          line: i + 1,
          evidenceMasked: masked,
          remediation: `Rotate this ${rule.provider} credential.`,
          fingerprint: fp,
          confidence: conf,
          meta: { ruleId: rule.id, provider: rule.provider },
        });
        if (rule.re!.lastIndex === m.index) rule.re!.lastIndex++;
      }
    }
  }
  return findings;
}
