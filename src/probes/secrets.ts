import { readFileSync } from "node:fs";
import { basename, extname } from "node:path";
import type { Finding, Probe, ProbeContext, Severity } from "../types.js";
import { loadRules } from "../rules.js";
import { BINARY_EXT } from "../walker.js";
import { entropy, mask, fingerprint } from "../util.js";

const MAX_BYTES = 2 * 1024 * 1024;
const MAX_LINE = 4000;

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 1024);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function severityFor(base: Severity, file: string): Severity {
  const ext = extname(file);
  const inSource = [".py", ".js", ".ts", ".go", ".java", ".rb", ".dart", ".yaml", ".yml"].includes(ext);
  if (inSource && base === "high") return "critical";
  if (inSource && base === "medium") return "high";
  return base;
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
    const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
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

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > MAX_LINE) continue;

        for (const rule of pack.rules) {
          if (!rule.keywords.some((k) => line.includes(k))) continue;
          rule.re!.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = rule.re!.exec(line)) !== null) {
            const captured =
              m[m.length - 1] && /[A-Za-z0-9]/.test(m[m.length - 1]) ? m[m.length - 1] : m[0];
            const secret = captured;
            if (rule.entropy > 0 && entropy(secret) < rule.entropy) continue;
            if (ctx.isAllowlisted(secret) || ctx.isAllowlisted(line.trim())) continue;

            const rel = entry.rel;
            const fp = fingerprint(rule.id, rel, mask(secret));
            if (ctx.ignored.has(fp)) continue;

            const sev = severityFor(rule.severity, file);
            const masked = mask(secret);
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
              meta: { ruleId: rule.id, provider: rule.provider },
            };
            const prev = seen.get(dedupKey);
            if (prev === undefined) {
              seen.set(dedupKey, findings.length);
              findings.push(finding);
            } else if (sevRank[sev] < sevRank[findings[prev].severity]) {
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
