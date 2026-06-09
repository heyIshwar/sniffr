import { readFileSync, statSync, readdirSync } from "node:fs";
import { join, relative, basename, extname } from "node:path";
import type { Finding, Probe, ProbeContext, Severity } from "../types.js";
import { loadRules } from "../rules.js";
import { entropy, mask, fingerprint } from "../util.js";

const SKIP_DIRS = new Set([
  "node_modules", ".venv", "venv", "env", ".git", "dist", "build", "out",
  ".next", "site-packages", "vendor", "target", "Pods", ".gradle", ".cache",
  "__pycache__", ".dart_tool", ".idea", "coverage", ".turbo", ".terraform",
]);

const BINARY_EXT = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip",
  ".gz", ".tar", ".bz2", ".7z", ".mp4", ".mov", ".mp3", ".wav", ".woff",
  ".woff2", ".ttf", ".otf", ".eot", ".so", ".dylib", ".dll", ".bin", ".class",
  ".jar", ".wasm", ".lock", ".pyc", ".node", ".map",
]);

const MAX_BYTES = 2 * 1024 * 1024; // skip files larger than 2MB
const MAX_LINE = 4000;

function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 1024);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function* walk(dir: string): Generator<string> {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      yield* walk(full);
    } else if (e.isFile()) {
      yield full;
    }
  }
}

function severityFor(base: Severity, file: string): Severity {
  // Escalate when a secret is baked into source code or k8s manifests
  // (harder to rotate, often shipped) versus a local .env.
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
    const seen = new Map<string, number>(); // resource:line:masked -> index in findings
    const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    let scanned = 0;

    for (const file of walk(ctx.root)) {
      let st;
      try {
        st = statSync(file);
      } catch {
        continue;
      }
      if (st.size > MAX_BYTES || st.size === 0) continue;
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
          // cheap keyword pre-filter
          if (!rule.keywords.some((k) => line.includes(k))) continue;
          rule.re!.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = rule.re!.exec(line)) !== null) {
            const captured = m[m.length - 1] && /[A-Za-z0-9]/.test(m[m.length - 1])
              ? m[m.length - 1]
              : m[0];
            const secret = captured;
            if (rule.entropy > 0 && entropy(secret) < rule.entropy) continue;
            if (ctx.isAllowlisted(secret) || ctx.isAllowlisted(line.trim())) continue;

            const rel = relative(ctx.root, file);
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
              findings[prev] = finding; // keep the most severe interpretation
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
