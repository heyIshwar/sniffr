import { statSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import type { Finding, Probe, ProbeContext } from "../types.js";
import { fingerprint } from "../util.js";

const SKIP_DIRS = new Set([
  "node_modules", ".venv", "venv", ".git", "dist", "build", "out", ".next",
  "site-packages", "vendor", "target", "Pods", ".cache", "__pycache__",
]);

// Files that should never be group/world readable.
const SENSITIVE_RE =
  /(^|\/)(\.env(\.[\w.-]+)?|.*\.pem|.*\.key|id_rsa|id_ed25519|credentials|.*\.keystore|.*\.jks|service-account.*\.json)$/i;
// Don't flag template/example files — they hold no real secret.
const EXAMPLE_RE = /\.(example|sample|template|dist)$/i;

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

export const permsProbe: Probe = {
  id: "perms",
  category: "Filesystem",
  platforms: ["*"],
  description: "Sensitive files (.env, keys, credentials) readable by group/other",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    for (const file of walk(ctx.root)) {
      const name = file;
      if (!SENSITIVE_RE.test(name) || EXAMPLE_RE.test(name)) continue;
      let st;
      try {
        st = statSync(file);
      } catch {
        continue;
      }
      const mode = st.mode & 0o777;
      const groupOrOther = mode & 0o077; // any group/other permission bit
      if (groupOrOther === 0) continue; // already locked to owner

      const rel = relative(ctx.root, file);
      const octal = "0" + mode.toString(8);
      const fp = fingerprint("perms", rel);
      if (ctx.ignored.has(fp)) continue;
      findings.push({
        probeId: "perms",
        category: "Filesystem",
        severity: "low",
        title: `Sensitive file is group/world accessible (${octal})`,
        resource: rel,
        evidenceMasked: octal,
        remediation: `Run: chmod 600 "${rel}" so only the owner can read it.`,
        fingerprint: fp,
        meta: { mode: octal },
      });
    }
    ctx.log(`  perms: ${findings.length} over-permissive sensitive files`);
    return findings;
  },
};
