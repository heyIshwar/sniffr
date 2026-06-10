import type { Finding, Probe, ProbeContext } from "../types.js";
import { fingerprint } from "../util.js";

const SENSITIVE_RE =
  /(^|\/)(\.env(\.[\w.-]+)?|.*\.pem|.*\.key|id_rsa|id_ed25519|credentials|.*\.keystore|.*\.jks|service-account.*\.json)$/i;
const EXAMPLE_RE = /\.(example|sample|template|dist)$/i;

export const permsProbe: Probe = {
  id: "perms",
  category: "Filesystem",
  platforms: ["*"],
  description: "Sensitive files (.env, keys, credentials) readable by group/other",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    for (const entry of ctx.files) {
      const file = entry.abs;
      if (!SENSITIVE_RE.test(file) || EXAMPLE_RE.test(file)) continue;
      const mode = entry.mode;
      const groupOrOther = mode & 0o077;
      if (groupOrOther === 0) continue;

      const rel = entry.rel;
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
