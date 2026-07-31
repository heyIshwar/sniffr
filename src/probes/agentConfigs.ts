import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import type { Finding, Probe, ProbeContext } from "../types.js";
import { fingerprint, mask } from "../util.js";
import { scanText } from "./secrets.js";
import { loadRules } from "../rules.js";

/** Known agent / MCP config locations (absolute). */
export function agentConfigCandidates(home = homedir(), projectRoot?: string): string[] {
  const paths = [
    join(home, ".cursor", "mcp.json"),
    join(home, ".claude.json"),
    join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    join(home, ".config", "claude", "claude_desktop_config.json"),
    join(home, ".codeium", "windsurf", "mcp_config.json"),
    join(home, ".continue", "config.json"),
  ];
  if (projectRoot) {
    paths.push(
      join(projectRoot, ".mcp.json"),
      join(projectRoot, ".cursor", "mcp.json"),
      join(projectRoot, ".vscode", "mcp.json")
    );
  }
  return paths;
}

const DEV_TOP = ["projects", "code", "dev", "src", "work", "repos", "workspace"];

/** Only treat explicit home / top-level dev folders as home scope — not every project under $HOME. */
function looksHomeRoot(roots: string[], home: string): boolean {
  const homeDev = DEV_TOP.map((d) => join(home, d));
  return roots.some((r) => r === home || homeDev.includes(r));
}

/** Walk mcpServers.*.env for plaintext values (not ${VAR} refs). */
export function findPlaintextEnv(jsonText: string, rel: string): Finding[] {
  const findings: Finding[] = [];
  let data: unknown;
  try {
    data = JSON.parse(jsonText);
  } catch {
    return findings;
  }
  const servers =
    (data as any)?.mcpServers ||
    (data as any)?.mcp?.servers ||
    (data as any)?.servers;
  if (!servers || typeof servers !== "object") return findings;

  for (const [name, cfg] of Object.entries(servers as Record<string, any>)) {
    const env = cfg?.env;
    if (!env || typeof env !== "object") continue;
    for (const [key, val] of Object.entries(env as Record<string, unknown>)) {
      if (typeof val !== "string") continue;
      const v = val.trim();
      if (!v) continue;
      // Env var refs / placeholders
      if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(v)) continue;
      if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v)) continue;
      if (/^(your[_-]|<.*>|xxx+|changeme|placeholder)/i.test(v)) continue;
      if (v.length < 8) continue;

      const fp = fingerprint("agent-configs", "mcp-plaintext-env", rel, name, key);
      findings.push({
        probeId: "agent-configs",
        category: "Agent Config",
        severity: "high",
        title: `MCP server "${name}" has plaintext env ${key}`,
        resource: rel,
        evidenceMasked: `${key}=${mask(v)}`,
        remediation: `Move ${key} out of ${rel} into a secret manager or shell env; reference as \${${key}} in mcpServers.${name}.env.`,
        fingerprint: fp,
        confidence: 0.85,
        meta: { server: name, envKey: key, kind: "mcp-plaintext-env" },
      });
    }
  }
  return findings;
}

export const agentConfigsProbe: Probe = {
  id: "agent-configs",
  category: "Agent Config",
  platforms: ["*"],
  description: "MCP/agent config files with leaked keys or plaintext env blocks",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const pack = loadRules();
    const allow = (v: string) => pack.allowlistRe.some((re) => re.test(v));

    // Project-relative mcp configs always in scope (from walked files)
    const projectHits = ctx.files.filter((f) =>
      /(^|\/)(\.mcp\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json)$/.test(f.rel)
    );

    const extras: { abs: string; rel: string }[] = [];
    const scanHome = looksHomeRoot(ctx.roots, ctx.home);
    for (const abs of agentConfigCandidates(ctx.home, ctx.root)) {
      if (!existsSync(abs)) continue;
      // Home configs only when scanning home-ish roots OR explicit agent-configs probe alone
      const isProjectLocal = abs.startsWith(ctx.root);
      if (!isProjectLocal && !scanHome) continue;
      if (projectHits.some((p) => p.abs === abs)) continue;
      extras.push({
        abs,
        rel: abs.startsWith(ctx.root) ? abs.slice(ctx.root.length + 1) : abs,
      });
    }

    const targets = [
      ...projectHits.map((f) => ({ abs: f.abs, rel: f.rel, mode: f.mode })),
      ...extras.map((e) => {
        let mode = 0o600;
        try {
          mode = statSync(e.abs).mode & 0o777;
        } catch {
          /* */
        }
        return { ...e, mode };
      }),
    ];

    for (const t of targets) {
      let text: string;
      try {
        text = readFileSync(t.abs, "utf8");
      } catch {
        continue;
      }

      // Structured plaintext env
      for (const f of findPlaintextEnv(text, t.rel)) {
        if (ctx.ignored.has(f.fingerprint)) continue;
        findings.push(f);
      }

      // Rules engine over file contents
      for (const f of scanText(text, t.rel, { ignored: ctx.ignored, isAllowlisted: allow })) {
        findings.push({
          ...f,
          probeId: "agent-configs",
          category: "Agent Config",
          title: `Agent config: ${f.title}`,
        });
      }

      // Perms: world/group readable agent configs
      if (t.mode & 0o077) {
        const fp = fingerprint("agent-configs", "perms", t.rel);
        if (!ctx.ignored.has(fp)) {
          findings.push({
            probeId: "agent-configs",
            category: "Agent Config",
            severity: "medium",
            title: `Agent config is group/world readable (0${t.mode.toString(8)})`,
            resource: t.rel,
            evidenceMasked: `0${t.mode.toString(8)}`,
            remediation: `Run: chmod 600 "${t.rel}"`,
            fingerprint: fp,
            confidence: 0.9,
            meta: { kind: "perms" },
          });
        }
      }
    }

    ctx.log(`  agent-configs: ${targets.length} files, ${findings.length} findings`);
    return findings;
  },
};
