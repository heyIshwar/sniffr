import { readdirSync, existsSync } from "node:fs";
import { join, relative } from "node:path";
import { execFileSync } from "node:child_process";
import type { Finding, Probe, ProbeContext } from "../types.js";
import { fingerprint } from "../util.js";
import { SKIP_DIRS } from "../walker.js";

const SECRET_FILE_RE =
  /(^|\/)(\.env(\.[\w.-]+)?|.*\.pem|.*\.key|id_rsa|id_ed25519|credentials\.json|secrets?\.ya?ml|.*_env_config\.json)$/i;
const EXAMPLE_RE = /\.(example|sample|template|dist)$/i;

function* gitRepos(dirs: string[], depth = 0): Generator<string> {
  if (depth > 4) return;
  for (const dir of dirs) {
    if (existsSync(join(dir, ".git"))) {
      yield dir;
      continue;
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (!e.isDirectory() || e.isSymbolicLink()) continue;
      if (SKIP_DIRS.has(e.name) || e.name.startsWith(".")) continue;
      yield* gitRepos([join(dir, e.name)], depth + 1);
    }
  }
}

function gitTrackedSecrets(repo: string): string[] {
  try {
    const out = execFileSync("git", ["-C", repo, "ls-files"], {
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    });
    return out
      .split("\n")
      .filter((f) => f && SECRET_FILE_RE.test(f) && !EXAMPLE_RE.test(f));
  } catch {
    return [];
  }
}

export const gitExposeProbe: Probe = {
  id: "git-expose",
  category: "Credentials",
  platforms: ["*"],
  description: "Secret files committed to git (tracked / in history)",
  async run(ctx: ProbeContext): Promise<Finding[]> {
    const findings: Finding[] = [];
    const scopeRoot = ctx.root;
    let repos = 0;
    for (const repo of gitRepos(ctx.roots)) {
      repos++;
      for (const tracked of gitTrackedSecrets(repo)) {
        const rel = relative(scopeRoot, join(repo, tracked));
        const fp = fingerprint("git-expose", rel);
        if (ctx.ignored.has(fp)) continue;
        findings.push({
          probeId: "git-expose",
          category: "Credentials",
          severity: "critical",
          title: "Secret file is tracked in git",
          resource: rel,
          evidenceMasked: tracked,
          remediation: `Remove from the index (git rm --cached "${tracked}"), add it to .gitignore, rotate any secret it held, and purge it from history (git filter-repo).`,
          fingerprint: fp,
          meta: { repo: relative(scopeRoot, repo) || "." },
        });
      }
    }
    ctx.log(`  git-expose: ${repos} repos, ${findings.length} tracked secret files`);
    return findings;
  },
};
