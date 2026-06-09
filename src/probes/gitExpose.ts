import { readdirSync, existsSync } from "node:fs";
import { join, relative } from "node:path";
import { execFileSync } from "node:child_process";
import type { Finding, Probe, ProbeContext } from "../types.js";
import { fingerprint } from "../util.js";

const SKIP_DIRS = new Set([
  "node_modules", ".venv", "venv", "dist", "build", "out", ".next",
  "site-packages", "vendor", "target", "Pods", ".cache",
]);

const SECRET_FILE_RE =
  /(^|\/)(\.env(\.[\w.-]+)?|.*\.pem|.*\.key|id_rsa|id_ed25519|credentials\.json|secrets?\.ya?ml|.*_env_config\.json)$/i;
const EXAMPLE_RE = /\.(example|sample|template|dist)$/i;

/** find git repo roots under root (top-level .git only, not nested submodule walk) */
function* gitRepos(dir: string, depth = 0): Generator<string> {
  if (depth > 4) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  if (existsSync(join(dir, ".git"))) {
    yield dir;
    return; // don't descend into a repo's subdirs looking for more repos
  }
  for (const e of entries) {
    if (!e.isDirectory() || e.isSymbolicLink()) continue;
    if (SKIP_DIRS.has(e.name) || e.name.startsWith(".")) continue;
    yield* gitRepos(join(dir, e.name), depth + 1);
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
    let repos = 0;
    for (const repo of gitRepos(ctx.root)) {
      repos++;
      for (const tracked of gitTrackedSecrets(repo)) {
        const rel = relative(ctx.root, join(repo, tracked));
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
          meta: { repo: relative(ctx.root, repo) || "." },
        });
      }
    }
    ctx.log(`  git-expose: ${repos} repos, ${findings.length} tracked secret files`);
    return findings;
  },
};
