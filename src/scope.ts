import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

export type ScopeProfile = "project" | "repo" | "workspace" | "dev";

export interface ScopeOptions {
  root?: string;
  includes?: string[];
  excludes?: string[];
  profile?: ScopeProfile;
}

export interface ResolvedScope {
  profile: ScopeProfile | "custom";
  roots: string[];
  excludes: string[];
}

export interface ScopeSuggestion {
  path: string;
  reason: string;
  score: number;
}

const DEV_DIRS = ["projects", "code", "dev", "src", "work", "repos", "workspace"];

const SKIP_SUGGEST = new Set([
  "node_modules", ".git", "Library", "Applications", "Caches", "Cache",
  ".Trash", ".npm", ".cargo", "target", "dist", "build",
]);

function nearestGitRoot(from: string): string | undefined {
  let dir = resolve(from);
  while (true) {
    if (existsSync(join(dir, ".git"))) return dir;
    const parent = join(dir, "..");
    if (parent === dir) return undefined;
    dir = parent;
  }
}

function* gitReposUnder(dir: string, depth = 0): Generator<string> {
  if (depth > 5) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  if (existsSync(join(dir, ".git"))) {
    yield dir;
    return;
  }
  for (const e of entries) {
    if (!e.isDirectory() || e.isSymbolicLink()) continue;
    if (SKIP_SUGGEST.has(e.name) || e.name.startsWith(".")) continue;
    yield* gitReposUnder(join(dir, e.name), depth + 1);
  }
}

function expandProfile(profile: ScopeProfile, root: string): string[] {
  const abs = resolve(root);
  switch (profile) {
    case "project":
      return [abs];
    case "repo": {
      const gr = nearestGitRoot(abs);
      return [gr ?? abs];
    }
    case "workspace":
      return [...new Set(gitReposUnder(abs))];
    case "dev": {
      const home = homedir();
      const candidates = DEV_DIRS.map((d) => join(home, d)).filter((p) => existsSync(p));
      return candidates.length ? candidates : [abs];
    }
    default:
      return [abs];
  }
}

export function resolveScope(opts: ScopeOptions): ResolvedScope {
  const base = resolve(opts.root || process.cwd());
  const profile = opts.profile;
  let roots: string[];

  if (profile) {
    roots = expandProfile(profile, base);
  } else if (opts.includes?.length) {
    roots = [base, ...opts.includes.map((p) => resolve(p))];
  } else {
    roots = [base];
  }

  roots = [...new Set(roots.filter((r) => existsSync(r)))];
  const excludes = (opts.excludes || []).map((e) => e.replace(/\\/g, "/"));

  return {
    profile: profile ?? (opts.includes?.length ? "custom" : "project"),
    roots,
    excludes,
  };
}

export function suggestScopes(root?: string): { suggested: ScopeSuggestion[]; ignored: string[] } {
  const base = resolve(root || process.cwd());
  const suggested: ScopeSuggestion[] = [];
  const ignored: string[] = [];

  const gitRoot = nearestGitRoot(base);
  if (gitRoot) {
    suggested.push({ path: gitRoot, reason: "git_root", score: 100 });
  } else {
    suggested.push({ path: base, reason: "cwd", score: 90 });
  }

  for (const d of DEV_DIRS) {
    const p = join(homedir(), d);
    if (existsSync(p)) suggested.push({ path: p, reason: "dev_folder", score: 80 });
    else ignored.push(p);
  }

  if (existsSync(base)) {
    try {
      for (const repo of gitReposUnder(base)) {
        if (!suggested.some((s) => s.path === repo)) {
          suggested.push({ path: repo, reason: "git_repo_under_root", score: 70 });
        }
      }
    } catch {
      /* skip */
    }
  }

  suggested.sort((a, b) => b.score - a.score);
  const seen = new Set<string>();
  const deduped = suggested.filter((s) => {
    if (seen.has(s.path)) return false;
    seen.add(s.path);
    return true;
  });

  return { suggested: deduped, ignored };
}

export function scopeSummary(scope: ResolvedScope): string {
  return scope.roots.map((r) => r).join(", ");
}
