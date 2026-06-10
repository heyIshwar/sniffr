import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import type { ResolvedScope } from "./scope.js";
import type { FileEntry } from "./types.js";

export const SKIP_DIRS = new Set([
  "node_modules", ".venv", "venv", "env", ".git", "dist", "build", "out",
  ".next", "site-packages", "vendor", "target", "Pods", ".gradle", ".cache",
  "__pycache__", ".dart_tool", ".idea", "coverage", ".turbo", ".terraform",
]);

export const BINARY_EXT = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip",
  ".gz", ".tar", ".bz2", ".7z", ".mp4", ".mov", ".mp3", ".wav", ".woff",
  ".woff2", ".ttf", ".otf", ".eot", ".so", ".dylib", ".dll", ".bin", ".class",
  ".jar", ".wasm", ".lock", ".pyc", ".node", ".map",
]);

export interface WalkOptions {
  scope: ResolvedScope;
  respectGitignore?: boolean;
  maxFiles?: number;
}

/** Simple gitignore-style glob: * and ** supported at segment level. */
function globMatch(path: string, pattern: string): boolean {
  const norm = path.replace(/\\/g, "/");
  const pat = pattern.replace(/\\/g, "/");
  if (pat.includes("*")) {
    const re = new RegExp(
      "^" +
        pat
          .split("/")
          .map((seg) =>
            seg === "**"
              ? ".*"
              : seg.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, ".*").replace(/\*/g, "[^/]*")
          )
          .join("/") +
        "($|/)"
    );
    return re.test(norm);
  }
  return norm === pat || norm.startsWith(pat + "/");
}

function loadIgnoreFile(base: string, name: string): string[] {
  const p = join(base, name);
  try {
    return readFileSync(p, "utf8")
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
  } catch {
    return [];
  }
}

function isExcluded(rel: string, excludes: string[], gitignore: string[]): boolean {
  for (const ex of excludes) {
    if (globMatch(rel, ex) || rel.split("/").includes(ex.replace(/\/$/, ""))) return true;
  }
  for (const gi of gitignore) {
    if (gi.startsWith("/")) {
      if (globMatch(rel, gi.slice(1))) return true;
    } else if (globMatch(rel, gi) || rel.split("/").some((seg) => globMatch(seg, gi))) {
      return true;
    }
  }
  return false;
}

function collectGitignores(root: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const walk = (dir: string) => {
    const patterns = loadIgnoreFile(dir, ".gitignore");
    if (patterns.length) map.set(dir, patterns);
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory() || e.isSymbolicLink()) continue;
      if (SKIP_DIRS.has(e.name)) continue;
      walk(join(dir, e.name));
    }
  };
  walk(root);
  return map;
}

function* walkDir(
  dir: string,
  scopeRoot: string,
  opts: WalkOptions,
  gitignores: Map<string, string[]>
): Generator<FileEntry> {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const full = join(dir, e.name);
    const relToScope = relative(scopeRoot, full).replace(/\\/g, "/");
    if (e.isSymbolicLink()) continue;

    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      const relDir = relToScope;
      const allGi: string[] = [];
      if (opts.respectGitignore) {
        for (const [gdir, patterns] of gitignores) {
          if (full.startsWith(gdir)) allGi.push(...patterns);
        }
      }
      if (isExcluded(relDir, opts.scope.excludes, allGi)) continue;
      yield* walkDir(full, scopeRoot, opts, gitignores);
    } else if (e.isFile()) {
      const rel = relToScope;
      const allGi: string[] = [];
      if (opts.respectGitignore) {
        for (const [gdir, patterns] of gitignores) {
          if (dir.startsWith(gdir)) allGi.push(...patterns);
        }
      }
      if (isExcluded(rel, opts.scope.excludes, allGi)) continue;
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      yield { abs: full, rel, root: scopeRoot, size: st.size, mode: st.mode & 0o777 };
    }
  }
}

export async function* walkScope(opts: WalkOptions): AsyncGenerator<FileEntry> {
  let count = 0;
  const max = opts.maxFiles ?? Infinity;

  for (const root of opts.scope.roots) {
    const absRoot = resolve(root);
    const sniffrIgnore = loadIgnoreFile(absRoot, ".sniffrignore");
    const scopeWithExtra: WalkOptions = {
      ...opts,
      scope: {
        ...opts.scope,
        excludes: [...opts.scope.excludes, ...sniffrIgnore],
      },
    };
    const gitignores = opts.respectGitignore !== false ? collectGitignores(absRoot) : new Map();

    for (const entry of walkDir(absRoot, absRoot, scopeWithExtra, gitignores)) {
      yield entry;
      count++;
      if (count >= max) return;
    }
  }
}

export async function collectFiles(opts: WalkOptions): Promise<FileEntry[]> {
  const out: FileEntry[] = [];
  for await (const f of walkScope(opts)) out.push(f);
  return out;
}
