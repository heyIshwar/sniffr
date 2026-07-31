import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

export interface FileConfig {
  failOn?: string;
  format?: string;
  maxFiles?: number;
  scope?: string;
  exclude?: string[];
  include?: string[];
  verify?: boolean;
  enabledProbes?: string[];
  respectGitignore?: boolean;
  html?: boolean;
}

const NAMES = ["sniffr.config.json", ".sniffrrc.json", ".sniffr.json"];

/** flags > file > (sqlite applied by caller) > defaults */
export function loadFileConfig(cwd = process.cwd()): FileConfig {
  let dir = resolve(cwd);
  for (let i = 0; i < 8; i++) {
    for (const name of NAMES) {
      const p = join(dir, name);
      if (!existsSync(p)) continue;
      try {
        return JSON.parse(readFileSync(p, "utf8")) as FileConfig;
      } catch {
        return {};
      }
    }
    const parent = join(dir, "..");
    if (parent === dir) break;
    dir = parent;
  }
  return {};
}

export function mergeConfig<T extends Record<string, unknown>>(
  file: FileConfig,
  flags: T
): T & FileConfig {
  const out: any = { ...file };
  for (const [k, v] of Object.entries(flags)) {
    if (v !== undefined && v !== null) out[k] = v;
  }
  return out;
}
