import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync, chmodSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { scanText } from "./probes/secrets.js";
import { loadRules } from "./rules.js";
import { loadBaseline } from "./baseline.js";
import type { Finding } from "./types.js";

/** Staged file contents via git. */
export function stagedFiles(cwd = process.cwd()): { path: string; content: string }[] {
  let names: string;
  try {
    names = execFileSync("git", ["diff", "--cached", "--name-only", "-z"], {
      cwd,
      encoding: "utf8",
    });
  } catch {
    return [];
  }
  const files = names.split("\0").filter(Boolean);
  const out: { path: string; content: string }[] = [];
  for (const path of files) {
    try {
      const content = execFileSync("git", ["show", `:${path}`], {
        cwd,
        encoding: "utf8",
        maxBuffer: 2 * 1024 * 1024,
      });
      out.push({ path, content });
    } catch {
      /* deleted or binary */
    }
  }
  return out;
}

export function scanStaged(cwd = process.cwd()): Finding[] {
  const pack = loadRules();
  const allow = (v: string) => pack.allowlistRe.some((re) => re.test(v));
  const ignored = loadBaseline(cwd);
  const findings: Finding[] = [];
  for (const f of stagedFiles(cwd)) {
    findings.push(...scanText(f.content, f.path, { ignored, isAllowlisted: allow }));
  }
  return findings;
}

const HOOK = `#!/bin/sh
# sniffr protect — block commits that introduce secrets
if command -v sniffr >/dev/null 2>&1; then
  sniffr protect --staged --quiet --fail-on high
elif command -v npx >/dev/null 2>&1; then
  npx --yes github:heyIshwar/sniffr protect --staged --quiet --fail-on high
else
  echo "sniffr not found; skipping secret protect hook" >&2
fi
`;

export function installHook(cwd = process.cwd()): string {
  const hookDir = join(cwd, ".git", "hooks");
  if (!existsSync(join(cwd, ".git"))) {
    throw new Error("not a git repository");
  }
  mkdirSync(hookDir, { recursive: true });
  const path = join(hookDir, "pre-commit");
  let existing = "";
  try {
    existing = readFileSync(path, "utf8");
  } catch {
    /* none */
  }
  if (existing.includes("sniffr protect")) return path;
  if (existing && !existing.includes("sniffr")) {
    writeFileSync(path, existing.trimEnd() + "\n\n" + HOOK.replace(/^#!\/bin\/sh\n/, ""));
  } else {
    writeFileSync(path, HOOK);
  }
  chmodSync(path, 0o755);
  return path;
}
