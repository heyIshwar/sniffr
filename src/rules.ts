import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Severity } from "./types.js";

export interface SecretRule {
  id: string;
  provider: string;
  category: string;
  severity: Severity;
  keywords: string[];
  regex: string;
  entropy: number;
  re?: RegExp;
}

export interface RulePack {
  rules: SecretRule[];
  allowlist: { valuePatterns: string[] };
  allowlistRe: RegExp[];
}

function rulesDir(): string {
  if (process.env.SNIFFR_RULES) return process.env.SNIFFR_RULES;
  const here = dirname(fileURLToPath(import.meta.url)); // npm/src or npm/dist
  const candidates = [
    join(here, "..", "..", "rules"), // repo root /rules
    join(here, "..", "rules"),
    join(process.cwd(), "rules"),
  ];
  for (const c of candidates) if (existsSync(join(c, "secrets.rules.json"))) return c;
  return candidates[0];
}

/** JS regex has no inline (?i); lift a leading (?i) into the flags. */
function compile(pattern: string, base: string): RegExp {
  let flags = base;
  let src = pattern;
  if (src.startsWith("(?i)")) {
    src = src.slice(4);
    if (!flags.includes("i")) flags += "i";
  }
  return new RegExp(src, flags);
}

let cached: RulePack | undefined;

export function loadRules(): RulePack {
  if (cached) return cached;
  const file = join(rulesDir(), "secrets.rules.json");
  const raw = JSON.parse(readFileSync(file, "utf8"));
  const rules: SecretRule[] = raw.rules.map((r: SecretRule) => ({
    ...r,
    re: compile(r.regex, "g"),
  }));
  const allowlistRe: RegExp[] = (raw.allowlist?.valuePatterns || []).map(
    (p: string) => compile(p, "")
  );
  cached = { rules, allowlist: raw.allowlist, allowlistRe };
  return cached;
}
