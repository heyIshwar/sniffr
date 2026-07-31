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
  checksum?: string;
  verifyProvider?: string;
  tags?: string[];
  companion?: string;
  contextRequired?: string;
  confidenceCap?: number;
  re?: RegExp;
}

export interface RulePack {
  schema: string;
  rules: SecretRule[];
  allowlist: { valuePatterns: string[] };
  allowlistRe: RegExp[];
}

function rulesDir(): string {
  if (process.env.SNIFFR_RULES) return process.env.SNIFFR_RULES;
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, "..", "rules"),
    join(here, "..", "..", "rules"),
    join(process.cwd(), "rules"),
  ];
  for (const c of candidates) if (existsSync(join(c, "secrets.rules.json"))) return c;
  return candidates[0];
}

/** JS regex has no inline (?i); lift a leading (?i) into the flags. */
export function compile(pattern: string, base: string): RegExp {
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
  cached = {
    schema: raw.$schema || "sniffr-rules/v1",
    rules,
    allowlist: raw.allowlist,
    allowlistRe,
  };
  return cached;
}

/** Reset cache (tests). */
export function resetRulesCache(): void {
  cached = undefined;
}

export function rulesPath(): string {
  return join(rulesDir(), "secrets.rules.json");
}
