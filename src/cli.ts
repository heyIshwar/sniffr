import { writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import pc from "picocolors";
import type { Command } from "commander";
import {
  openDb, defaultDbPath, getConfig, type DB,
} from "./db.js";
import { renderHtml } from "./render/html.js";
import { buildReport, reportToMd, countAtOrAbove } from "./render/json.js";
import { grade } from "./scorer.js";
import type { Severity } from "./types.js";

export type OutputFormat = "text" | "json" | "sarif" | "md";

export const SEV_COLOR: Record<string, (s: string) => string> = {
  critical: pc.red, high: (s) => pc.yellow(s), medium: pc.magenta, low: pc.blue, info: pc.dim,
};

export async function withDb<T>(opts: { db?: string }, fn: (db: DB) => T | Promise<T>): Promise<T> {
  const db = openDb(opts.db || defaultDbPath());
  try {
    return await fn(db);
  } finally {
    db.close();
  }
}

export function emitOutput(body: string, format: OutputFormat, out?: string) {
  if (out) {
    writeFileSync(out, body);
    if (format === "text") console.log(pc.green(`  wrote ${out}`));
  } else {
    console.log(body);
  }
}

export function renderArtifacts(db: DB, scanId: number, opts: { renderHtml?: boolean }) {
  const out: string[] = [];
  if (opts.renderHtml === true || (opts.renderHtml !== false && getConfig(db, "render.html") === "true")) {
    const p = getConfig(db, "render.html.path") || join(homedir(), ".sniffr", "release.html");
    renderHtml(db, scanId, p);
    out.push(p);
  }
  if (getConfig(db, "render.md") === "true") {
    const p = getConfig(db, "render.md.path") || join(homedir(), ".sniffr", "report.md");
    writeFileSync(p, reportToMd(buildReport(db, scanId)));
    try { chmodSync(p, 0o600); } catch { /* */ }
    out.push(p);
  }
  return out;
}

export function summaryText(_db: DB, _scanId: number, score: number, counts: Record<string, number>) {
  const g = grade(score);
  const col = score >= 75 ? pc.green : score >= 50 ? pc.yellow : pc.red;
  console.error("");
  console.error(`  ${pc.bold("Posture")}  ${col(pc.bold(String(score) + "/100"))}  ${col(g)}`);
  const parts = ["critical", "high", "medium", "low"]
    .filter((s) => counts[s])
    .map((s) => SEV_COLOR[s](`${counts[s]} ${s}`));
  console.error(`  ${pc.bold("Findings")} ${parts.join(pc.dim(" · ")) || pc.green("none")}`);
}

export function exitForFindings(counts: Record<string, number>, failOn: string): number {
  if (failOn === "verified") return 0; // handled separately
  return countAtOrAbove(counts, failOn as Severity) > 0 ? 1 : 0;
}

export function parseList(val: string | undefined): string[] | undefined {
  if (!val) return undefined;
  return val.split(",").map((s) => s.trim()).filter(Boolean);
}

export function globalOpts(cmd: Command) {
  return cmd.optsWithGlobals() as {
    db?: string;
    format: OutputFormat;
    out?: string;
    failOn: string;
    quiet?: boolean;
  };
}
