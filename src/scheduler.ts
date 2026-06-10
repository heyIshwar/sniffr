import { homedir, hostname, platform } from "node:os";
import pc from "picocolors";
import type { DB } from "./db.js";
import {
  startScan, writeFindings, finishScan, writePosture, loadIgnored,
} from "./db.js";
import { loadRules } from "./rules.js";
import { probesFor } from "./registry.js";
import { score } from "./scorer.js";
import { collectFiles } from "./walker.js";
import type { ResolvedScope } from "./scope.js";
import type { Finding, Probe, ProbeContext } from "./types.js";

export interface RunResult {
  scanId: number;
  findings: Finding[];
  score: number;
  counts: Record<string, number>;
  filesScanned: number;
}

export interface RunOptions {
  root: string;
  scope: ResolvedScope;
  probes: Probe[];
  quiet?: boolean;
  maxFiles?: number;
  respectGitignore?: boolean;
}

export async function runScan(db: DB, opts: RunOptions): Promise<RunResult> {
  const { root, probes, scope } = opts;
  const pack = loadRules();
  const ignored = loadIgnored(db);
  const log = (m: string) => {
    if (!opts.quiet) console.error(pc.dim(m));
  };

  log(`${pc.cyan("\u2192")} walking scope (${scope.roots.length} root(s))\u2026`);
  const files = await collectFiles({
    scope,
    respectGitignore: opts.respectGitignore !== false,
    maxFiles: opts.maxFiles,
  });

  const ctx: ProbeContext = {
    root,
    roots: scope.roots,
    home: homedir(),
    files,
    ignored,
    isAllowlisted: (v: string) => pack.allowlistRe.some((re) => re.test(v)),
    log,
  };

  const scanId = startScan(db, {
    host: hostname(),
    os: platform(),
    root,
    flavor: "node",
    probes: probes.map((p) => p.id),
    scopeJson: JSON.stringify({ profile: scope.profile, roots: scope.roots, excludes: scope.excludes }),
  });

  const all: Finding[] = [];
  for (const probe of probes) {
    log(`${pc.cyan("\u2192")} running ${pc.bold(probe.id)} (${probe.category})`);
    try {
      const found = await probe.run(ctx);
      all.push(...found);
    } catch (e: any) {
      console.error(pc.red(`  ${probe.id} failed: ${e?.message || e}`));
    }
  }

  const result = score(all);
  writeFindings(db, scanId, all);
  writePosture(db, scanId, result.perCategory);
  finishScan(db, scanId, result.score, result.counts);

  return {
    scanId,
    findings: all,
    score: result.score,
    counts: result.counts,
    filesScanned: files.length,
  };
}

export function resolveProbes(spec: string | undefined, enabledConfig: string): Probe[] {
  if (spec && spec.trim()) {
    return probesFor(spec.split(/[\s,]+/).filter(Boolean));
  }
  if (enabledConfig === "*" || !enabledConfig) return probesFor("*");
  return probesFor(enabledConfig.split(/[\s,]+/).filter(Boolean));
}
