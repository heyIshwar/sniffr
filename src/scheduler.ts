import { homedir, hostname, platform } from "node:os";
import pc from "picocolors";
import type { DB } from "./db.js";
import {
  startScan, writeFindings, finishScan, writePosture, loadIgnored, pruneScans, getConfig,
} from "./db.js";
import { loadRules } from "./rules.js";
import { probesFor } from "./registry.js";
import { score } from "./scorer.js";
import { collectFiles } from "./walker.js";
import { loadBaseline } from "./baseline.js";
import type { ResolvedScope } from "./scope.js";
import type { Finding, Probe, ProbeContext } from "./types.js";
import {
  verifyFindings,
  resolveSecretFromFinding,
} from "./verify.js";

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
  verify?: boolean;
  verifyTimeoutMs?: number;
}

export async function runScan(db: DB, opts: RunOptions): Promise<RunResult> {
  const { root, probes, scope } = opts;
  const pack = loadRules();
  const ignored = loadIgnored(db);
  // Merge file baseline
  for (const fp of loadBaseline(root)) ignored.add(fp);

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

  if (opts.verify) {
    log(`${pc.cyan("\u2192")} verifying secrets (opt-in)…`);
    await verifyFindings(db, all, {
      timeoutMs: opts.verifyTimeoutMs ?? 5000,
      resolveSecret: (f) => resolveSecretFromFinding(f, root),
      log,
    });
  }

  const result = score(all);
  writeFindings(db, scanId, all);
  // Re-apply verification states after upsert
  if (opts.verify) {
    for (const f of all) {
      if (f.verification) {
        db.prepare("UPDATE findings SET verified=?, verified_at=? WHERE fingerprint=?").run(
          f.verification.state,
          f.verification.checkedAt ?? new Date().toISOString(),
          f.fingerprint
        );
      }
    }
  }
  writePosture(db, scanId, result.perCategory);
  finishScan(db, scanId, result.score, result.counts);

  const keep = parseInt(getConfig(db, "retention.scans") || "50", 10);
  pruneScans(db, keep);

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
