#!/usr/bin/env node
import { Command } from "commander";
import pc from "picocolors";
import { homedir } from "node:os";
import { join } from "node:path";
import { chmodSync, writeFileSync } from "node:fs";
import {
  openDb, defaultDbPath, getConfig, setConfig, allConfig, latestScanId,
  findingsForScan, type DB,
} from "./db.js";
import { ALL_PROBES } from "./registry.js";
import { runScan, resolveProbes } from "./scheduler.js";
import { renderHtml } from "./render/html.js";
import {
  buildReport, countAtOrAbove, reportToMd, reportToSarif,
} from "./render/json.js";
import { grade } from "./scorer.js";
import { resolveScope, suggestScopes } from "./scope.js";
import type { Severity } from "./types.js";

export type OutputFormat = "text" | "json" | "sarif" | "md";

const SEV_COLOR: Record<string, (s: string) => string> = {
  critical: pc.red, high: (s) => pc.yellow(s), medium: pc.magenta, low: pc.blue, info: pc.dim,
};

async function withDb<T>(opts: { db?: string }, fn: (db: DB) => T | Promise<T>): Promise<T> {
  const db = openDb(opts.db || defaultDbPath());
  try {
    return await fn(db);
  } finally {
    db.close();
  }
}

function emitOutput(body: string, format: OutputFormat, out?: string) {
  if (out) {
    writeFileSync(out, body);
    if (format === "text") console.log(pc.green(`  wrote ${out}`));
  } else {
    console.log(body);
  }
}

function renderArtifacts(db: DB, scanId: number, opts: { renderHtml?: boolean }) {
  const out: string[] = [];
  if (opts.renderHtml !== false && getConfig(db, "render.html") !== "false") {
    const p = getConfig(db, "render.html.path") || join(homedir(), ".sniffr", "release.html");
    renderHtml(db, scanId, p);
    out.push(p);
  }
  if (getConfig(db, "render.md") === "true") {
    const p = getConfig(db, "render.md.path") || join(homedir(), ".sniffr", "report.md");
    writeFileSync(p, reportToMd(buildReport(db, scanId)));
    try { chmodSync(p, 0o600); } catch {}
    out.push(p);
  }
  return out;
}

function summaryText(db: DB, scanId: number, score: number, counts: Record<string, number>) {
  const g = grade(score);
  const col = score >= 75 ? pc.green : score >= 50 ? pc.yellow : pc.red;
  console.error("");
  console.error(`  ${pc.bold("Posture")}  ${col(pc.bold(String(score) + "/100"))}  ${col(g)}`);
  const parts = ["critical", "high", "medium", "low"]
    .filter((s) => counts[s])
    .map((s) => SEV_COLOR[s](`${counts[s]} ${s}`));
  console.error(`  ${pc.bold("Findings")} ${parts.join(pc.dim(" · ")) || pc.green("none")}`);
}

function exitForFindings(counts: Record<string, number>, failOn: Severity): number {
  return countAtOrAbove(counts, failOn) > 0 ? 1 : 0;
}

function parseIncludes(val: string | undefined): string[] | undefined {
  if (!val) return undefined;
  return val.split(",").map((s) => s.trim()).filter(Boolean);
}

function parseExcludes(val: string | undefined): string[] | undefined {
  return parseIncludes(val);
}

const program = new Command();
program
  .name("sniffr")
  .description("Machine security analysis — sniffs leaked keys, weak perms, git exposure, host posture")
  .version("0.2.0")
  .option("--db <path>", "SQLite database path")
  .option("--format <fmt>", "text | json | sarif | md", "text")
  .option("--out <path>", "write output to file")
  .option("--fail-on <sev>", "exit 1 if findings at/above severity", "high")
  .option("--quiet", "suppress progress (json goes to stdout, progress to stderr)");

function globalOpts(cmd: Command) {
  return cmd.optsWithGlobals() as {
    db?: string;
    format: OutputFormat;
    out?: string;
    failOn: Severity;
    quiet?: boolean;
  };
}

program
  .command("audit")
  .description("Run all enabled probes, score posture, render dashboard")
  .argument("[root]", "directory to scan", process.cwd())
  .option("--include <dirs>", "comma-separated extra roots")
  .option("--exclude <globs>", "comma-separated exclude patterns")
  .option("--scope <profile>", "project | repo | workspace | dev")
  .option("--max-files <n>", "cap files walked", parseInt)
  .option("--dry-run", "show resolved scope without scanning")
  .option("--no-render", "skip HTML dashboard")
  .action(async (root, opts, cmd) => {
    const g = globalOpts(cmd);
    const scope = resolveScope({
      root,
      includes: parseIncludes(opts.include),
      excludes: parseExcludes(opts.exclude),
      profile: opts.scope,
    });
    if (!scope.roots.length) {
      console.error(pc.red("no valid scan roots"));
      process.exitCode = 3;
      return;
    }
    if (opts.dryRun) {
      const body =
        g.format === "json"
          ? JSON.stringify({ dryRun: true, scope }, null, 2)
          : `Would scan:\n${scope.roots.map((r) => "  " + r).join("\n")}`;
      emitOutput(body, g.format, g.out);
      return;
    }
    await withDb(g, async (db) => {
      const enabled = getConfig(db, "enabled.probes") || "*";
      const probes = resolveProbes(undefined, enabled);
      if (g.format === "text" && !g.quiet)
        console.error(pc.bold(`sniffr audit`) + pc.dim(` · ${probes.length} probes · ${scope.roots.join(", ")}`));
      const respectGi = getConfig(db, "scope.respectGitignore") !== "false";
      const r = await runScan(db, {
        root,
        scope,
        probes,
        quiet: g.quiet || g.format !== "text",
        maxFiles: opts.maxFiles,
        respectGitignore: respectGi,
      });
      const report = buildReport(db, r.scanId, { filesScanned: r.filesScanned, dbPath: g.db || defaultDbPath() });
      const files = renderArtifacts(db, r.scanId, { renderHtml: g.format === "text" && !opts.noRender });
      if (g.format === "json") emitOutput(JSON.stringify(report, null, 2), g.format, g.out);
      else if (g.format === "sarif") emitOutput(reportToSarif(report), g.format, g.out);
      else if (g.format === "md") emitOutput(reportToMd(report), g.format, g.out);
      else {
        summaryText(db, r.scanId, r.score, r.counts);
        for (const f of files) console.error(`  ${pc.cyan("rendered")} ${f}`);
      }
      process.exitCode = exitForFindings(r.counts, g.failOn);
    });
  });

program
  .command("scan")
  .description("Run a subset of probes")
  .argument("[probes...]", "probe ids")
  .option("--root <dir>", "directory to scan", process.cwd())
  .option("--include <dirs>", "comma-separated extra roots")
  .option("--exclude <globs>", "comma-separated exclude patterns")
  .option("--scope <profile>", "project | repo | workspace | dev")
  .option("--max-files <n>", "cap files walked", parseInt)
  .option("--no-render", "skip HTML dashboard")
  .action(async (probeIds: string[], opts, cmd) => {
    const g = globalOpts(cmd);
    const scope = resolveScope({
      root: opts.root,
      includes: parseIncludes(opts.include),
      excludes: parseExcludes(opts.exclude),
      profile: opts.scope,
    });
    await withDb(g, async (db) => {
      const probes = resolveProbes(probeIds.join(" "), getConfig(db, "enabled.probes") || "*");
      if (!probes.length) {
        console.error(pc.red("no matching probes. Try: sniffr probes"));
        process.exitCode = 3;
        return;
      }
      const r = await runScan(db, {
        root: opts.root,
        scope,
        probes,
        quiet: g.quiet || g.format !== "text",
        maxFiles: opts.maxFiles,
      });
      const report = buildReport(db, r.scanId, { filesScanned: r.filesScanned, dbPath: g.db || defaultDbPath() });
      renderArtifacts(db, r.scanId, { renderHtml: g.format === "text" && !opts.noRender });
      if (g.format === "json") emitOutput(JSON.stringify(report, null, 2), g.format, g.out);
      else if (g.format === "sarif") emitOutput(reportToSarif(report), g.format, g.out);
      else if (g.format === "md") emitOutput(reportToMd(report), g.format, g.out);
      else summaryText(db, r.scanId, r.score, r.counts);
      process.exitCode = exitForFindings(r.counts, g.failOn);
    });
  });

program
  .command("scope")
  .description("Scope helpers")
  .command("suggest")
  .description("Suggest directories to scan (no scan performed)")
  .argument("[root]", "starting directory", process.cwd())
  .action((root, _opts, cmd) => {
    const g = globalOpts(cmd.parent!.parent!);
    const result = suggestScopes(root);
    if (g.format === "json") emitOutput(JSON.stringify(result, null, 2), g.format, g.out);
    else {
      console.log(pc.bold("Suggested scan targets:"));
      for (const s of result.suggested)
        console.log(`  ${pc.green(String(s.score).padStart(3))}  ${s.path}  ${pc.dim("(" + s.reason + ")")}`);
    }
  });

program
  .command("probes")
  .description("List available probes")
  .action((_opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      const enabled = getConfig(db, "enabled.probes") || "*";
      const set = enabled === "*" ? null : new Set(enabled.split(/[\s,]+/));
      const lines = ALL_PROBES.map((p) => {
        const on = !set || set.has(p.id);
        return {
          id: p.id,
          category: p.category,
          description: p.description,
          enabled: on,
        };
      });
      if (g.format === "json") emitOutput(JSON.stringify({ probes: lines }, null, 2), g.format, g.out);
      else {
        for (const p of lines) {
          console.log(
            `  ${p.enabled ? pc.green("\u25cf") : pc.dim("\u25cb")} ${pc.bold(p.id.padEnd(16))} ${pc.dim(p.category.padEnd(12))} ${p.description}`
          );
        }
      }
    });
  });

program
  .command("score")
  .description("Show latest posture score")
  .action((_opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) {
        const msg = "no scans yet. Run: sniffr audit";
        if (g.format === "json") emitOutput(JSON.stringify({ error: msg }, null, 2), g.format, g.out);
        else console.log(pc.dim(msg));
        return;
      }
      const report = buildReport(db, id, { dbPath: g.db || defaultDbPath() });
      if (g.format === "json")
        emitOutput(JSON.stringify({ posture: report.posture, categories: report.categories }, null, 2), g.format, g.out);
      else {
        summaryText(db, id, report.posture.score, report.posture.counts);
        console.error("");
        for (const c of report.categories)
          console.error(`  ${c.name.padEnd(16)} ${String(c.score).padStart(3)}/100 ${pc.dim("(" + c.count + ")")}`);
      }
    });
  });

program
  .command("findings")
  .description("Query findings from the latest scan")
  .option("--severity <sev>", "filter by severity")
  .option("--probe <id>", "filter by probe")
  .option("--status <status>", "filter by status")
  .action((opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) return console.log(pc.dim("no scans yet"));
      let rows = findingsForScan(db, id);
      if (opts.severity) rows = rows.filter((r) => r.severity === opts.severity);
      if (opts.probe) rows = rows.filter((r) => r.probe_id === opts.probe);
      if (opts.status) rows = rows.filter((r) => r.status === opts.status);
      if (g.format === "json")
        emitOutput(JSON.stringify({ findings: rows }, null, 2), g.format, g.out);
      else {
        if (!rows.length) return console.log(pc.green("no matching findings"));
        for (const r of rows) {
          console.log(`  ${SEV_COLOR[r.severity](r.severity.padEnd(8))} ${pc.bold(r.title)}`);
          console.log(`    ${pc.dim(r.resource + (r.line ? ":" + r.line : ""))}  ${pc.red(r.evidence_masked)}`);
        }
        console.log(pc.dim(`\n  ${rows.length} findings`));
      }
    });
  });

program
  .command("config")
  .description("Get/set config (stored in SQLite)")
  .argument("<action>", "get | set | list")
  .argument("[key]")
  .argument("[value]")
  .action((action, key, value, _opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      if (action === "list") {
        const cfg = allConfig(db);
        if (g.format === "json") emitOutput(JSON.stringify(cfg, null, 2), g.format, g.out);
        else for (const [k, v] of Object.entries(cfg)) console.log(`  ${k.padEnd(24)} ${pc.cyan(v)}`);
      } else if (action === "get") {
        const v = getConfig(db, key);
        if (g.format === "json") emitOutput(JSON.stringify({ [key]: v ?? null }, null, 2), g.format, g.out);
        else console.log(v ?? pc.dim("(unset)"));
      } else if (action === "set") {
        setConfig(db, key, value);
        if (g.format === "json") emitOutput(JSON.stringify({ [key]: value }, null, 2), g.format, g.out);
        else console.log(`  ${key} = ${pc.cyan(value)}`);
      } else {
        console.error(pc.red("action must be get | set | list"));
        process.exitCode = 3;
      }
    });
  });

program
  .command("ignore")
  .description("Manage baseline allowlist (by fingerprint)")
  .argument("<action>", "add | list | rm")
  .argument("[fingerprint]")
  .option("--reason <text>", "why ignored", "baseline")
  .action((action, fp, opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      if (action === "list") {
        const rows = db.prepare("SELECT * FROM ignores").all() as any[];
        if (g.format === "json") emitOutput(JSON.stringify({ ignores: rows }, null, 2), g.format, g.out);
        else for (const r of rows) console.log(`  ${r.fingerprint}  ${pc.dim(r.reason)}`);
      } else if (action === "add") {
        db.prepare("INSERT OR REPLACE INTO ignores(fingerprint,reason,added_at) VALUES(?,?,?)").run(fp, opts.reason, new Date().toISOString());
        db.prepare("UPDATE findings SET status='ignored' WHERE fingerprint=?").run(fp);
        if (g.format === "json") emitOutput(JSON.stringify({ added: fp }, null, 2), g.format, g.out);
        else console.log(pc.green(`  ignored ${fp}`));
      } else if (action === "rm") {
        db.prepare("DELETE FROM ignores WHERE fingerprint=?").run(fp);
        if (g.format === "json") emitOutput(JSON.stringify({ removed: fp }, null, 2), g.format, g.out);
        else console.log(pc.green(`  un-ignored ${fp}`));
      }
    });
  });

program
  .command("export")
  .description("Export latest scan on demand")
  .requiredOption("--format <fmt>", "json | json-report | sarif | md")
  .option("--out <path>", "write to file instead of stdout")
  .action((opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) {
        console.error(pc.red("no scans yet"));
        process.exitCode = 2;
        return;
      }
      const report = buildReport(db, id, { dbPath: g.db || defaultDbPath() });
      let body: string;
      if (opts.format === "json") body = JSON.stringify(findingsForScan(db, id), null, 2);
      else if (opts.format === "json-report") body = JSON.stringify(report, null, 2);
      else if (opts.format === "md") body = reportToMd(report);
      else if (opts.format === "sarif") body = reportToSarif(report);
      else {
        console.error(pc.red("format must be json | json-report | sarif | md"));
        process.exitCode = 3;
        return;
      }
      emitOutput(body, g.format === "text" ? "text" : g.format, opts.out || g.out);
    });
  });

program
  .command("remediate")
  .description("Fix findings (chmod). Dry-run unless --apply")
  .option("--apply", "actually perform fixes")
  .action((opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) {
        console.error(pc.red("no scans yet"));
        process.exitCode = 2;
        return;
      }
      const report = buildReport(db, id);
      const scan = db.prepare("SELECT root FROM scans WHERE id=?").get(id) as { root: string };
      let acted = 0;
      for (const a of report.actions) {
        if (a.type === "chmod" && a.command) {
          console.log(`  ${opts.apply ? pc.green("chmod 600") : pc.yellow("would chmod 600")} ${a.target}`);
          if (opts.apply) {
            try {
              chmodSync(join(scan.root, a.target), 0o600);
              acted++;
            } catch (e: any) {
              console.error(pc.red("    " + e.message));
            }
          }
        } else {
          console.log(`  ${pc.yellow(a.type)} ${a.target}`);
        }
      }
      console.log(pc.dim(`\n  ${opts.apply ? acted + " fixes applied" : "dry-run — pass --apply to execute"}`));
    });
  });

program.parseAsync(process.argv);
