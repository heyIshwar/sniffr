#!/usr/bin/env node
import { Command } from "commander";
import pc from "picocolors";
import { homedir } from "node:os";
import { join, relative } from "node:path";
import { chmodSync, appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import {
  openDb, defaultDbPath, getConfig, setConfig, allConfig, latestScanId,
  findingsForScan, type DB,
} from "./db.js";
import { ALL_PROBES } from "./registry.js";
import { runScan, resolveProbes } from "./scheduler.js";
import { renderHtml } from "./render/html.js";
import { grade } from "./scorer.js";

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

function render(db: DB, scanId: number) {
  const out: string[] = [];
  if (getConfig(db, "render.html") !== "false") {
    const p = getConfig(db, "render.html.path") || join(homedir(), ".sniffr", "release.html");
    renderHtml(db, scanId, p);
    out.push(p);
  }
  if (getConfig(db, "render.md") === "true") {
    const p = getConfig(db, "render.md.path") || join(homedir(), ".sniffr", "report.md");
    writeFileSync(p, renderMd(db, scanId));
    try { chmodSync(p, 0o600); } catch {}
    out.push(p);
  }
  return out;
}

function summary(db: DB, scanId: number, score: number, counts: Record<string, number>) {
  const g = grade(score);
  const col = score >= 75 ? pc.green : score >= 50 ? pc.yellow : pc.red;
  console.log("");
  console.log(`  ${pc.bold("Posture")}  ${col(pc.bold(String(score) + "/100"))}  ${col(g)}`);
  const parts = ["critical", "high", "medium", "low"]
    .filter((s) => counts[s])
    .map((s) => SEV_COLOR[s](`${counts[s]} ${s}`));
  console.log(`  ${pc.bold("Findings")} ${parts.join(pc.dim(" · ")) || pc.green("none")}`);
}

const program = new Command();
program
  .name("sniffr")
  .description("Machine security analysis system — sniffs leaked keys, weak perms, git exposure and host posture")
  .version("0.1.0")
  .option("--db <path>", "SQLite database path");

program
  .command("audit")
  .description("Run all enabled probes, score posture, render dashboard")
  .argument("[root]", "directory to scan", process.cwd())
  .option("--quiet", "less output")
  .action(async (root, opts, cmd) => {
    const g = cmd.optsWithGlobals();
    await withDb(g, async (db) => {
      const enabled = getConfig(db, "enabled.probes") || "*";
      const probes = resolveProbes(undefined, enabled);
      console.log(pc.bold(`sniffr audit`) + pc.dim(` · ${probes.length} probes · ${root}`));
      const r = await runScan(db, { root, probes, quiet: opts.quiet });
      const files = render(db, r.scanId);
      summary(db, r.scanId, r.score, r.counts);
      for (const f of files) console.log(`  ${pc.cyan("rendered")} ${f}`);
    });
  });

program
  .command("scan")
  .description("Run a subset of probes, e.g. sniffr scan secrets perms")
  .argument("[probes...]", "probe ids")
  .option("--root <dir>", "directory to scan", process.cwd())
  .option("--quiet", "less output")
  .action(async (probeIds: string[], opts, cmd) => {
    const g = cmd.optsWithGlobals();
    await withDb(g, async (db) => {
      const probes = resolveProbes(probeIds.join(" "), getConfig(db, "enabled.probes") || "*");
      if (!probes.length) {
        console.error(pc.red("no matching probes. Try: sniffr probes"));
        process.exitCode = 1;
        return;
      }
      console.log(pc.bold("sniffr scan") + pc.dim(` · ${probes.map((p) => p.id).join(", ")}`));
      const r = await runScan(db, { root: opts.root, probes, quiet: opts.quiet });
      const files = render(db, r.scanId);
      summary(db, r.scanId, r.score, r.counts);
      for (const f of files) console.log(`  ${pc.cyan("rendered")} ${f}`);
    });
  });

program
  .command("probes")
  .description("List available probes")
  .action((_opts, cmd) => {
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      const enabled = getConfig(db, "enabled.probes") || "*";
      const set = enabled === "*" ? null : new Set(enabled.split(/[\s,]+/));
      for (const p of ALL_PROBES) {
        const on = !set || set.has(p.id);
        console.log(
          `  ${on ? pc.green("\u25cf") : pc.dim("\u25cb")} ${pc.bold(p.id.padEnd(16))} ${pc.dim(p.category.padEnd(12))} ${p.description}`
        );
      }
    });
  });

program
  .command("score")
  .description("Show latest posture score")
  .action((_opts, cmd) => {
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) return console.log(pc.dim("no scans yet. Run: sniffr audit"));
      const s = db.prepare("SELECT * FROM scans WHERE id=?").get(id) as any;
      summary(db, id, s.posture_score, { critical: s.crit, high: s.high, medium: s.med, low: s.low });
      const cats = db.prepare("SELECT category,score,count FROM posture WHERE scan_id=? ORDER BY score").all(id) as any[];
      console.log("");
      for (const c of cats)
        console.log(`  ${c.category.padEnd(16)} ${String(c.score).padStart(3)}/100 ${pc.dim("(" + c.count + ")")}`);
    });
  });

program
  .command("findings")
  .description("Query findings from the latest scan")
  .option("--severity <sev>", "filter by severity")
  .option("--probe <id>", "filter by probe")
  .option("--status <status>", "filter by status")
  .action((opts, cmd) => {
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) return console.log(pc.dim("no scans yet"));
      let rows = findingsForScan(db, id);
      if (opts.severity) rows = rows.filter((r) => r.severity === opts.severity);
      if (opts.probe) rows = rows.filter((r) => r.probe_id === opts.probe);
      if (opts.status) rows = rows.filter((r) => r.status === opts.status);
      if (!rows.length) return console.log(pc.green("no matching findings"));
      for (const r of rows) {
        console.log(
          `  ${SEV_COLOR[r.severity](r.severity.padEnd(8))} ${pc.bold(r.title)}`
        );
        console.log(
          `    ${pc.dim(r.resource + (r.line ? ":" + r.line : ""))}  ${pc.red(r.evidence_masked)}`
        );
      }
      console.log(pc.dim(`\n  ${rows.length} findings`));
    });
  });

program
  .command("config")
  .description("Get/set config (stored in SQLite)")
  .argument("<action>", "get | set | list")
  .argument("[key]")
  .argument("[value]")
  .action((action, key, value, _opts, cmd) => {
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      if (action === "list") {
        for (const [k, v] of Object.entries(allConfig(db))) console.log(`  ${k.padEnd(20)} ${pc.cyan(v)}`);
      } else if (action === "get") {
        console.log(getConfig(db, key) ?? pc.dim("(unset)"));
      } else if (action === "set") {
        setConfig(db, key, value);
        console.log(`  ${key} = ${pc.cyan(value)}`);
      } else {
        console.error(pc.red("action must be get | set | list"));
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
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      if (action === "list") {
        const rows = db.prepare("SELECT * FROM ignores").all() as any[];
        for (const r of rows) console.log(`  ${r.fingerprint}  ${pc.dim(r.reason)}`);
      } else if (action === "add") {
        db.prepare("INSERT OR REPLACE INTO ignores(fingerprint,reason,added_at) VALUES(?,?,?)").run(fp, opts.reason, new Date().toISOString());
        db.prepare("UPDATE findings SET status='ignored' WHERE fingerprint=?").run(fp);
        console.log(pc.green(`  ignored ${fp}`));
      } else if (action === "rm") {
        db.prepare("DELETE FROM ignores WHERE fingerprint=?").run(fp);
        console.log(pc.green(`  un-ignored ${fp}`));
      }
    });
  });

program
  .command("export")
  .description("Export latest findings on demand")
  .requiredOption("--format <fmt>", "sarif | json | md")
  .option("--out <path>", "write to file instead of stdout")
  .action((opts, cmd) => {
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) return console.error(pc.red("no scans yet"));
      let body: string;
      if (opts.format === "json") body = JSON.stringify(findingsForScan(db, id), null, 2);
      else if (opts.format === "md") body = renderMd(db, id);
      else if (opts.format === "sarif") body = renderSarif(db, id);
      else return console.error(pc.red("format must be sarif | json | md"));
      if (opts.out) { writeFileSync(opts.out, body); console.log(pc.green(`  wrote ${opts.out}`)); }
      else console.log(body);
    });
  });

program
  .command("remediate")
  .description("Fix findings (chmod, .gitignore). Dry-run unless --apply")
  .option("--apply", "actually perform fixes")
  .action((opts, cmd) => {
    const g = cmd.optsWithGlobals();
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) return console.error(pc.red("no scans yet"));
      const scan = db.prepare("SELECT root FROM scans WHERE id=?").get(id) as { root: string };
      const rows = findingsForScan(db, id);
      let acted = 0;
      for (const r of rows) {
        const abs = join(scan.root, r.resource);
        if (r.probe_id === "perms" && existsSync(abs)) {
          console.log(`  ${opts.apply ? pc.green("chmod 600") : pc.yellow("would chmod 600")} ${r.resource}`);
          if (opts.apply) { try { chmodSync(abs, 0o600); acted++; } catch (e: any) { console.error(pc.red("    " + e.message)); } }
        } else if (r.probe_id === "git-expose") {
          console.log(`  ${pc.yellow("manual")} rotate + git rm --cached + history purge: ${r.resource}`);
        } else if (r.probe_id === "secrets") {
          console.log(`  ${pc.yellow("rotate")} ${r.evidence_masked} in ${r.resource}`);
        }
      }
      console.log(pc.dim(`\n  ${opts.apply ? acted + " fixes applied" : "dry-run — pass --apply to execute"}`));
    });
  });

function renderMd(db: DB, scanId: number): string {
  const s = db.prepare("SELECT * FROM scans WHERE id=?").get(scanId) as any;
  const rows = findingsForScan(db, scanId);
  let md = `# sniffr report\n\n**Posture:** ${s.posture_score}/100 (${grade(s.posture_score)})  \n`;
  md += `**Host:** ${s.host} (${s.os})  \n**Scope:** \`${s.root}\`  \n**Findings:** ${rows.length}\n\n`;
  md += `| Sev | Title | Resource | Evidence |\n|---|---|---|---|\n`;
  for (const r of rows)
    md += `| ${r.severity} | ${r.title} | \`${r.resource}${r.line ? ":" + r.line : ""}\` | \`${r.evidence_masked}\` |\n`;
  return md;
}

function renderSarif(db: DB, scanId: number): string {
  const rows = findingsForScan(db, scanId);
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "sniffr", version: "0.1.0", rules: [] } },
      results: rows.map((r) => ({
        ruleId: r.probe_id,
        level: r.severity === "critical" || r.severity === "high" ? "error" : r.severity === "medium" ? "warning" : "note",
        message: { text: `${r.title} — ${r.evidence_masked}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: r.resource }, region: { startLine: r.line || 1 } } }],
      })),
    }],
  }, null, 2);
}

program.parseAsync(process.argv);
