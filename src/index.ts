#!/usr/bin/env node
import { Command } from "commander";
import pc from "picocolors";
import { join } from "node:path";
import { chmodSync } from "node:fs";
import {
  defaultDbPath, getConfig, setConfig, allConfig, latestScanId, findingsForScan,
} from "./db.js";
import { ALL_PROBES } from "./registry.js";
import { runScan, resolveProbes } from "./scheduler.js";
import {
  buildReport, reportToMd, reportToSarif,
} from "./render/json.js";
import { resolveScope, suggestScopes } from "./scope.js";
import { loadFileConfig } from "./config.js";
import { scanStaged, installHook } from "./protect.js";
import { writeBaseline } from "./baseline.js";
import { runTui } from "./tui.js";
import { startMcpServer } from "./mcp.js";
import {
  verifyFindings, resolveSecretFromFinding,
} from "./verify.js";
import {
  withDb, emitOutput, renderArtifacts, summaryText, exitForFindings,
  parseList, globalOpts, SEV_COLOR, type OutputFormat,
} from "./cli.js";

const fileCfg = loadFileConfig();

const program = new Command();
program
  .name("sniffr")
  .description("Machine security analysis — secrets, perms, git exposure, agent configs, host posture")
  .version("1.0.0")
  .option("--db <path>", "SQLite database path")
  .option("--format <fmt>", "text | json | sarif | md", fileCfg.format || "text")
  .option("--out <path>", "write output to file")
  .option("--fail-on <sev>", "exit 1 if findings at/above severity (or 'verified')", fileCfg.failOn || "high")
  .option("--quiet", "suppress progress");

program
  .command("audit")
  .description("Run all enabled probes, score posture")
  .argument("[root]", "directory to scan", process.cwd())
  .option("--include <dirs>", "comma-separated extra roots")
  .option("--exclude <globs>", "comma-separated exclude patterns")
  .option("--scope <profile>", "project | repo | workspace | dev", fileCfg.scope)
  .option("--max-files <n>", "cap files walked", (v) => parseInt(v, 10))
  .option("--dry-run", "show resolved scope without scanning")
  .option("--verify", "opt-in live secret verification", fileCfg.verify || false)
  .option("--verify-timeout <ms>", "verify timeout ms", (v) => parseInt(v, 10), 5000)
  .option("--html", "write HTML dashboard")
  .option("--no-render", "skip HTML dashboard")
  .action(async (root, opts, cmd) => {
    const g = globalOpts(cmd);
    const scope = resolveScope({
      root,
      includes: parseList(opts.include) || fileCfg.include,
      excludes: parseList(opts.exclude) || fileCfg.exclude,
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
          : `Would scan:\n${scope.roots.map((r: string) => "  " + r).join("\n")}`;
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
        maxFiles: opts.maxFiles ?? fileCfg.maxFiles,
        respectGitignore: respectGi,
        verify: !!opts.verify,
        verifyTimeoutMs: opts.verifyTimeout,
      });
      const report = buildReport(db, r.scanId, { filesScanned: r.filesScanned, dbPath: g.db || defaultDbPath() });
      const files = renderArtifacts(db, r.scanId, {
        renderHtml: opts.html === true ? true : g.format === "text" && !opts.noRender && opts.html ? true : false,
      });
      if (g.format === "json") emitOutput(JSON.stringify(report, null, 2), g.format, g.out);
      else if (g.format === "sarif") emitOutput(reportToSarif(report), g.format, g.out);
      else if (g.format === "md") emitOutput(reportToMd(report), g.format, g.out);
      else {
        summaryText(db, r.scanId, r.score, r.counts);
        for (const f of files) console.error(`  ${pc.cyan("rendered")} ${f}`);
      }
      if (g.failOn === "verified") {
        process.exitCode = r.findings.some((f) => f.verification?.state === "verified") ? 1 : 0;
      } else {
        process.exitCode = exitForFindings(r.counts, g.failOn);
      }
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
  .option("--max-files <n>", "cap files walked", (v) => parseInt(v, 10))
  .option("--verify", "opt-in live verification")
  .option("--html", "write HTML dashboard")
  .option("--no-render", "skip HTML")
  .action(async (probeIds: string[], opts, cmd) => {
    const g = globalOpts(cmd);
    const scope = resolveScope({
      root: opts.root,
      includes: parseList(opts.include),
      excludes: parseList(opts.exclude),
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
        verify: !!opts.verify,
      });
      const report = buildReport(db, r.scanId, { filesScanned: r.filesScanned, dbPath: g.db || defaultDbPath() });
      renderArtifacts(db, r.scanId, { renderHtml: !!opts.html });
      if (g.format === "json") emitOutput(JSON.stringify(report, null, 2), g.format, g.out);
      else if (g.format === "sarif") emitOutput(reportToSarif(report), g.format, g.out);
      else if (g.format === "md") emitOutput(reportToMd(report), g.format, g.out);
      else summaryText(db, r.scanId, r.score, r.counts);
      process.exitCode = exitForFindings(r.counts, g.failOn);
    });
  });

program
  .command("protect")
  .description("Edge scan — staged files only (pre-commit)")
  .option("--staged", "scan git staged files", true)
  .action((opts, cmd) => {
    const g = globalOpts(cmd);
    const findings = scanStaged(process.cwd());
    if (g.format === "json") {
      emitOutput(JSON.stringify({ findings }, null, 2), g.format, g.out);
    } else if (!g.quiet) {
      if (!findings.length) console.error(pc.green("  protect: clean"));
      else {
        for (const f of findings) {
          console.error(`  ${SEV_COLOR[f.severity](f.severity.padEnd(8))} ${f.title}`);
          console.error(`    ${pc.dim(f.resource + (f.line ? ":" + f.line : ""))}  ${pc.red(f.evidenceMasked)}`);
        }
      }
    }
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<string, number>;
    for (const f of findings) counts[f.severity]++;
    if (g.failOn === "verified") process.exitCode = 0;
    else process.exitCode = exitForFindings(counts, g.failOn);
  });

program
  .command("init")
  .description("Install pre-commit hook + write baseline + print CI snippet")
  .option("--baseline", "write .sniffr-baseline.json from latest scan", true)
  .action(async (_opts, cmd) => {
    const g = globalOpts(cmd);
    try {
      const hook = installHook(process.cwd());
      console.error(pc.green(`  installed ${hook}`));
    } catch (e: any) {
      console.error(pc.red(`  hook: ${e.message}`));
    }
    await withDb(g, (db) => {
      const id = latestScanId(db);
      if (id) {
        const rows = findingsForScan(db, id);
        const p = writeBaseline(
          process.cwd(),
          rows.map((r) => ({ fingerprint: r.fingerprint, reason: "init baseline" }))
        );
        console.error(pc.green(`  wrote ${p} (${rows.length} fingerprints)`));
      } else {
        console.error(pc.dim("  no scan yet — run sniffr audit first for baseline"));
      }
    });
    console.error(`
${pc.bold("CI snippet:")}
  - run: npx github:heyIshwar/sniffr audit . --format sarif --fail-on high --quiet --out sniffr.sarif
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: sniffr.sarif
`);
  });

program
  .command("tui")
  .description("Interactive findings triage (TTY)")
  .option("--scan <id>", "scan id", (v) => parseInt(v, 10))
  .action(async (opts, cmd) => {
    const g = globalOpts(cmd);
    await withDb(g, async (db) => {
      const scanId = opts.scan ?? latestScanId(db);
      const scan = scanId
        ? (db.prepare("SELECT root FROM scans WHERE id=?").get(scanId) as { root: string } | undefined)
        : undefined;
      const root = scan?.root || process.cwd();
      await runTui({
        db,
        scanId,
        root,
        onVerify: async (row) => {
          const finding = {
            probeId: row.probe_id,
            category: row.category,
            severity: row.severity as any,
            title: row.title,
            resource: row.resource,
            line: row.line ?? undefined,
            evidenceMasked: row.evidence_masked,
            remediation: row.remediation,
            fingerprint: row.fingerprint,
            meta: row.meta ? JSON.parse(row.meta) : undefined,
            verification: row.verified
              ? { state: row.verified as any, checkedAt: row.verified_at ?? undefined }
              : undefined,
          };
          await verifyFindings(db, [finding], {
            force: true,
            resolveSecret: (f) => resolveSecretFromFinding(f, root),
          });
        },
        onVerifyAll: async (rows) => {
          const findings = rows.map((row) => ({
            probeId: row.probe_id,
            category: row.category,
            severity: row.severity as any,
            title: row.title,
            resource: row.resource,
            line: row.line ?? undefined,
            evidenceMasked: row.evidence_masked,
            remediation: row.remediation,
            fingerprint: row.fingerprint,
            meta: row.meta ? JSON.parse(row.meta) : undefined,
          }));
          await verifyFindings(db, findings, {
            force: true,
            resolveSecret: (f) => resolveSecretFromFinding(f, root),
          });
        },
      });
    });
  });

program
  .command("mcp")
  .description("Start MCP stdio server for agents")
  .option("--allow-write", "allow sniffr_ignore_add")
  .action(async (opts, cmd) => {
    const g = globalOpts(cmd);
    await startMcpServer({ dbPath: g.db || defaultDbPath(), allowWrite: !!opts.allowWrite });
  });

const scopeCmd = program.command("scope").description("Scope helpers");
scopeCmd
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
      const lines = ALL_PROBES.map((p) => ({
        id: p.id,
        category: p.category,
        description: p.description,
        enabled: !set || set.has(p.id),
      }));
      if (g.format === "json") emitOutput(JSON.stringify({ probes: lines }, null, 2), g.format, g.out);
      else {
        for (const p of lines) {
          console.log(
            `  ${p.enabled ? pc.green("\u25cf") : pc.dim("\u25cb")} ${pc.bold(p.id.padEnd(16))} ${pc.dim(p.category.padEnd(14))} ${p.description}`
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
  .option("--verified <state>", "filter by verification state")
  .action((opts, cmd) => {
    const g = globalOpts(cmd);
    withDb(g, (db) => {
      const id = latestScanId(db);
      if (!id) return console.log(pc.dim("no scans yet"));
      let rows = findingsForScan(db, id);
      if (opts.severity) rows = rows.filter((r) => r.severity === opts.severity);
      if (opts.probe) rows = rows.filter((r) => r.probe_id === opts.probe);
      if (opts.status) rows = rows.filter((r) => r.status === opts.status);
      if (opts.verified) rows = rows.filter((r) => r.verified === opts.verified);
      if (g.format === "json")
        emitOutput(JSON.stringify({ findings: rows }, null, 2), g.format, g.out);
      else {
        if (!rows.length) return console.log(pc.green("no matching findings"));
        for (const r of rows) {
          const conf = r.confidence != null ? pc.dim(` conf=${r.confidence}`) : "";
          const ver = r.verified ? pc.dim(` [${r.verified}]`) : "";
          console.log(`  ${SEV_COLOR[r.severity](r.severity.padEnd(8))} ${pc.bold(r.title)}${ver}${conf}`);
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
      emitOutput(body, g.format === "text" ? "text" : g.format as OutputFormat, opts.out || g.out);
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
