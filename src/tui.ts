/**
 * Zero-dep ANSI triage TUI. keypress via readline raw mode.
 */
import * as readline from "node:readline";
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import pc from "picocolors";
import type { DB, FindingRow } from "./db.js";
import {
  findingsForScan,
  latestScanId,
  setFindingStatus,
  loadIgnored,
} from "./db.js";
import { writeBaseline } from "./baseline.js";
import { grade } from "./scorer.js";
import { reportToMd, buildReport } from "./render/json.js";

const SEV_COLOR: Record<string, (s: string) => string> = {
  critical: pc.red,
  high: (s) => pc.yellow(s),
  medium: pc.magenta,
  low: pc.blue,
  info: pc.dim,
};

function clear() {
  process.stdout.write("\x1b[2J\x1b[H");
}

function bar(score: number, width = 10): string {
  const filled = Math.round((score / 100) * width);
  return "▓".repeat(filled) + "░".repeat(width - filled);
}

export interface TuiOptions {
  db: DB;
  scanId?: number;
  root?: string;
  onVerify?: (row: FindingRow) => Promise<void>;
  onVerifyAll?: (rows: FindingRow[]) => Promise<void>;
}

type Mode = "list" | "ignore" | "filter";

export async function runTui(opts: TuiOptions): Promise<void> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    console.error("sniffr tui needs a TTY. Use: sniffr findings --format json");
    process.exitCode = 3;
    return;
  }

  const scanId = opts.scanId ?? latestScanId(opts.db);
  if (!scanId) {
    console.error("no scans yet. Run: sniffr audit");
    process.exitCode = 2;
    return;
  }

  let rows = findingsForScan(opts.db, scanId).filter((r) => r.status !== "ignored");
  let cursor = 0;
  let filter = "";
  let mode: Mode = "list";
  let buf = "";
  let statusMsg = "";

  const scan = opts.db.prepare("SELECT * FROM scans WHERE id=?").get(scanId) as any;
  const root = opts.root || scan?.root || process.cwd();

  function filtered(): FindingRow[] {
    if (!filter) return rows;
    const q = filter.toLowerCase();
    return rows.filter(
      (r) =>
        r.title.toLowerCase().includes(q) ||
        r.resource.toLowerCase().includes(q) ||
        r.severity.includes(q)
    );
  }

  function render() {
    clear();
    const list = filtered();
    if (cursor >= list.length) cursor = Math.max(0, list.length - 1);
    const score = scan?.posture_score ?? 0;
    const verified = rows.filter((r) => r.verified === "verified").length;
    process.stdout.write(
      pc.bold(" sniffr tui") +
        pc.dim(` ─ scan #${scanId} · score ${score} `) +
        bar(score) +
        pc.dim(` · ${rows.length} findings · ${verified} verified`) +
        (filter ? pc.cyan(` · /${filter}`) : "") +
        "\n"
    );
    if (statusMsg) process.stdout.write(pc.dim(` ${statusMsg}\n`));

    const cols = process.stdout.columns || 100;
    const leftW = Math.min(52, Math.floor(cols * 0.55));
    const sel = list[cursor];

    process.stdout.write(
      pc.dim(" ┌ findings " + "─".repeat(Math.max(0, leftW - 12)) + "┬ detail " + "─".repeat(20) + "┐\n")
    );

    const viewStart = Math.max(0, cursor - 8);
    const view = list.slice(viewStart, viewStart + 16);
    for (let i = 0; i < 16; i++) {
      const r = view[i];
      let left: string;
      if (!r) {
        left = " ".repeat(leftW);
      } else {
        const idx = viewStart + i;
        const marker = idx === cursor ? "▶" : r.verified === "verified" ? "●" : "○";
        const conf =
          r.confidence != null ? pc.dim(` ${(r.confidence * 100).toFixed(0)}%`) : "";
        const line = `${marker} ${(SEV_COLOR[r.severity] || pc.white)(r.severity.padEnd(4))} ${r.resource}${r.line ? ":" + r.line : ""}`;
        left = (line + conf).slice(0, leftW).padEnd(leftW);
      }

      const detailLines = sel
        ? [
            `rule    ${sel.title}`,
            `sev     ${sel.severity}  conf ${sel.confidence ?? "—"}`,
            `verify  ${sel.verified || "—"}`,
            `evid    ${sel.evidence_masked}`,
            `status  ${sel.status}`,
            `fix     ${(sel.remediation || "").slice(0, 42)}`,
            `fp      ${sel.fingerprint}`,
          ]
        : [];
      const right = (detailLines[i] || "").padEnd(Math.max(0, cols - leftW - 6)).slice(0, cols - leftW - 6);
      process.stdout.write(` │${left}│ ${right}│\n`);
    }
    process.stdout.write(
      pc.dim(" └" + "─".repeat(leftW) + "┴" + "─".repeat(Math.max(20, cols - leftW - 4)) + "┘\n")
    );

    if (mode === "ignore") {
      process.stdout.write(pc.yellow(` ignore reason: ${buf}_`));
    } else if (mode === "filter") {
      process.stdout.write(pc.cyan(` filter: ${buf}_  (enter apply, esc cancel, ! clear)`));
    } else {
      process.stdout.write(
        pc.dim(
          " ↑↓ move · i ignore · r rotated · v verify · V all · o open · / filter · e export · b baseline · q quit\n"
        )
      );
    }
  }

  function ignoreSelected(reason: string) {
    const list = filtered();
    const r = list[cursor];
    if (!r) return;
    opts.db
      .prepare("INSERT OR REPLACE INTO ignores(fingerprint,reason,added_at) VALUES(?,?,?)")
      .run(r.fingerprint, reason || "tui", new Date().toISOString());
    setFindingStatus(opts.db, r.fingerprint, "ignored");
    rows = rows.filter((x) => x.fingerprint !== r.fingerprint);
    statusMsg = `ignored ${r.fingerprint}`;
  }

  readline.emitKeypressEvents(process.stdin);
  process.stdin.setRawMode(true);

  render();

  await new Promise<void>((resolve) => {
    const onKey = async (_: string, key: readline.Key) => {
      if (!key) return;

      if (mode === "ignore" || mode === "filter") {
        if (key.name === "return") {
          if (mode === "ignore") ignoreSelected(buf);
          else filter = buf === "!" ? "" : buf;
          buf = "";
          mode = "list";
          render();
          return;
        }
        if (key.name === "escape") {
          mode = "list";
          buf = "";
          render();
          return;
        }
        if (key.name === "backspace") {
          buf = buf.slice(0, -1);
          render();
          return;
        }
        if (key.sequence && key.sequence.length === 1 && !key.ctrl) {
          buf += key.sequence;
          render();
        }
        return;
      }

      if ((key.ctrl && key.name === "c") || key.name === "q") {
        cleanup();
        resolve();
        return;
      }
      if (key.name === "up" || key.name === "k") {
        cursor = Math.max(0, cursor - 1);
        render();
        return;
      }
      if (key.name === "down" || key.name === "j") {
        cursor = Math.min(filtered().length - 1, cursor + 1);
        render();
        return;
      }
      if (key.name === "i") {
        mode = "ignore";
        buf = "";
        render();
        return;
      }
      if (key.sequence === "/") {
        mode = "filter";
        buf = filter;
        render();
        return;
      }
      if (key.name === "r") {
        const row = filtered()[cursor];
        if (row) {
          setFindingStatus(opts.db, row.fingerprint, "rotated");
          row.status = "rotated";
          statusMsg = `marked rotated ${row.fingerprint}`;
          render();
        }
        return;
      }
      if (key.sequence === "v" && opts.onVerify) {
        const row = filtered()[cursor];
        if (row) {
          statusMsg = "verifying…";
          render();
          await opts.onVerify(row);
          rows = findingsForScan(opts.db, scanId).filter((r) => r.status !== "ignored");
          statusMsg = "verify done";
          render();
        }
        return;
      }
      if (key.sequence === "V" && opts.onVerifyAll) {
        statusMsg = "verifying all…";
        render();
        await opts.onVerifyAll(rows);
        rows = findingsForScan(opts.db, scanId).filter((r) => r.status !== "ignored");
        statusMsg = "verify all done";
        render();
        return;
      }
      if (key.name === "o") {
        const row = filtered()[cursor];
        if (row) {
          const editor = process.env.EDITOR || "code";
          const abs = row.resource.startsWith("/") ? row.resource : join(root, row.resource);
          spawn(editor, [abs], { stdio: "ignore", detached: true }).unref();
          statusMsg = `opened ${row.resource}`;
          render();
        }
        return;
      }
      if (key.name === "e") {
        const report = buildReport(opts.db, scanId);
        const out = `/tmp/sniffr-export-${scanId}.md`;
        writeFileSync(out, reportToMd(report));
        statusMsg = `exported ${out}`;
        render();
        return;
      }
      if (key.name === "b") {
        const fps = rows.map((r) => ({
          fingerprint: r.fingerprint,
          reason: "baseline from tui",
        }));
        for (const fp of loadIgnored(opts.db)) {
          if (!fps.some((x) => x.fingerprint === fp))
            fps.push({ fingerprint: fp, reason: "ignored" });
        }
        statusMsg = `wrote ${writeBaseline(root, fps)}`;
        render();
        return;
      }
    };

    function cleanup() {
      process.stdin.setRawMode(false);
      process.stdin.removeListener("keypress", onKey as any);
      clear();
      process.stdout.write(
        pc.dim(`left tui · scan #${scanId} · ${grade(scan?.posture_score ?? 0)}\n`)
      );
    }

    process.stdin.on("keypress", onKey as any);
  });
}
