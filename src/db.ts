import Database from "better-sqlite3";
import { mkdirSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import { homedir } from "node:os";
import type { Finding } from "./types.js";

export type DB = Database.Database;

export function defaultDbPath(): string {
  return process.env.SNIFFR_DB || join(homedir(), ".sniffr", "sniffr.db");
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  host TEXT,
  os TEXT,
  root TEXT,
  flavor TEXT,
  probes_run TEXT,
  scope_json TEXT,
  posture_score INTEGER,
  crit INTEGER DEFAULT 0,
  high INTEGER DEFAULT 0,
  med INTEGER DEFAULT 0,
  low INTEGER DEFAULT 0,
  info INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT NOT NULL,
  first_scan_id INTEGER,
  last_scan_id INTEGER,
  probe_id TEXT,
  category TEXT,
  severity TEXT,
  title TEXT,
  resource TEXT,
  line INTEGER,
  evidence_masked TEXT,
  remediation TEXT,
  verified TEXT,
  status TEXT DEFAULT 'new',
  meta TEXT,
  UNIQUE(fingerprint)
);

CREATE TABLE IF NOT EXISTS posture (
  scan_id INTEGER,
  category TEXT,
  score INTEGER,
  count INTEGER,
  PRIMARY KEY (scan_id, category)
);

CREATE TABLE IF NOT EXISTS config (
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS ignores (
  fingerprint TEXT PRIMARY KEY,
  reason TEXT,
  added_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_findings_last ON findings(last_scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);
`;

const DEFAULT_CONFIG: Record<string, string> = {
  "render.html": "true",
  "render.html.path": join(homedir(), ".sniffr", "release.html"),
  "render.md": "false",
  "render.md.path": join(homedir(), ".sniffr", "report.md"),
  "verify": "false",
  "enabled.probes": "*",
  "scope.respectGitignore": "true",
};

export function openDb(path = defaultDbPath()): DB {
  mkdirSync(dirname(path), { recursive: true });
  const db = new Database(path);
  db.pragma("journal_mode = WAL");
  db.exec(SCHEMA);
  try {
    db.exec("ALTER TABLE scans ADD COLUMN scope_json TEXT");
  } catch {
    /* already migrated */
  }
  const ins = db.prepare("INSERT OR IGNORE INTO config(key,value) VALUES (?,?)");
  for (const [k, v] of Object.entries(DEFAULT_CONFIG)) ins.run(k, v);
  try {
    chmodSync(path, 0o600);
  } catch {
    /* best effort */
  }
  return db;
}

export function getConfig(db: DB, key: string): string | undefined {
  const row = db.prepare("SELECT value FROM config WHERE key=?").get(key) as
    | { value: string }
    | undefined;
  return row?.value;
}

export function setConfig(db: DB, key: string, value: string): void {
  db.prepare(
    "INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
  ).run(key, value);
}

export function allConfig(db: DB): Record<string, string> {
  const rows = db.prepare("SELECT key,value FROM config ORDER BY key").all() as {
    key: string;
    value: string;
  }[];
  return Object.fromEntries(rows.map((r) => [r.key, r.value]));
}

export function loadIgnored(db: DB): Set<string> {
  const rows = db.prepare("SELECT fingerprint FROM ignores").all() as {
    fingerprint: string;
  }[];
  return new Set(rows.map((r) => r.fingerprint));
}

export function startScan(
  db: DB,
  info: {
    host: string;
    os: string;
    root: string;
    flavor: string;
    probes: string[];
    scopeJson?: string;
  }
): number {
  const r = db
    .prepare(
      "INSERT INTO scans(started_at,host,os,root,flavor,probes_run,scope_json) VALUES(?,?,?,?,?,?,?)"
    )
    .run(
      new Date().toISOString(),
      info.host,
      info.os,
      info.root,
      info.flavor,
      info.probes.join(","),
      info.scopeJson ?? null
    );
  return Number(r.lastInsertRowid);
}

const upsertFinding = (db: DB) =>
  db.prepare(`
    INSERT INTO findings
      (fingerprint, first_scan_id, last_scan_id, probe_id, category, severity, title, resource, line, evidence_masked, remediation, meta, status)
    VALUES
      (@fingerprint, @scan, @scan, @probeId, @category, @severity, @title, @resource, @line, @evidenceMasked, @remediation, @meta, 'new')
    ON CONFLICT(fingerprint) DO UPDATE SET
      last_scan_id=@scan,
      severity=@severity,
      title=@title,
      resource=@resource,
      line=@line,
      evidence_masked=@evidenceMasked,
      remediation=@remediation,
      meta=@meta,
      status=CASE WHEN findings.status='ignored' THEN 'ignored' ELSE 'known' END
  `);

export function writeFindings(db: DB, scanId: number, findings: Finding[]): void {
  const stmt = upsertFinding(db);
  const tx = db.transaction((items: Finding[]) => {
    for (const f of items) {
      stmt.run({
        fingerprint: f.fingerprint,
        scan: scanId,
        probeId: f.probeId,
        category: f.category,
        severity: f.severity,
        title: f.title,
        resource: f.resource,
        line: f.line ?? null,
        evidenceMasked: f.evidenceMasked,
        remediation: f.remediation,
        meta: f.meta ? JSON.stringify(f.meta) : null,
      });
    }
  });
  tx(findings);
}

export function finishScan(
  db: DB,
  scanId: number,
  score: number,
  counts: Record<string, number>
): void {
  db.prepare(
    `UPDATE scans SET finished_at=?, posture_score=?, crit=?, high=?, med=?, low=?, info=? WHERE id=?`
  ).run(
    new Date().toISOString(),
    score,
    counts.critical || 0,
    counts.high || 0,
    counts.medium || 0,
    counts.low || 0,
    counts.info || 0,
    scanId
  );
}

export function writePosture(
  db: DB,
  scanId: number,
  perCategory: { category: string; score: number; count: number }[]
): void {
  const stmt = db.prepare(
    "INSERT OR REPLACE INTO posture(scan_id,category,score,count) VALUES(?,?,?,?)"
  );
  const tx = db.transaction(() => {
    for (const c of perCategory) stmt.run(scanId, c.category, c.score, c.count);
  });
  tx();
}

export interface FindingRow {
  id: number;
  fingerprint: string;
  probe_id: string;
  category: string;
  severity: string;
  title: string;
  resource: string;
  line: number | null;
  evidence_masked: string;
  remediation: string;
  verified: string | null;
  status: string;
  last_scan_id: number;
  meta: string | null;
}

export function findingsForScan(db: DB, scanId: number): FindingRow[] {
  return db
    .prepare("SELECT * FROM findings WHERE last_scan_id=? ORDER BY severity")
    .all(scanId) as FindingRow[];
}

export function latestScanId(db: DB): number | undefined {
  const r = db.prepare("SELECT id FROM scans ORDER BY id DESC LIMIT 1").get() as
    | { id: number }
    | undefined;
  return r?.id;
}
