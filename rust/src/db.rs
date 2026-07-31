use crate::probe::Finding;
use rusqlite::{params, Connection};
use std::path::Path;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  host TEXT, os TEXT, root TEXT, flavor TEXT, probes_run TEXT, scope_json TEXT,
  posture_score INTEGER, crit INTEGER DEFAULT 0, high INTEGER DEFAULT 0,
  med INTEGER DEFAULT 0, low INTEGER DEFAULT 0, info INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT NOT NULL UNIQUE,
  first_scan_id INTEGER, last_scan_id INTEGER,
  probe_id TEXT, category TEXT, severity TEXT, title TEXT,
  resource TEXT, line INTEGER, evidence_masked TEXT, remediation TEXT,
  verified TEXT, status TEXT DEFAULT 'new', meta TEXT
);
CREATE TABLE IF NOT EXISTS posture (
  scan_id INTEGER, category TEXT, score INTEGER, count INTEGER,
  PRIMARY KEY (scan_id, category)
);
";

pub struct Db {
    pub conn: Connection,
}

impl Db {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn start_scan(&self, root: &str, probes: &str, scope_json: &str) -> rusqlite::Result<i64> {
        self.conn.execute(
            "INSERT INTO scans(started_at,host,os,root,flavor,probes_run,scope_json) VALUES(?,?,?,?,?,?,?)",
            params![
                chrono::Utc::now().to_rfc3339(),
                hostname(),
                std::env::consts::OS,
                root,
                "rust",
                probes,
                scope_json,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn write_findings(&self, scan_id: i64, findings: &[Finding]) -> rusqlite::Result<()> {
        for f in findings {
            self.conn.execute(
                "INSERT INTO findings (fingerprint,first_scan_id,last_scan_id,probe_id,category,severity,title,resource,line,evidence_masked,remediation,status)
                 VALUES (?1,?2,?2,?3,?4,?5,?6,?7,?8,?9,?10,'new')
                 ON CONFLICT(fingerprint) DO UPDATE SET last_scan_id=?2, severity=?5, title=?6, resource=?7, line=?8, evidence_masked=?9, remediation=?10",
                params![
                    f.fingerprint, scan_id, f.probe_id, f.category, f.severity,
                    f.title, f.resource, f.line, f.evidence_masked, f.remediation,
                ],
            )?;
        }
        Ok(())
    }

    pub fn finish_scan(&self, scan_id: i64, score: i32, counts: &std::collections::HashMap<String, i32>) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE scans SET finished_at=?, posture_score=?, crit=?, high=?, med=?, low=?, info=? WHERE id=?",
            params![
                chrono::Utc::now().to_rfc3339(),
                score,
                counts.get("critical").unwrap_or(&0),
                counts.get("high").unwrap_or(&0),
                counts.get("medium").unwrap_or(&0),
                counts.get("low").unwrap_or(&0),
                counts.get("info").unwrap_or(&0),
                scan_id,
            ],
        )?;
        Ok(())
    }

    pub fn load_ignored(&self) -> std::collections::HashSet<String> {
        let mut set = std::collections::HashSet::new();
        let _ = self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS ignores (fingerprint TEXT PRIMARY KEY, reason TEXT, added_at TEXT)",
        );
        if let Ok(mut stmt) = self.conn.prepare("SELECT fingerprint FROM ignores") {
            if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
                for r in rows.flatten() {
                    set.insert(r);
                }
            }
        }
        set
    }
}

fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into())
}
