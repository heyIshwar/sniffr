use crate::db::Db;
use crate::probe::Finding;
use crate::probes::{scan_git_expose, scan_perms, scan_secrets};
use crate::rules::load_rules;
use crate::util::{grade, score_findings};
use crate::walker::collect_files;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub struct RunResult {
    pub scan_id: i64,
    pub findings: Vec<Finding>,
    pub score: i32,
    pub counts: std::collections::HashMap<String, i32>,
    pub files_scanned: usize,
}

pub fn run_audit(
    db: &Db,
    root: &Path,
    probe_ids: &[&str],
    max_files: Option<usize>,
) -> RunResult {
    let roots = vec![root.to_path_buf()];
    let scope_json = serde_json::json!({
        "profile": "project",
        "roots": [root.to_string_lossy()],
        "excludes": []
    })
    .to_string();

    let files = collect_files(&roots, max_files);
    let pack = load_rules();
    let ignored = HashSet::new();

    let mut findings = Vec::new();
    let run_all = probe_ids.is_empty();
    if run_all || probe_ids.contains(&"secrets") {
        findings.extend(scan_secrets(&files, &pack, &ignored));
    }
    if run_all || probe_ids.contains(&"perms") {
        findings.extend(scan_perms(&files, &ignored));
    }
    if run_all || probe_ids.contains(&"git-expose") {
        findings.extend(scan_git_expose(root, &roots, &ignored));
    }

    let (score, counts) = score_findings(&findings);
    let probes_str = if run_all {
        "secrets,perms,git-expose".to_string()
    } else {
        probe_ids.join(",")
    };
    let scan_id = db
        .start_scan(&root.to_string_lossy(), &probes_str, &scope_json)
        .expect("start scan");
    db.write_findings(scan_id, &findings).expect("write findings");
    db.finish_scan(scan_id, score, &counts).expect("finish scan");

    RunResult {
        scan_id,
        findings,
        score,
        counts,
        files_scanned: files.len(),
    }
}

pub fn build_report_json(
    scan_id: i64,
    root: &str,
    flavor: &str,
    probes: &[&str],
    result: &RunResult,
) -> serde_json::Value {
    serde_json::json!({
        "$schema": "sniffr/report/v1",
        "scan": {
            "id": scan_id,
            "root": root,
            "scope": { "profile": "project", "roots": [root], "excludes": [] },
            "probes": probes,
            "flavor": flavor,
            "filesScanned": result.files_scanned,
        },
        "posture": {
            "score": result.score,
            "grade": grade(result.score),
            "counts": {
                "critical": result.counts.get("critical").unwrap_or(&0),
                "high": result.counts.get("high").unwrap_or(&0),
                "medium": result.counts.get("medium").unwrap_or(&0),
                "low": result.counts.get("low").unwrap_or(&0),
                "info": result.counts.get("info").unwrap_or(&0),
            }
        },
        "findings": result.findings.iter().map(|f| serde_json::json!({
            "fingerprint": f.fingerprint,
            "probeId": f.probe_id,
            "severity": f.severity,
            "title": f.title,
            "resource": f.resource,
            "line": f.line,
            "evidenceMasked": f.evidence_masked,
            "remediation": f.remediation,
            "status": "new",
        })).collect::<Vec<_>>(),
    })
}
