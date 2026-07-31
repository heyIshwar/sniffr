use crate::probe::Finding;
use crate::rules::RulePack;
use crate::util::{entropy, fingerprint, mask};
use crate::walker::FileEntry;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 2 * 1024 * 1024;

fn severity_for(base: &str, file: &str) -> String {
    let in_source = [".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".rb", ".dart", ".yaml", ".yml"]
        .iter()
        .any(|ext| file.ends_with(ext));
    match (base, in_source) {
        ("high", true) => "critical".to_string(),
        ("medium", true) => "high".to_string(),
        (s, _) => s.to_string(),
    }
}

pub fn scan_secrets(
    files: &[FileEntry],
    pack: &RulePack,
    ignored: &HashSet<String>,
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let sev_rank = |s: &str| match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };

    for entry in files {
        if entry.size > MAX_BYTES || entry.size == 0 {
            continue;
        }
        let buf = match fs::read(&entry.abs) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if buf.iter().take(1024).any(|&b| b == 0) {
            continue;
        }
        let text = match String::from_utf8(buf) {
            Ok(t) => t,
            Err(_) => continue,
        };

        for (i, line) in text.lines().enumerate() {
            if line.len() > 4000 {
                continue;
            }
            for rule in &pack.rules {
                if !rule.keywords.iter().any(|k| line.contains(k)) {
                    continue;
                }
                let re = rule.re.as_ref().unwrap();
                for cap in re.find_iter(line) {
                    let secret = cap.as_str();
                    if rule.entropy > 0.0 && entropy(secret) < rule.entropy {
                        continue;
                    }
                    if pack.allowlist_res.iter().any(|r| r.is_match(secret) || r.is_match(line.trim())) {
                        continue;
                    }
                    let masked = mask(secret);
                    let fp = fingerprint(&[&rule.id, &entry.rel, &masked]);
                    if ignored.contains(&fp) {
                        continue;
                    }
                    let sev = severity_for(&rule.severity, &entry.rel);
                    let dedup = format!("{}:{}:{}", entry.rel, i + 1, masked);
                    let finding = Finding {
                        probe_id: "secrets".into(),
                        category: rule.category.clone(),
                        severity: sev.clone(),
                        title: format!("{} {} exposed", rule.provider, rule.category),
                        resource: entry.rel.clone(),
                        line: Some((i + 1) as u32),
                        evidence_masked: masked,
                        remediation: format!(
                            "Rotate this {} credential and remove from source.",
                            rule.provider
                        ),
                        fingerprint: fp,
                    };
                    if let Some(&prev_idx) = seen.get(&dedup) {
                        if sev_rank(&sev) < sev_rank(&findings[prev_idx].severity) {
                            findings[prev_idx] = finding;
                        }
                    } else {
                        seen.insert(dedup, findings.len());
                        findings.push(finding);
                    }
                }
            }
        }
    }
    findings
}

const SENSITIVE_RE: &str = r"(^|/)(\.env(\.[\w.-]+)?|.*\.pem|.*\.key|id_rsa|id_ed25519|credentials|.*\.keystore|.*\.jks|service-account.*\.json)$";

pub fn scan_perms(files: &[FileEntry], ignored: &HashSet<String>) -> Vec<Finding> {
    let re = regex::Regex::new(SENSITIVE_RE).unwrap();
    let example = regex::Regex::new(r"\.(example|sample|template|dist)$").unwrap();
    let mut findings = Vec::new();
    for entry in files {
        if !re.is_match(&entry.rel) || example.is_match(&entry.rel) {
            continue;
        }
        if entry.mode & 0o077 == 0 {
            continue;
        }
        let octal = format!("0{:o}", entry.mode);
        let fp = fingerprint(&["perms", &entry.rel]);
        if ignored.contains(&fp) {
            continue;
        }
        findings.push(Finding {
            probe_id: "perms".into(),
            category: "Filesystem".into(),
            severity: "low".into(),
            title: format!("Sensitive file is group/world accessible ({})", octal),
            resource: entry.rel.clone(),
            line: None,
            evidence_masked: octal,
            remediation: format!("Run: chmod 600 \"{}\"", entry.rel),
            fingerprint: fp,
        });
    }
    findings
}

fn git_repos(dirs: &[PathBuf], depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if depth > 4 {
        return out;
    }
    for dir in dirs {
        if dir.join(".git").exists() {
            out.push(dir.clone());
            continue;
        }
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || name == "node_modules" || name == "target" || name == "dist" {
                continue;
            }
            out.extend(git_repos(&[p], depth + 1));
        }
    }
    out
}

pub fn scan_git_expose(scope_root: &Path, roots: &[PathBuf], ignored: &HashSet<String>) -> Vec<Finding> {
    let secret_re = regex::Regex::new(
        r"(^|/)(\.env(\.[\w.-]+)?|.*\.pem|.*\.key|id_rsa|id_ed25519|credentials\.json|secrets?\.ya?ml|.*_env_config\.json)$",
    )
    .unwrap();
    let example = regex::Regex::new(r"\.(example|sample|template|dist)$").unwrap();
    let mut findings = Vec::new();

    for root in git_repos(roots, 0) {
        let git = root.join(".git");
        if !git.exists() {
            continue;
        }
        let out = std::process::Command::new("git")
            .args(["-C", root.to_str().unwrap(), "ls-files"])
            .output();
        let Ok(output) = out else { continue };
        if !output.status.success() {
            continue;
        }
        let listing = String::from_utf8_lossy(&output.stdout);
        for tracked in listing.lines().filter(|f| !f.is_empty()) {
            if !secret_re.is_match(tracked) || example.is_match(tracked) {
                continue;
            }
            let full = root.join(tracked);
            let rel = full
                .strip_prefix(scope_root.canonicalize().unwrap_or_else(|_| scope_root.to_path_buf()))
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| tracked.to_string());
            let fp = fingerprint(&["git-expose", &rel]);
            if ignored.contains(&fp) {
                continue;
            }
            findings.push(Finding {
                probe_id: "git-expose".into(),
                category: "Credentials".into(),
                severity: "critical".into(),
                title: "Secret file is tracked in git".into(),
                resource: rel,
                line: None,
                evidence_masked: tracked.to_string(),
                remediation: format!("git rm --cached \"{}\"", tracked),
                fingerprint: fp,
            });
        }
    }
    findings
}
