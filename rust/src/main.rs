mod db;
mod probe;
mod probes;
mod rules;
mod scheduler;
mod util;
mod walker;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "sniffr-rs", version = "1.0.0", about = "Rust performance twin of sniffr")]
struct Cli {
    #[arg(long, default_value = "~/.sniffr/sniffr.db")]
    db: PathBuf,
    #[arg(long, default_value = "high")]
    fail_on: String,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run all core probes
    Audit {
        #[arg(default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        max_files: Option<usize>,
    },
    /// Run subset of probes
    Scan {
        probes: Vec<String>,
        #[arg(long, default_value = ".")]
        root: PathBuf,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        max_files: Option<usize>,
    },
    /// List probes
    Probes {
        #[arg(long)]
        format: Option<String>,
    },
}

fn expand_db(path: &PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if s.starts_with("~/") {
        if let Some(home) = dirs_home() {
            return home.join(s.trim_start_matches("~/"));
        }
    }
    path.clone()
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(PathBuf::from)
}

fn should_fail(counts: &std::collections::HashMap<String, i32>, fail_on: &str) -> bool {
    let order = ["critical", "high", "medium", "low", "info"];
    let Some(idx) = order.iter().position(|s| *s == fail_on) else {
        return counts.get("high").unwrap_or(&0) + counts.get("critical").unwrap_or(&0) > 0;
    };
    order[..idx + 1]
        .iter()
        .any(|s| counts.get(*s).unwrap_or(&0) > &0)
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Audit { root, format, quiet, max_files } => {
            let db_path = expand_db(&cli.db);
            let db = db::Db::open(&db_path).expect("open db");
            let result = scheduler::run_audit(&db, &root, &[], max_files);
            let report = scheduler::build_report_json(
                result.scan_id,
                &root.to_string_lossy(),
                "rust",
                &["secrets", "perms", "git-expose"],
                &result,
            );
            if format.as_deref() == Some("json") {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else if !quiet {
                eprintln!(
                    "Posture {}/100 — {} findings ({} files)",
                    result.score,
                    result.findings.len(),
                    result.files_scanned
                );
            }
            if should_fail(&result.counts, &cli.fail_on) {
                std::process::exit(1);
            }
        }
        Commands::Scan {
            probes,
            root,
            format,
            max_files,
            ..
        } => {
            let db_path = expand_db(&cli.db);
            let db = db::Db::open(&db_path).expect("open db");
            let ids: Vec<&str> = probes.iter().map(|s| s.as_str()).collect();
            let result = scheduler::run_audit(&db, &root, &ids, max_files);
            let report = scheduler::build_report_json(
                result.scan_id,
                &root.to_string_lossy(),
                "rust",
                &ids,
                &result,
            );
            if format.as_deref() == Some("json") {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                eprintln!("{} findings", result.findings.len());
            }
            if should_fail(&result.counts, &cli.fail_on) {
                std::process::exit(1);
            }
        }
        Commands::Probes { format } => {
            let probes = vec![
                ("secrets", "Credentials", "Leaked AI/cloud/VCS keys"),
                ("perms", "Filesystem", "Over-permissive sensitive files"),
                ("git-expose", "Credentials", "Secret files tracked in git"),
            ];
            if format.as_deref() == Some("json") {
                println!("{}", serde_json::json!({ "probes": probes }));
            } else {
                for (id, cat, desc) in probes {
                    println!("  ● {:16} {:12} {}", id, cat, desc);
                }
            }
        }
    }
}
