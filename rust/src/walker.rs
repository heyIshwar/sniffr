use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct FileEntry {
    pub abs: PathBuf,
    pub rel: String,
    pub size: u64,
    pub mode: u32,
}

const SKIP_DIRS: &[&str] = &[
    "node_modules", ".venv", "venv", "env", ".git", "dist", "build", "out",
    ".next", "site-packages", "vendor", "target", "Pods", ".gradle", ".cache",
    "__pycache__", ".dart_tool", ".idea", "coverage", ".turbo", ".terraform",
];

const BINARY_EXT: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip",
    ".gz", ".tar", ".lock", ".pyc", ".node", ".map", ".wasm", ".jar",
];

pub fn load_sniffrignore(root: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(content) = fs::read_to_string(root.join(".sniffrignore")) {
        for line in content.lines() {
            let l = line.trim();
            if !l.is_empty() && !l.starts_with('#') {
                set.insert(l.to_string());
            }
        }
    }
    set
}

fn should_skip_dir(name: &str, extra: &HashSet<String>) -> bool {
    SKIP_DIRS.contains(&name) || extra.contains(name)
}

pub fn walk_root(root: &Path, extra_exclude: &HashSet<String>, max_files: Option<usize>) -> Vec<FileEntry> {
    let abs_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut out = Vec::new();
    for entry in WalkDir::new(&abs_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                return !should_skip_dir(&name, extra_exclude);
            }
            true
        })
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(&abs_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if extra_exclude.iter().any(|ex| rel.contains(ex.trim_end_matches('/'))) {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let ext_dot = format!(".{}", ext);
        if BINARY_EXT.contains(&ext_dot.as_str()) {
            continue;
        }
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = 0o600;
        out.push(FileEntry {
            abs: path.to_path_buf(),
            rel,
            size: meta.len(),
            mode,
        });
        if let Some(max) = max_files {
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

pub fn collect_files(roots: &[PathBuf], max_files: Option<usize>) -> Vec<FileEntry> {
    let mut all = Vec::new();
    for root in roots {
        let ignore = load_sniffrignore(root);
        let remaining = max_files.map(|m| m.saturating_sub(all.len()));
        all.extend(walk_root(root, &ignore, remaining));
        if let Some(max) = max_files {
            if all.len() >= max {
                break;
            }
        }
    }
    all
}
