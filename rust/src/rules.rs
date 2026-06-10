use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct SecretRule {
    pub id: String,
    pub provider: String,
    pub category: String,
    pub severity: String,
    pub keywords: Vec<String>,
    pub regex: String,
    pub entropy: f64,
    #[serde(skip)]
    pub re: Option<Regex>,
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    rules: Vec<SecretRule>,
    allowlist: Allowlist,
}

#[derive(Debug, Deserialize)]
struct Allowlist {
    #[serde(rename = "valuePatterns")]
    value_patterns: Vec<String>,
}

pub struct RulePack {
    pub rules: Vec<SecretRule>,
    pub allowlist_res: Vec<Regex>,
}

fn compile_regex(pattern: &str) -> Regex {
    let mut builder = regex::RegexBuilder::new(
        pattern.strip_prefix("(?i)").unwrap_or(pattern),
    );
    if pattern.starts_with("(?i)") {
        builder.case_insensitive(true);
    }
    builder.build().unwrap_or_else(|_| Regex::new("$^").unwrap())
}

pub fn rules_path() -> PathBuf {
    if let Ok(p) = std::env::var("SNIFFR_RULES") {
        return PathBuf::from(p);
    }
    let candidates = [
        PathBuf::from("rules"),
        PathBuf::from("../rules"),
        PathBuf::from("../../rules"),
    ];
    for c in candidates {
        if c.join("secrets.rules.json").exists() {
            return c;
        }
    }
    PathBuf::from("rules")
}

pub fn load_rules() -> RulePack {
    let file = rules_path().join("secrets.rules.json");
    let raw = fs::read_to_string(&file).expect("rules file");
    let mut parsed: RuleFile = serde_json::from_str(&raw).expect("parse rules");
    for r in &mut parsed.rules {
        r.re = Some(compile_regex(&r.regex));
    }
    let allowlist_res = parsed
        .allowlist
        .value_patterns
        .iter()
        .map(|p| compile_regex(p))
        .collect();
    RulePack {
        rules: parsed.rules,
        allowlist_res,
    }
}

pub fn keyword_index(rules: &[SecretRule]) -> HashMap<String, Vec<usize>> {
    let mut map: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        for kw in &rule.keywords {
            map.entry(kw.clone()).or_default().push(i);
        }
    }
    map
}
