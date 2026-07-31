use sha2::{Digest, Sha256};

pub fn fingerprint(parts: &[&str]) -> String {
    let joined = parts.join("\0");
    let hash = Sha256::digest(joined.as_bytes());
    hex::encode(&hash[..8])
}

mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

/// Match Node mask: first4…last2 (or first8…last2 for longer).
pub fn mask(secret: &str) -> String {
    let s = secret.trim();
    let len = s.len();
    if len <= 8 {
        let head = &s[..2.min(len)];
        let tail = &s[len.saturating_sub(1)..];
        return format!("{}…{}", head, tail);
    }
    if len <= 16 {
        return format!("{}…{}", &s[..4], &s[len - 2..]);
    }
    let head_len = 8.min(len / 3);
    format!("{}…{}", &s[..head_len], &s[len - 2..])
}

pub fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq = std::collections::HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0usize) += 1;
    }
    let len = s.len() as f64;
    freq.values()
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn grade(score: i32) -> &'static str {
    match score {
        90..=100 => "Strong",
        75..=89 => "Good",
        50..=74 => "Weak",
        30..=49 => "Poor",
        _ => "Critical",
    }
}

const WEIGHTS: [i32; 5] = [25, 12, 5, 2, 0];
const SEV_ORDER: [&str; 5] = ["critical", "high", "medium", "low", "info"];

pub fn score_findings(findings: &[super::probe::Finding]) -> (i32, std::collections::HashMap<String, i32>) {
    let mut raw = 0i32;
    let mut counts = std::collections::HashMap::new();
    for f in findings {
        let idx = SEV_ORDER.iter().position(|s| *s == f.severity).unwrap_or(4);
        raw += WEIGHTS[idx];
        *counts.entry(f.severity.clone()).or_insert(0) += 1;
    }
    let penalty = (8.0 * (raw as f64).sqrt()).round() as i32;
    let score = (100 - penalty.min(100)).max(0);
    (score, counts)
}
