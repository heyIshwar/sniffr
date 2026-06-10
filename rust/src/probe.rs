use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub probe_id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub resource: String,
    pub line: Option<u32>,
    pub evidence_masked: String,
    pub remediation: String,
    pub fingerprint: String,
}
