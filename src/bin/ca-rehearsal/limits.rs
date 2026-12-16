//! The limits of the command-line tool, from `data/cli_limits.json`.

use serde::Deserialize;

const LIMITS_JSON: &str = include_str!("../../../data/cli_limits.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    /// Pages read per read before it is marked partial.
    pub max_pages_per_read: usize,
    /// Retries after a 429 or 503 before the read is marked partial.
    pub max_retries: u32,
    /// The longest wait the tool accepts; a longer Retry-After marks the read partial.
    pub max_retry_after_seconds: u64,
    /// The first wait when a 429 or 503 carries no Retry-After (doubled on each retry).
    pub backoff_seconds: u64,
    /// The most sign-in cases a report may have.
    pub max_cases: usize,
    /// The largest HTML page written; a bigger report is paged by account class.
    pub max_page_bytes: usize,
    /// How long the browser sign-in waits for the browser to come back.
    pub browser_sign_in_wait_seconds: u64,
}

impl Limits {
    pub fn from_data() -> Limits {
        serde_json::from_str(LIMITS_JSON).expect("data/cli_limits.json is valid")
    }
}
