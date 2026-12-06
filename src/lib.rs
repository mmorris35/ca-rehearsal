//! Read-only Microsoft Entra Conditional Access rehearsal and coverage analysis.
//!
//! The library does no I/O: callers pass parsed tenant snapshots and get report data back.
//! Planned views:
//! - rehearsal: the sign-ins a report-only policy would block, grouped by cause and fix, with a
//!   "ready to enforce" verdict;
//! - coverage: what every account meets across device, platform, client and network cases.

pub mod mfa;
pub mod policy;

/// The report schema version this library writes.
pub const SCHEMA_VERSION: u32 = 0;

#[cfg(test)]
mod tests {
    #[test]
    fn schema_version_starts_at_zero() {
        assert_eq!(super::SCHEMA_VERSION, 0);
    }
}
