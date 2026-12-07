//! Read-only Microsoft Entra Conditional Access rehearsal and coverage analysis.
//!
//! The library does no I/O: callers pass parsed tenant snapshots and get report data back. The
//! command-line binary (`src/bin/ca-rehearsal/`) does the sign-in, the Graph reads and the file
//! writes.
//! Views:
//! - coverage ([`coverage::coverage`]): every user against every policy (the users x policies
//!   matrix) and against every sign-in case (the users x cases outcome map), with a trace per
//!   pair; [`report`] builds the CSV, JSON and HTML forms as strings;
//! - rehearsal (planned): the sign-ins a report-only policy would block, grouped by cause and
//!   fix, with a "ready to enforce" verdict.
//!
//! The matcher underneath both views:
//! - [`requires_mfa_on_every_sign_in`] answers, per policy, whether it requires MFA on every
//!   sign-in (Question 1);
//! - [`evaluate`] answers, per sign-in case, which policies apply and what they require together
//!   (Question 2), and whether the case can meet that requirement.
//!
//! Anything the matcher does not evaluate is reported as NotEvaluated, naming the member, and is
//! never counted as covered.

pub mod cases;
pub mod coverage;
pub mod device_filter;
pub mod gate;
pub mod mfa;
pub mod policy;
pub mod report;
pub mod sha256;
pub mod signin;
pub mod strength;

pub use cases::{default_cases, parse_cases, tenant_cases, CaseSpec, NetworkKind, TooManyCases};
pub use coverage::{coverage, CoverageReport, TenantSnapshot};

pub use mfa::{requires_mfa_on_every_sign_in, MfaAnswer, NoReason};
pub use policy::Policy;
pub use signin::{
    evaluate, Account, Alternative, ApplicationSuites, BrowserFamily, CanBeMet, Control,
    DeviceState, EvaluateOptions, Evaluation, ExclusionKind, GrantDemand, NotApplying, Outcome,
    PolicyResult, PolicyTrace, SignInCase, Unmet, Via,
};
pub use strength::{AuthenticationStrengthPolicy, StrengthCatalog};

/// The report schema version this library writes. 1 is the first coverage report schema.
pub const SCHEMA_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    #[test]
    fn schema_version_is_one() {
        assert_eq!(super::SCHEMA_VERSION, 1);
    }
}
