//! Read-only Microsoft Entra Conditional Access rehearsal and coverage analysis.
//!
//! The library does no I/O: callers pass parsed tenant snapshots and get report data back. The
//! command-line binary (`src/bin/ca-rehearsal/`) does the sign-in, the Graph reads and the file
//! writes.
//! Views:
//! - coverage ([`coverage::coverage`]): every user against every policy (the users x policies
//!   matrix) and against every sign-in case (the users x cases outcome map), with a trace per
//!   pair; [`report`] builds the CSV, JSON and HTML forms as strings;
//! - rehearsal ([`rehearsal::rehearsal`]): the sign-ins a report-only policy would block or
//!   challenge, grouped by what they share, each group explained by a row of the cause table
//!   (`data/causes.toml`), with the headline "ready to enforce: yes/no" and its counts.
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
pub mod causes;
pub mod classes;
pub mod coverage;
pub mod device_filter;
pub mod gate;
pub mod mfa;
pub mod overview;
pub mod pages;
pub mod paths;
pub mod policy;
pub mod rehearsal;
pub mod report;
pub mod sha256;
pub mod signin;
pub mod strength;

pub use cases::{
    default_cases, excluded_applications, parse_cases, split_all_applications, tenant_cases,
    CaseSpec, NetworkKind, TooManyCases, OTHER_APPLICATION,
};
pub use cases::{risk_classes, split_risk, RiskClass, RiskDimension, RISK_LEVELS};
pub use coverage::{coverage, CoverageReport, TenantSnapshot};

pub use causes::{default_causes, parse_causes, Cause, CausesError, OutcomeKind};
pub use mfa::{requires_mfa_on_every_sign_in, MfaAnswer, NoReason};
pub use policy::Policy;
pub use rehearsal::{rehearsal, FieldTable, RehearsalError, RehearsalReport, Settings, Verdict};
pub use signin::{
    evaluate, Account, AlsoIf, Alternative, ApplicationSuites, BrowserFamily, CanBeMet, Control,
    DeviceState, EvaluateOptions, Evaluation, ExclusionKind, GrantDemand, NotApplying, Outcome,
    PolicyResult, PolicyTrace, SignInCase, Unmet, Via, Would,
};
pub use strength::{AuthenticationStrengthPolicy, StrengthCatalog};

/// The report schema version this library writes. 1 was the first coverage report schema; 2
/// adds the rehearsal report (report.json, groups.csv); 3 adds partly decided outcomes (`partly`,
/// with `alsoIf`), the grant on an undecided policy's result, the `partlyCantTell` bin, and the
/// `cantTell` readiness verdict with its `reason`; 4 writes outcomes.csv and traces.json per account
/// class (account-classes.csv names the members; --expand-outcomes writes the per-account shape).
pub const SCHEMA_VERSION: u32 = 4;

#[cfg(test)]
mod tests {
    #[test]
    fn schema_version_is_four() {
        assert_eq!(super::SCHEMA_VERSION, 4);
    }
}
