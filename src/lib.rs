//! Read-only Microsoft Entra Conditional Access rehearsal and coverage analysis.
//!
//! The library does no I/O: callers pass parsed tenant snapshots and get report data back.
//! Planned views:
//! - rehearsal: the sign-ins a report-only policy would block, grouped by cause and fix, with a
//!   "ready to enforce" verdict;
//! - coverage: what every account meets across device, platform, client and network cases.
//!
//! The matcher underneath both views:
//! - [`requires_mfa_on_every_sign_in`] answers, per policy, whether it requires MFA on every
//!   sign-in (Question 1);
//! - [`evaluate`] answers, per sign-in case, which policies apply and what they require together
//!   (Question 2), and whether the case can meet that requirement.
//!
//! Anything the matcher does not evaluate is reported as NotEvaluated, naming the member, and is
//! never counted as covered.

pub mod device_filter;
pub mod gate;
pub mod mfa;
pub mod policy;
pub mod signin;
pub mod strength;

pub use mfa::{requires_mfa_on_every_sign_in, MfaAnswer, NoReason};
pub use policy::Policy;
pub use signin::{
    evaluate, Account, Alternative, ApplicationSuites, BrowserFamily, CanBeMet, Control, DeviceState, EvaluateOptions,
    Evaluation, ExclusionKind, GrantDemand, NotApplying, Outcome, PolicyResult, PolicyTrace,
    SignInCase, Unmet, Via,
};
pub use strength::{AuthenticationStrengthPolicy, StrengthCatalog};

/// The report schema version this library writes.
pub const SCHEMA_VERSION: u32 = 0;

#[cfg(test)]
mod tests {
    #[test]
    fn schema_version_starts_at_zero() {
        assert_eq!(super::SCHEMA_VERSION, 0);
    }
}
