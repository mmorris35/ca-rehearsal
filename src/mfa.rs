//! POLICY-PROPERTY answer: does one Conditional Access policy require multifactor
//! authentication on every sign-in it could see?
//!
//! Rules, each from Microsoft documentation read through Context7:
//!
//! 1. State. Only `enabled` enforces. `enabledForReportingButNotEnforced` (report-only) and
//!    `disabled` do not. Source: `/microsoftgraph/microsoft-graph-docs-contrib`, query
//!    "conditionalAccessPolicy resource properties state conditions grantControls
//!    sessionControls v1.0" (resources/conditionalaccesspolicy.md, `state`).
//! 2. MFA grant. A grant requires MFA through `builtInControls` value `mfa`, or through an
//!    `authenticationStrength`. Source: same library, query "conditionalAccessGrantControls
//!    operator builtInControls authenticationStrength allowedCombinations"; and
//!    `/microsoftdocs/entra-docs`, query "Conditional Access grant controls multiple controls
//!    require all the selected controls or require one of the selected controls"
//!    (concept-conditional-access-grant.md: "Require multifactor authentication",
//!    "Require authentication strength").
//! 3. Operator. `AND` = "Require all the selected controls"; `OR` = "Require one of the
//!    selected controls"; the default is all. Same Entra query as rule 2. So under `OR` every
//!    selected control (built-in, custom factor, terms of use, strength) must itself be MFA.
//! 4. Strength. A combination is one or more `authenticationMethodModes`, comma-separated; the
//!    user must use all methods in it (resources/authenticationstrengths-overview.md, query
//!    "authenticationStrengthPolicy built-in Multifactor authentication allowedCombinations
//!    windowsHelloForBusiness fido2 password,microsoftAuthenticatorPush response"). The
//!    strength counts only if every allowed combination is multifactor: two or more methods,
//!    or one method that is on the multifactor single-method list. The list is data
//!    (`data/multifactor_single_methods.json`), from the built-in "Multifactor authentication"
//!    strength.
//! 5. Narrowing. A configured condition limits the policy to part of the sign-ins. Sources:
//!    `/microsoftdocs/entra-docs`, query "Conditional Access conditions not configured by
//!    default; policy applies to all sign-ins when condition not configured; locations any
//!    location; client apps not configured" (client apps: all by default; network: all
//!    locations by default); and the Graph condition-set, users, applications, locations,
//!    platforms and filter resource docs (queries listed in `policy.rs`).

use crate::policy::{Policy, StrengthPolicy};

/// Why a policy does not require MFA on every sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoReason {
    /// State is report-only or disabled.
    NotEnabled,
    /// No `mfa` built-in control and no authentication strength.
    NoMfaGrant,
    /// Operator `OR` with a control that is not MFA.
    OperatorOrWithOtherControl,
    /// The strength allows this single-factor combination.
    StrengthSingleFactor { combination: String },
    /// The strength's combinations are not known (not expanded, not in the strength list).
    StrengthUnknown,
    /// A condition limits the policy; `condition` is the Graph property path.
    Narrowed { condition: String },
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MfaAnswer {
    Yes,
    No(NoReason),
}

/// Parses the data file into the single-method list.
pub fn builtin_multifactor_single_methods() -> Vec<String> {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../data/multifactor_single_methods.json"))
            .expect("data/multifactor_single_methods.json is valid JSON");
    v["methods"]
        .as_array()
        .expect("methods is an array")
        .iter()
        .map(|m| m.as_str().expect("method is a string").to_string())
        .collect()
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Strength verdict: `None` = every combination is multifactor.
fn strength_reason(
    policy: &Policy,
    strengths: &[StrengthPolicy],
    singles: &[String],
) -> Option<NoReason> {
    let s = policy
        .grant_controls
        .as_ref()?
        .authentication_strength
        .as_ref()?;
    let combos: Vec<String> = match &s.allowed_combinations {
        Some(c) if !c.is_empty() => c.clone(),
        _ => match strengths.iter().find(|p| !s.id.is_empty() && p.id == s.id) {
            Some(p) if !p.allowed_combinations.is_empty() => p.allowed_combinations.clone(),
            _ => return Some(NoReason::StrengthUnknown),
        },
    };
    for combo in &combos {
        let methods: Vec<&str> = combo
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect();
        let multifactor = match methods.len() {
            0 => false,
            1 => singles.iter().any(|m| eq_ci(m, methods[0])),
            _ => true,
        };
        if !multifactor {
            return Some(NoReason::StrengthSingleFactor {
                combination: combo.clone(),
            });
        }
    }
    None
}

fn grant_reason(
    policy: &Policy,
    strengths: &[StrengthPolicy],
    singles: &[String],
) -> Option<NoReason> {
    let Some(g) = policy.grant_controls.as_ref() else {
        return Some(NoReason::NoMfaGrant);
    };
    let has_mfa = g.built_in_controls.iter().any(|c| eq_ci(c, "mfa"));
    let has_strength = g.authentication_strength.is_some();
    if !has_mfa && !has_strength {
        return Some(NoReason::NoMfaGrant);
    }
    if eq_ci(g.operator.trim(), "OR") {
        let other = g.built_in_controls.iter().any(|c| !eq_ci(c, "mfa"))
            || !g.custom_authentication_factors.is_empty()
            || !g.terms_of_use.is_empty();
        if other {
            return Some(NoReason::OperatorOrWithOtherControl);
        }
        // Every alternative is mfa or a strength: a weak strength is a weak alternative.
        return strength_reason(policy, strengths, singles);
    }
    // AND (the documented default): the mfa control alone is enough.
    if has_mfa {
        return None;
    }
    strength_reason(policy, strengths, singles)
}

fn narrowed(policy: &Policy) -> Option<String> {
    let c = &policy.conditions;
    if let Some(u) = &c.users {
        if !u.exclude_roles.is_empty() {
            return Some("users.excludeRoles".into());
        }
        let guest_types = u
            .exclude_guests_or_external_users
            .as_ref()
            .map(|g| g.guest_or_external_user_types.trim())
            .unwrap_or("");
        if (!guest_types.is_empty() && !eq_ci(guest_types, "none"))
            || u.exclude_users
                .iter()
                .any(|x| eq_ci(x, "GuestsOrExternalUsers"))
        {
            return Some("users.excludeGuestsOrExternalUsers".into());
        }
    }
    if let Some(a) = &c.applications {
        if !a.include_user_actions.is_empty() {
            return Some("applications.includeUserActions".into());
        }
        if !a.include_applications.iter().any(|x| eq_ci(x, "All")) {
            return Some("applications.includeApplications".into());
        }
        if !a.exclude_applications.is_empty() {
            return Some("applications.excludeApplications".into());
        }
        if a.application_filter.is_some() {
            return Some("applications.applicationFilter".into());
        }
    }
    if !c.sign_in_risk_levels.is_empty() {
        return Some("signInRiskLevels".into());
    }
    if !c.user_risk_levels.is_empty() {
        return Some("userRiskLevels".into());
    }
    if let Some(l) = &c.locations {
        if !l.include_locations.is_empty() && !l.include_locations.iter().any(|x| eq_ci(x, "All")) {
            return Some("locations.includeLocations".into());
        }
        if !l.exclude_locations.is_empty() {
            return Some("locations.excludeLocations".into());
        }
    }
    if !c.client_app_types.is_empty() && !c.client_app_types.iter().any(|x| eq_ci(x, "all")) {
        return Some("clientAppTypes".into());
    }
    if let Some(p) = &c.platforms {
        if !p.include_platforms.is_empty() && !p.include_platforms.iter().any(|x| eq_ci(x, "all")) {
            return Some("platforms.includePlatforms".into());
        }
        if !p.exclude_platforms.is_empty() {
            return Some("platforms.excludePlatforms".into());
        }
    }
    if c.devices
        .as_ref()
        .and_then(|d| d.device_filter.as_ref())
        .is_some()
    {
        return Some("devices.deviceFilter".into());
    }
    None
}

/// Answers "does this policy require MFA on every sign-in?". Checks run in a fixed order:
/// state, grant, conditions; the first failing check is the reason.
pub fn requires_mfa_on_every_sign_in(
    policy: &Policy,
    strengths: &[StrengthPolicy],
    multifactor_single_methods: &[String],
) -> MfaAnswer {
    if policy.state != "enabled" {
        return MfaAnswer::No(NoReason::NotEnabled);
    }
    if let Some(r) = grant_reason(policy, strengths, multifactor_single_methods) {
        return MfaAnswer::No(r);
    }
    if let Some(condition) = narrowed(policy) {
        return MfaAnswer::No(NoReason::Narrowed { condition });
    }
    MfaAnswer::Yes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(json: &str) -> Policy {
        serde_json::from_str(json).unwrap()
    }

    fn base(grant: &str, conditions: &str) -> Policy {
        policy(&format!(
            r#"{{"id":"00000000-0000-0000-0000-000000000010","state":"enabled",
               "conditions":{{"users":{{"includeUsers":["All"]}},
                 "applications":{{"includeApplications":["All"]}},"clientAppTypes":["all"]{conditions}}},
               "grantControls":{grant}}}"#
        ))
    }

    fn ask(p: &Policy) -> MfaAnswer {
        requires_mfa_on_every_sign_in(p, &[], &builtin_multifactor_single_methods())
    }

    /// Kills: the state check removed, or `!=` flipped to `==`.
    #[test]
    fn report_only_is_not_enabled() {
        let mut p = base(r#"{"operator":"OR","builtInControls":["mfa"]}"#, "");
        assert_eq!(ask(&p), MfaAnswer::Yes);
        p.state = "enabledForReportingButNotEnforced".into();
        assert_eq!(ask(&p), MfaAnswer::No(NoReason::NotEnabled));
    }

    /// Kills: `has_mfa` forced true (compliant-device-only grant would pass).
    #[test]
    fn device_only_grant_is_no_mfa_grant() {
        let p = base(
            r#"{"operator":"AND","builtInControls":["compliantDevice"]}"#,
            "",
        );
        assert_eq!(ask(&p), MfaAnswer::No(NoReason::NoMfaGrant));
    }

    /// Kills: the OR branch removed (mfa OR compliantDevice would pass).
    #[test]
    fn or_with_device_is_or_with_other() {
        let p = base(
            r#"{"operator":"OR","builtInControls":["mfa","compliantDevice"]}"#,
            "",
        );
        assert_eq!(ask(&p), MfaAnswer::No(NoReason::OperatorOrWithOtherControl));
    }

    /// Kills: AND treated like OR (mfa AND compliantDevice must pass).
    #[test]
    fn and_with_device_is_yes() {
        let p = base(
            r#"{"operator":"AND","builtInControls":["mfa","compliantDevice"]}"#,
            "",
        );
        assert_eq!(ask(&p), MfaAnswer::Yes);
    }

    /// Kills: the single-method lookup replaced by "one method is fine" (password alone).
    #[test]
    fn single_password_combination_is_single_factor() {
        let p = base(
            r#"{"operator":"OR","builtInControls":[],"authenticationStrength":
                {"id":"00000000-0000-0000-0000-000000000020","allowedCombinations":["fido2","password"]}}"#,
            "",
        );
        assert_eq!(
            ask(&p),
            MfaAnswer::No(NoReason::StrengthSingleFactor {
                combination: "password".into()
            })
        );
    }

    /// Kills: the length test `_ => true` changed to `false` (two methods must count).
    #[test]
    fn two_method_combination_is_multifactor() {
        let p = base(
            r#"{"operator":"OR","builtInControls":[],"authenticationStrength":
                {"id":"00000000-0000-0000-0000-000000000020","allowedCombinations":["password,sms","fido2"]}}"#,
            "",
        );
        assert_eq!(ask(&p), MfaAnswer::Yes);
    }

    /// Kills: the strength-list lookup removed, or unknown treated as multifactor.
    #[test]
    fn strength_by_id_lookup_and_unknown() {
        let p = base(
            r#"{"operator":"OR","builtInControls":[],"authenticationStrength":
                {"id":"00000000-0000-0000-0000-000000000021"}}"#,
            "",
        );
        assert_eq!(ask(&p), MfaAnswer::No(NoReason::StrengthUnknown));
        let s = StrengthPolicy {
            id: "00000000-0000-0000-0000-000000000021".into(),
            allowed_combinations: vec!["windowsHelloForBusiness".into()],
            ..Default::default()
        };
        let singles = builtin_multifactor_single_methods();
        assert_eq!(
            requires_mfa_on_every_sign_in(&p, &[s], &singles),
            MfaAnswer::Yes
        );
    }

    /// Kills: the risk-level check removed.
    #[test]
    fn sign_in_risk_narrows() {
        let p = base(
            r#"{"operator":"OR","builtInControls":["mfa"]}"#,
            r#","signInRiskLevels":["high"]"#,
        );
        assert_eq!(
            ask(&p),
            MfaAnswer::No(NoReason::Narrowed {
                condition: "signInRiskLevels".into()
            })
        );
    }

    /// Kills: `includeLocations: ["All"]` treated as narrowing (the doc default is all).
    #[test]
    fn all_locations_does_not_narrow() {
        let p = base(
            r#"{"operator":"OR","builtInControls":["mfa"]}"#,
            r#","locations":{"includeLocations":["All"],"excludeLocations":[]}"#,
        );
        assert_eq!(ask(&p), MfaAnswer::Yes);
    }

    /// Kills: the data file losing an entry the built-in strength lists.
    #[test]
    fn data_file_has_the_seven_single_methods() {
        assert_eq!(builtin_multifactor_single_methods().len(), 7);
    }
}
