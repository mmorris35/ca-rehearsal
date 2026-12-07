//! Question 1: does this policy, on its own, require MFA on every sign-in?
//!
//! User and group scope is not part of this question (the coverage map decides who). Excluded
//! roles and excluded guests or external users are, because they carve sign-ins out of a policy
//! that otherwise targets everyone.

use crate::gate;
use crate::policy::{contains_ci, list_set, member_set, GrantControls, Policy, PolicyState};
use crate::strength::{resolve, StrengthCatalog, StrengthStatus};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The answer to Question 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MfaAnswer {
    Yes,
    No(NoReason),
    NotEvaluated { condition: String },
}

/// Why the answer is No.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum NoReason {
    Disabled,
    ReportOnly,
    /// A condition limits the sign-ins the policy applies to; `condition` is the member path.
    Narrowed {
        condition: String,
    },
    /// The grant blocks access instead of requiring MFA.
    Block,
    /// No grant control requires MFA.
    NoMfaControl,
    /// The operator is OR and `control` is an alternative that is not MFA.
    OrWithOtherControl {
        control: String,
    },
    /// The authentication strength could not be resolved.
    StrengthUnknown {
        id: Option<String>,
    },
    /// The authentication strength allows `combination`, which is not multifactor.
    StrengthNotMultifactor {
        id: Option<String>,
        combination: String,
    },
}

/// Question 1 for one policy.
pub fn requires_mfa_on_every_sign_in(policy: &Policy, catalog: &StrengthCatalog) -> MfaAnswer {
    if let Some(condition) = gate::unevaluated_member(policy) {
        return MfaAnswer::NotEvaluated { condition };
    }
    // doc: /microsoftdocs/entra-docs | report-only mode policies not enforced evaluated at sign-in results logged | report-only policies are evaluated at sign-in but not enforced
    match policy.state_kind() {
        PolicyState::Enabled => {}
        PolicyState::ReportOnly => return MfaAnswer::No(NoReason::ReportOnly),
        PolicyState::Disabled => return MfaAnswer::No(NoReason::Disabled),
        PolicyState::Unknown => {
            return MfaAnswer::NotEvaluated {
                condition: "state".to_string(),
            }
        }
    }
    if let Some(condition) = narrowing_condition(policy) {
        return MfaAnswer::No(NoReason::Narrowed { condition });
    }
    // Session controls are not read: they never change this answer.
    // doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied how policies are combined | session controls (app enforced, cloud app security, token lifetime) are applied once all grant controls are satisfied
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | signInFrequencySessionControl frequencyInterval everyTime authenticationType isEnabled | sign-in frequency sets how often the user re-authenticates (everyTime is for risky users, risky sign-ins and device enrollment); it is not a grant control
    grant_requires_mfa(policy.grant_controls.as_ref(), catalog)
}

/// The first condition that limits which sign-ins the policy applies to, as a member path.
pub fn narrowing_condition(policy: &Policy) -> Option<String> {
    let c = &policy.conditions;
    let default_apps = Default::default();
    let apps = c.applications.as_ref().unwrap_or(&default_apps);
    // doc: /microsoftdocs/entra-docs | user actions register security information register or join devices Conditional Access target resources | a policy targets applications, user actions or authentication context; a user-action policy applies to that action, not to every sign-in
    if list_set(&apps.include_user_actions) {
        return Some("conditions.applications.includeUserActions".into());
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | includeApplications is a list of appIds, All, or a suite; anything but All targets some applications only
    if !contains_ci(&apps.include_applications, "All") {
        return Some("conditions.applications.includeApplications".into());
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | excluded appIds are explicitly out of the policy
    if list_set(&apps.exclude_applications) {
        return Some("conditions.applications.excludeApplications".into());
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | applicationFilter includes or excludes applications by a rule
    if member_set(&apps.application_filter) {
        return Some("conditions.applications.applicationFilter".into());
    }
    // doc: /microsoftdocs/entra-docs | sign-in risk condition user risk condition policy applies when risk level selected no risk | risk-based policies only apply if the sign-in or user risk level matches the configured level
    if list_set(&c.sign_in_risk_levels) {
        return Some("conditions.signInRiskLevels".into());
    }
    if list_set(&c.user_risk_levels) {
        return Some("conditions.userRiskLevels".into());
    }
    // servicePrincipalRiskLevels and insiderRiskLevels are not on the evaluated list, so the gate
    // has already answered NotEvaluated for them.
    let default_locations = Default::default();
    let locations = c.locations.as_ref().unwrap_or(&default_locations);
    // doc: /microsoftdocs/entra-docs | network location condition any network or location all trusted networks and locations all compliant network locations selected networks | Any location applies to all IP addresses; trusted, compliant-network or selected locations apply to those only
    if list_set(&locations.include_locations) && !contains_ci(&locations.include_locations, "All") {
        return Some("conditions.locations.includeLocations".into());
    }
    if list_set(&locations.exclude_locations) {
        return Some("conditions.locations.excludeLocations".into());
    }
    // doc: /microsoftdocs/entra-docs | client apps condition browser mobile apps and desktop clients Exchange ActiveSync other clients legacy authentication default configured | by default a policy applies to all client app types; selecting some limits it
    if list_set(&c.client_app_types) && !contains_ci(&c.client_app_types, "all") {
        return Some("conditions.clientAppTypes".into());
    }
    let default_platforms = Default::default();
    let platforms = c.platforms.as_ref().unwrap_or(&default_platforms);
    // doc: /microsoftdocs/entra-docs | device platforms condition any device unsupported or unknown platform user agent string | by default the condition applies to all device platforms; Any device with excluded platforms leaves those out
    if list_set(&platforms.include_platforms) && !contains_ci(&platforms.include_platforms, "all") {
        return Some("conditions.platforms.includePlatforms".into());
    }
    if list_set(&platforms.exclude_platforms) {
        return Some("conditions.platforms.excludePlatforms".into());
    }
    // doc: /microsoftdocs/entra-docs | filter for devices condition include exclude mode unregistered devices behavior policy applies | a device filter includes or excludes devices by rule, so the policy applies to some devices only
    if c.devices
        .as_ref()
        .is_some_and(|d| member_set(&d.device_filter))
    {
        return Some("conditions.devices.deviceFilter".into());
    }
    if let Some(users) = &c.users {
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessUsers properties includeGuestsOrExternalUsers excludeGuestsOrExternalUsers includeRoles excludeRoles | excludeRoles are role ids out of scope; excludeGuestsOrExternalUsers and excludeUsers GuestsOrExternalUsers take guests out of scope
        if list_set(&users.exclude_roles) {
            return Some("conditions.users.excludeRoles".into());
        }
        if member_set(&users.exclude_guests_or_external_users) {
            return Some("conditions.users.excludeGuestsOrExternalUsers".into());
        }
        if contains_ci(&users.exclude_users, "GuestsOrExternalUsers") {
            return Some("conditions.users.excludeUsers".into());
        }
    }
    None
}

/// Whether the grant requires MFA under its operator.
fn grant_requires_mfa(grant: Option<&GrantControls>, catalog: &StrengthCatalog) -> MfaAnswer {
    let Some(g) = grant else {
        return MfaAnswer::No(NoReason::NoMfaControl);
    };
    let builtin: &[String] = g.built_in_controls.as_deref().unwrap_or(&[]);
    // doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied how policies are combined | a policy with the block grant control stops enforcement and the user is blocked
    if builtin.iter().any(|c| c == "block") {
        return MfaAnswer::No(NoReason::Block);
    }
    let strength = g
        .authentication_strength
        .as_ref()
        .filter(|s| member_set(&Some(*s)))
        .map(|s| (s.id.clone(), resolve(s, catalog)));

    // Every control the grant names, with whether it is MFA by itself.
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessGrantControls builtInControls operator customAuthenticationFactors termsOfUse authenticationStrength | customAuthenticationFactors and termsOfUse are controls required by the policy, beside builtInControls and authenticationStrength
    let mut controls: Vec<(String, bool)> =
        builtin.iter().map(|c| (c.clone(), c == "mfa")).collect();
    if let Some((_, status)) = &strength {
        // doc: /microsoftdocs/entra-docs | authentication strength and require multifactor authentication cannot be used together same policy grant | the built-in Multifactor authentication strength is equivalent to the Require multifactor authentication control
        controls.push((
            "authenticationStrength".into(),
            *status == StrengthStatus::Multifactor,
        ));
    }
    for id in g.custom_authentication_factors.iter().flatten() {
        controls.push((format!("customAuthenticationFactors:{id}"), false));
    }
    for id in g.terms_of_use.iter().flatten() {
        controls.push((format!("termsOfUse:{id}"), false));
    }
    if controls.is_empty() {
        return MfaAnswer::No(NoReason::NoMfaControl);
    }

    // doc: /microsoftdocs/entra-docs | grant controls require all the selected controls require one of the selected controls block access custom controls terms of use | AND requires all selected controls, OR requires one of them
    let is_or = if controls.len() == 1 {
        false
    } else {
        match g.operator.as_deref() {
            Some("AND") => false,
            Some("OR") => true,
            _ => {
                return MfaAnswer::NotEvaluated {
                    condition: "grantControls.operator".into(),
                }
            }
        }
    };
    if is_or {
        if let Some((name, _)) = controls
            .iter()
            .find(|(name, is_mfa)| !is_mfa && name != "authenticationStrength")
        {
            return MfaAnswer::No(NoReason::OrWithOtherControl {
                control: name.clone(),
            });
        }
    } else if builtin.iter().any(|c| c == "mfa") {
        return MfaAnswer::Yes;
    }
    match strength {
        Some((_, StrengthStatus::Multifactor)) => MfaAnswer::Yes,
        Some((id, StrengthStatus::NotMultifactor { combination })) => {
            MfaAnswer::No(NoReason::StrengthNotMultifactor { id, combination })
        }
        Some((id, StrengthStatus::Unknown)) => MfaAnswer::No(NoReason::StrengthUnknown { id }),
        // OR whose every alternative is mfa.
        None if is_or => MfaAnswer::Yes,
        None => MfaAnswer::No(NoReason::NoMfaControl),
    }
}

impl fmt::Display for MfaAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MfaAnswer::Yes => write!(f, "yes: MFA on every sign-in"),
            MfaAnswer::No(reason) => write!(f, "no: {reason}"),
            MfaAnswer::NotEvaluated { condition } => {
                write!(f, "not evaluated: {condition} is set and is not evaluated")
            }
        }
    }
}

impl fmt::Display for NoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NoReason::Disabled => write!(f, "the policy is disabled"),
            NoReason::ReportOnly => write!(f, "the policy is report-only"),
            NoReason::Narrowed { condition } => write!(f, "narrowed by {condition}"),
            NoReason::Block => write!(f, "the policy blocks access"),
            NoReason::NoMfaControl => write!(f, "no grant control requires MFA"),
            NoReason::OrWithOtherControl { control } => {
                write!(f, "OR with {control}, which is not MFA")
            }
            NoReason::StrengthUnknown { id } => write!(
                f,
                "authentication strength {} could not be resolved",
                id.as_deref().unwrap_or("(no id)")
            ),
            NoReason::StrengthNotMultifactor { id, combination } => write!(
                f,
                "authentication strength {} allows {combination}, which is not multifactor",
                id.as_deref().unwrap_or("(no id)")
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn base() -> Value {
        json!({
            "id": "00000000-0000-0000-0000-000000000010",
            "state": "enabled",
            "conditions": {
                "clientAppTypes": ["all"],
                "applications": {"includeApplications": ["All"]},
                "users": {"includeUsers": ["All"]}
            },
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}
        })
    }

    fn with(path: &[&str], value: Value) -> Policy {
        let mut v = base();
        let mut cur = &mut v;
        for k in &path[..path.len() - 1] {
            if cur.get(*k).is_none() {
                cur[*k] = json!({});
            }
            cur = cur.get_mut(*k).unwrap();
        }
        cur[path[path.len() - 1]] = value;
        serde_json::from_value(v).unwrap()
    }

    fn answer(p: &Policy) -> MfaAnswer {
        requires_mfa_on_every_sign_in(p, &StrengthCatalog::new())
    }

    fn narrowed(c: &str) -> MfaAnswer {
        MfaAnswer::No(NoReason::Narrowed {
            condition: c.into(),
        })
    }

    #[test]
    fn base_is_yes() {
        assert_eq!(
            answer(&serde_json::from_value(base()).unwrap()),
            MfaAnswer::Yes
        );
    }

    #[test]
    fn state_twins() {
        assert_eq!(
            answer(&with(
                &["state"],
                json!("enabledForReportingButNotEnforced")
            )),
            MfaAnswer::No(NoReason::ReportOnly)
        );
        assert_eq!(
            answer(&with(&["state"], json!("disabled"))),
            MfaAnswer::No(NoReason::Disabled)
        );
        assert_eq!(
            answer(&with(&["state"], json!("future"))),
            MfaAnswer::NotEvaluated {
                condition: "state".into()
            }
        );
    }

    #[test]
    fn each_narrowing_condition_has_a_fail_twin() {
        let cases: Vec<(Vec<&str>, Value, &str)> = vec![
            (
                vec!["conditions", "applications", "includeUserActions"],
                json!(["urn:user:registersecurityinfo"]),
                "conditions.applications.includeUserActions",
            ),
            (
                vec!["conditions", "applications", "includeApplications"],
                json!(["00000000-0000-0000-0000-000000000080"]),
                "conditions.applications.includeApplications",
            ),
            (
                vec!["conditions", "applications", "excludeApplications"],
                json!(["00000000-0000-0000-0000-000000000080"]),
                "conditions.applications.excludeApplications",
            ),
            (
                vec!["conditions", "applications", "applicationFilter"],
                json!({"mode": "exclude", "rule": "x"}),
                "conditions.applications.applicationFilter",
            ),
            (
                vec!["conditions", "signInRiskLevels"],
                json!(["high"]),
                "conditions.signInRiskLevels",
            ),
            (
                vec!["conditions", "userRiskLevels"],
                json!(["high"]),
                "conditions.userRiskLevels",
            ),
            (
                vec!["conditions", "locations"],
                json!({"includeLocations": ["AllTrusted"]}),
                "conditions.locations.includeLocations",
            ),
            (
                vec!["conditions", "locations"],
                json!({"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]}),
                "conditions.locations.excludeLocations",
            ),
            (
                vec!["conditions", "clientAppTypes"],
                json!(["browser"]),
                "conditions.clientAppTypes",
            ),
            (
                vec!["conditions", "platforms"],
                json!({"includePlatforms": ["android"]}),
                "conditions.platforms.includePlatforms",
            ),
            (
                vec!["conditions", "platforms"],
                json!({"includePlatforms": ["all"], "excludePlatforms": ["linux"]}),
                "conditions.platforms.excludePlatforms",
            ),
            (
                vec!["conditions", "devices"],
                json!({"deviceFilter": {"mode": "exclude", "rule": "device.trustType -eq \"ServerAD\""}}),
                "conditions.devices.deviceFilter",
            ),
            (
                vec!["conditions", "users", "excludeRoles"],
                json!(["00000000-0000-0000-0000-000000000070"]),
                "conditions.users.excludeRoles",
            ),
            (
                vec!["conditions", "users", "excludeGuestsOrExternalUsers"],
                json!({"guestOrExternalUserTypes": "internalGuest"}),
                "conditions.users.excludeGuestsOrExternalUsers",
            ),
            (
                vec!["conditions", "users", "excludeUsers"],
                json!(["GuestsOrExternalUsers"]),
                "conditions.users.excludeUsers",
            ),
        ];
        for (path, value, expected) in cases {
            assert_eq!(
                answer(&with(&path, value)),
                narrowed(expected),
                "{expected}"
            );
        }
    }

    #[test]
    fn all_values_and_scope_members_do_not_narrow() {
        // Pass twins: "all" forms, and user/group scope (not part of this question).
        let cases: Vec<(Vec<&str>, Value)> = vec![
            (
                vec!["conditions", "locations"],
                json!({"includeLocations": ["All"]}),
            ),
            (
                vec!["conditions", "platforms"],
                json!({"includePlatforms": ["all"]}),
            ),
            (
                vec!["conditions", "users", "excludeUsers"],
                json!(["00000000-0000-0000-0000-000000000050"]),
            ),
            (
                vec!["conditions", "users", "excludeGroups"],
                json!(["00000000-0000-0000-0000-000000000060"]),
            ),
            (
                vec!["conditions", "users", "includeUsers"],
                json!(["00000000-0000-0000-0000-000000000050"]),
            ),
            (vec!["conditions", "signInRiskLevels"], json!([])),
            (
                vec!["conditions", "applications", "applicationFilter"],
                Value::Null,
            ),
        ];
        for (path, value) in cases {
            assert_eq!(
                answer(&with(&path, value.clone())),
                MfaAnswer::Yes,
                "{path:?} {value}"
            );
        }
    }

    #[test]
    fn unevaluated_members_twins() {
        for (path, value, expected) in [
            (
                vec!["conditions", "insiderRiskLevels"],
                json!("elevated"),
                "conditions.insiderRiskLevels",
            ),
            (
                vec!["conditions", "servicePrincipalRiskLevels"],
                json!(["high"]),
                "conditions.servicePrincipalRiskLevels",
            ),
            (
                vec!["conditions", "authenticationFlows"],
                json!({"transferMethods": "deviceCodeFlow"}),
                "conditions.authenticationFlows",
            ),
            (
                vec!["conditions", "fooConditions"],
                json!(["x"]),
                "conditions.fooConditions",
            ),
            (
                vec!["grantControls", "fooGrant"],
                json!(["x"]),
                "grantControls.fooGrant",
            ),
        ] {
            assert_eq!(
                answer(&with(&path, value)),
                MfaAnswer::NotEvaluated {
                    condition: expected.into()
                }
            );
            // Pass twin: the same member, unset.
            assert_eq!(answer(&with(&path, Value::Null)), MfaAnswer::Yes);
        }
    }

    #[test]
    fn grant_twins() {
        let g = |v: Value| answer(&with(&["grantControls"], v));
        assert_eq!(
            g(json!({"operator": "AND", "builtInControls": ["mfa", "compliantDevice"]})),
            MfaAnswer::Yes
        );
        assert_eq!(
            g(json!({"operator": "OR", "builtInControls": ["mfa", "compliantDevice"]})),
            MfaAnswer::No(NoReason::OrWithOtherControl {
                control: "compliantDevice".into()
            })
        );
        assert_eq!(
            g(
                json!({"operator": "OR", "builtInControls": ["mfa"], "termsOfUse": ["00000000-0000-0000-0000-000000000040"]})
            ),
            MfaAnswer::No(NoReason::OrWithOtherControl {
                control: "termsOfUse:00000000-0000-0000-0000-000000000040".into()
            })
        );
        assert_eq!(
            g(
                json!({"operator": "OR", "builtInControls": ["mfa"], "customAuthenticationFactors": ["00000000-0000-0000-0000-000000000041"]})
            ),
            MfaAnswer::No(NoReason::OrWithOtherControl {
                control: "customAuthenticationFactors:00000000-0000-0000-0000-000000000041".into()
            })
        );
        assert_eq!(
            g(json!({"operator": "OR", "builtInControls": ["block"]})),
            MfaAnswer::No(NoReason::Block)
        );
        assert_eq!(
            g(json!({"operator": "OR", "builtInControls": ["compliantDevice"]})),
            MfaAnswer::No(NoReason::NoMfaControl)
        );
        assert_eq!(g(Value::Null), MfaAnswer::No(NoReason::NoMfaControl));
        assert_eq!(
            g(json!({"builtInControls": ["mfa", "compliantDevice"]})),
            MfaAnswer::NotEvaluated {
                condition: "grantControls.operator".into()
            }
        );
    }

    #[test]
    fn strength_twins() {
        let g = |s: Value| {
            answer(&with(
                &["grantControls"],
                json!({"operator": "OR", "builtInControls": [], "authenticationStrength": s}),
            ))
        };
        assert_eq!(
            g(
                json!({"id": "00000000-0000-0000-0000-000000000004", "allowedCombinations": ["windowsHelloForBusiness", "fido2", "x509CertificateMultiFactor"]})
            ),
            MfaAnswer::Yes
        );
        assert_eq!(
            g(
                json!({"id": "00000000-0000-0000-0000-000000000005", "allowedCombinations": ["fido2", "password"]})
            ),
            MfaAnswer::No(NoReason::StrengthNotMultifactor {
                id: Some("00000000-0000-0000-0000-000000000005".into()),
                combination: "password".into()
            })
        );
        assert_eq!(
            g(json!({"id": "00000000-0000-0000-0000-000000000006"})),
            MfaAnswer::No(NoReason::StrengthUnknown {
                id: Some("00000000-0000-0000-0000-000000000006".into())
            })
        );
    }

    #[test]
    fn session_controls_do_not_change_the_answer() {
        let p = with(
            &["sessionControls"],
            json!({"signInFrequency": {"isEnabled": true, "frequencyInterval": "everyTime", "authenticationType": "primaryAndSecondaryAuthentication"}}),
        );
        assert_eq!(answer(&p), MfaAnswer::Yes);
    }

    #[test]
    fn display_is_separate_from_data() {
        assert_eq!(
            narrowed("conditions.clientAppTypes").to_string(),
            "no: narrowed by conditions.clientAppTypes"
        );
    }
}
