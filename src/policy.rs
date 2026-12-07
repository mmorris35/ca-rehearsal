//! Graph `conditionalAccessPolicy` model (v1.0, plus the beta members the docs show).
//!
//! Every object keeps the members it does not model in an `extra` map (serde flatten), so nothing
//! is dropped. Whether an unmodelled or unevaluated member changes an answer is decided by
//! [`crate::gate`], never here.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Members a type does not model, kept as they came.
pub type Extra = BTreeMap<String, Value>;

/// One `conditionalAccessPolicy`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessPolicy resource type properties state conditions grantControls sessionControls | a policy has id, displayName, state, conditions, grantControls, sessionControls, createdDateTime, modifiedDateTime, templateId
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Kept as text so an unknown future state is visible; see [`Policy::state_kind`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_date_time: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_date_time: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template_id: Option<Value>,
    #[serde(default)]
    pub conditions: Conditions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_controls: Option<GrantControls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_controls: Option<SessionControls>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// The policy state, read from [`Policy::state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyState {
    Enabled,
    Disabled,
    ReportOnly,
    /// Missing or a value the docs do not list.
    Unknown,
}

impl Policy {
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessPolicy resource type properties state conditions grantControls sessionControls | state is one of enabled, disabled, enabledForReportingButNotEnforced
    pub fn state_kind(&self) -> PolicyState {
        match self.state.as_deref() {
            Some("enabled") => PolicyState::Enabled,
            Some("disabled") => PolicyState::Disabled,
            Some("enabledForReportingButNotEnforced") => PolicyState::ReportOnly,
            _ => PolicyState::Unknown,
        }
    }
}

/// `conditionalAccessConditionSet`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessConditionSet resource type properties | members: applications, authenticationFlows, clientApplications, clientAppTypes, devices, locations, platforms, servicePrincipalRiskLevels, signInRiskLevels, userRiskLevels, users, insiderRiskLevels
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Conditions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applications: Option<Applications>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Users>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_app_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platforms: Option<Platforms>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locations: Option<Locations>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Devices>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_risk_levels: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_risk_levels: Option<Vec<String>>,
    /// Modelled, not evaluated (see data/evaluated_conditions.json).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_principal_risk_levels: Option<Value>,
    /// Modelled, not evaluated. A flags string in the docs (`minor`, `moderate`, `elevated`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insider_risk_levels: Option<Value>,
    /// Modelled, not evaluated. `conditionalAccessAuthenticationFlows` (transferMethods).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_flows: Option<Value>,
    /// Modelled, not evaluated. Workload identities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_applications: Option<Value>,
    /// Beta, modelled, not evaluated.
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | beta conditionalAccessConditionSet deviceStates agentIdRiskLevels clientApplications properties | beta adds agentIdRiskLevels to the condition set
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id_risk_levels: Option<Value>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessApplications`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | includeApplications holds appIds, All, Office365 or MicrosoftAdminPortals; excludeApplications appIds or the same suites; applicationFilter is a conditionalAccessFilter; includeUserActions holds user action urns
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Applications {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_applications: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_applications: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_user_actions: Option<Vec<String>>,
    /// Modelled, not evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_authentication_context_class_references: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_filter: Option<Filter>,
    /// Beta, modelled, not evaluated (agent identities).
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | beta conditionalAccessConditionSet deviceStates agentIdRiskLevels clientApplications properties | beta adds agentIdServicePrincipalFilter, includeAgentIdServicePrincipals and excludeAgentIdServicePrincipals to conditionalAccessApplications
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id_service_principal_filter: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_agent_id_service_principals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_agent_id_service_principals: Option<Value>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessFilter` (used by applicationFilter and deviceFilter).
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessDevices deviceFilter mode rule conditionalAccessFilter | mode is include or exclude; rule uses the dynamic membership rule syntax
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Filter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessUsers`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessUsers properties includeGuestsOrExternalUsers excludeGuestsOrExternalUsers includeRoles excludeRoles | include/exclude users, groups, roles, and guests or external users; includeUsers may be None, All or GuestsOrExternalUsers; excludeUsers may hold GuestsOrExternalUsers
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Users {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_users: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_users: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_roles: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_roles: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_guests_or_external_users: Option<GuestsOrExternalUsers>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_guests_or_external_users: Option<GuestsOrExternalUsers>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessGuestsOrExternalUsers`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessUsers properties includeGuestsOrExternalUsers excludeGuestsOrExternalUsers includeRoles excludeRoles | guestOrExternalUserTypes is a multi-valued property (internalGuest, b2bCollaborationGuest, ...); externalTenants is all tenants or a list of tenant ids
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestsOrExternalUsers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_or_external_user_types: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_tenants: Option<Value>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessPlatforms`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessPlatforms includePlatforms excludePlatforms conditionalAccessDevicePlatform values | values: android, iOS, windows, windowsPhone, macOS, linux, all, unknownFutureValue
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Platforms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_platforms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_platforms: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessLocations`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessLocations includeLocations excludeLocations AllTrusted named location ids | includeLocations holds location ids, All or AllTrusted; excludeLocations holds location ids
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Locations {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_locations: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_locations: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessDevices`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessDevices deviceFilter mode rule conditionalAccessFilter | the devices condition has one member, deviceFilter
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Devices {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_filter: Option<Filter>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessGrantControls`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessGrantControls builtInControls operator customAuthenticationFactors termsOfUse authenticationStrength | members: builtInControls (block, mfa, compliantDevice, domainJoinedDevice, approvedApplication, compliantApplication, passwordChange, unknownFutureValue, riskRemediation), customAuthenticationFactors, operator (AND, OR), termsOfUse, and the authenticationStrength relationship
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantControls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_in_controls: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_authentication_factors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_use: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_strength: Option<StrengthRef>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// The `authenticationStrength` a grant points at. A Get policy response expands it, with
/// `allowedCombinations`; a caller may also resolve it by id through a [`crate::StrengthCatalog`].
// doc: /microsoftgraph/microsoft-graph-docs-contrib | get conditionalAccessPolicy response grantControls authenticationStrength allowedCombinations expand | the Get policy example returns grantControls.authenticationStrength with id, displayName, policyType, requirementsSatisfied and allowedCombinations
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StrengthRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_combinations: Option<Vec<String>>,
    /// Metadata of the strength object (policyType, dates, ...). Not gated: it describes the
    /// strength, it is not a grant member.
    #[serde(flatten)]
    pub extra: Extra,
}

/// `conditionalAccessSessionControls`. None of these changes the answers (see
/// [`crate::mfa`]); they are modelled so an unknown session member can be told apart.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessPolicy resource type properties state conditions grantControls sessionControls | v1.0 session members: applicationEnforcedRestrictions, cloudAppSecurity, disableResilienceDefaults, persistentBrowser, signInFrequency
// doc: /microsoftgraph/microsoft-graph-docs-contrib | beta conditionalAccessSessionControls continuousAccessEvaluation secureSignInSession globalSecureAccessFilteringProfile networkAccessSecurity | beta adds continuousAccessEvaluation and globalSecureAccessFilteringProfile
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionControls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_enforced_restrictions: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_app_security: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_resilience_defaults: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_browser: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_frequency: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuous_access_evaluation: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_secure_access_filtering_profile: Option<Value>,
    #[serde(flatten)]
    pub extra: Extra,
}

/// A member is "set" when it is present and not null, `[]`, `{}` or `""`. An object whose only
/// members are OData annotations (keys containing `@`) counts as `{}`.
pub fn is_set(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => map.keys().any(|k| !is_annotation(k)),
        Value::String(s) => !s.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// OData annotations such as `@odata.type` or `authenticationStrength@odata.context`.
pub fn is_annotation(key: &str) -> bool {
    key.contains('@')
}

/// Whether an optional list member is set.
pub fn list_set(list: &Option<Vec<String>>) -> bool {
    list.as_ref().is_some_and(|l| !l.is_empty())
}

/// Whether an optional modelled member is set, judged on its JSON form.
pub fn member_set<T: Serialize>(member: &Option<T>) -> bool {
    match member {
        None => false,
        Some(m) => serde_json::to_value(m).map(|v| is_set(&v)).unwrap_or(true),
    }
}

/// Whether `list` holds `value`, ignoring ASCII case.
pub fn contains_ci(list: &Option<Vec<String>>, value: &str) -> bool {
    list.as_ref()
        .is_some_and(|l| l.iter().any(|x| x.eq_ignore_ascii_case(value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_members_are_captured_at_every_level() {
        let p: Policy = serde_json::from_value(json!({
            "id": "00000000-0000-0000-0000-000000000010",
            "state": "enabled",
            "futureTop": 1,
            "conditions": {
                "fooConditions": ["x"],
                "users": {"fooUsers": ["x"]},
                "applications": {"fooApps": ["x"]},
                "devices": {"deviceFilter": {"mode": "include", "rule": "r", "fooFilter": 1}}
            },
            "grantControls": {"operator": "OR", "fooGrant": ["x"]},
            "sessionControls": {"fooSession": {"isEnabled": true}}
        }))
        .unwrap();
        assert!(p.extra.contains_key("futureTop"));
        assert!(p.conditions.extra.contains_key("fooConditions"));
        assert!(p
            .conditions
            .users
            .as_ref()
            .unwrap()
            .extra
            .contains_key("fooUsers"));
        assert!(p
            .conditions
            .applications
            .as_ref()
            .unwrap()
            .extra
            .contains_key("fooApps"));
        let filter = p
            .conditions
            .devices
            .as_ref()
            .unwrap()
            .device_filter
            .as_ref()
            .unwrap();
        assert!(filter.extra.contains_key("fooFilter"));
        assert!(p
            .grant_controls
            .as_ref()
            .unwrap()
            .extra
            .contains_key("fooGrant"));
        assert!(p
            .session_controls
            .as_ref()
            .unwrap()
            .extra
            .contains_key("fooSession"));
    }

    #[test]
    fn set_means_present_and_not_empty() {
        // Twins: each empty form is unset, each non-empty form is set.
        for v in [
            json!(null),
            json!([]),
            json!({}),
            json!(""),
            json!({"@odata.type": "x"}),
        ] {
            assert!(!is_set(&v), "{v}");
        }
        for v in [
            json!(["x"]),
            json!({"a": 1}),
            json!("x"),
            json!(false),
            json!(0),
        ] {
            assert!(is_set(&v), "{v}");
        }
    }

    #[test]
    fn state_kind_reads_the_three_documented_states() {
        let mut p = Policy::default();
        for (s, k) in [
            ("enabled", PolicyState::Enabled),
            ("disabled", PolicyState::Disabled),
            ("enabledForReportingButNotEnforced", PolicyState::ReportOnly),
            ("somethingNew", PolicyState::Unknown),
        ] {
            p.state = Some(s.to_string());
            assert_eq!(p.state_kind(), k);
        }
    }
}
