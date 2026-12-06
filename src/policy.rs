//! Serde model of a Conditional Access policy as returned by
//! `GET /identity/conditionalAccess/policies` (Microsoft Graph v1.0).
//!
//! Field names come from the Microsoft Graph v1.0 resource docs, looked up through Context7
//! (library `/microsoftgraph/microsoft-graph-docs-contrib`):
//! - query "conditionalAccessPolicy resource properties state conditions grantControls
//!   sessionControls v1.0" (resources/conditionalaccesspolicy.md);
//! - query "conditionalAccessConditionSet users applications clientAppTypes platforms locations
//!   devices deviceFilter signInRiskLevels userRiskLevels properties"
//!   (resources/conditionalaccessconditionset.md, conditionalaccessdevices.md);
//! - query "conditionalAccessUsers properties includeGuestsOrExternalUsers
//!   excludeGuestsOrExternalUsers; conditionalAccessApplications includeUserActions
//!   excludeApplications; conditionalAccessFilter mode rule";
//! - query "conditionalAccessLocations includeLocations excludeLocations;
//!   conditionalAccessPlatforms includePlatforms excludePlatforms values;
//!   conditionalAccessGuestsOrExternalUsers guestOrExternalUserTypes";
//! - query "conditionalAccessGrantControls operator builtInControls authenticationStrength
//!   allowedCombinations" (resources/conditionalaccessgrantcontrols.md);
//! - query "get conditionalAccessPolicy response grantControls authenticationStrength@odata.context
//!   authenticationStrength id displayName allowedCombinations" (api/conditionalaccesspolicy-get.md).
//!
//! Every struct tolerates unknown fields (no `deny_unknown_fields`) and every field has a
//! default, because Graph adds properties over time. Graph returns explicit `null` for unset
//! collections and objects (see the get-policy example: `"platforms": null`), so collections
//! read `null` as empty.

use serde::{Deserialize, Deserializer, Serialize};

/// Reads JSON `null` as the type's default (an empty collection or string).
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// `conditionalAccessPolicy`. `state` is one of `enabled`, `disabled`,
/// `enabledForReportingButNotEnforced` (kept as a string so new values parse).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Policy {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub display_name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub state: String,
    #[serde(deserialize_with = "null_as_default")]
    pub conditions: Conditions,
    pub grant_controls: Option<GrantControls>,
    /// `conditionalAccessSessionControls`, kept as raw JSON.
    pub session_controls: Option<serde_json::Value>,
}

/// `conditionalAccessConditionSet`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Conditions {
    pub users: Option<Users>,
    pub applications: Option<Applications>,
    /// `all`, `browser`, `mobileAppsAndDesktopClients`, `exchangeActiveSync`, `easSupported`, `other`.
    #[serde(deserialize_with = "null_as_default")]
    pub client_app_types: Vec<String>,
    pub platforms: Option<Platforms>,
    pub locations: Option<Locations>,
    pub devices: Option<Devices>,
    /// `low`, `medium`, `high`, `hidden`, `none`, `unknownFutureValue`.
    #[serde(deserialize_with = "null_as_default")]
    pub sign_in_risk_levels: Vec<String>,
    /// `low`, `medium`, `high`, `hidden`, `none`, `unknownFutureValue`.
    #[serde(deserialize_with = "null_as_default")]
    pub user_risk_levels: Vec<String>,
}

/// `conditionalAccessUsers`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Users {
    /// User ids, `None`, `All` or `GuestsOrExternalUsers`.
    #[serde(deserialize_with = "null_as_default")]
    pub include_users: Vec<String>,
    /// User ids and/or `GuestsOrExternalUsers`.
    #[serde(deserialize_with = "null_as_default")]
    pub exclude_users: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub include_groups: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub exclude_groups: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub include_roles: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub exclude_roles: Vec<String>,
    pub include_guests_or_external_users: Option<GuestsOrExternalUsers>,
    pub exclude_guests_or_external_users: Option<GuestsOrExternalUsers>,
}

/// `conditionalAccessGuestsOrExternalUsers`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GuestsOrExternalUsers {
    /// Multi-valued, comma-separated: `none`, `internalGuest`, `b2bCollaborationGuest`,
    /// `b2bCollaborationMember`, `b2bDirectConnectUser`, `otherExternalUser`, `serviceProvider`.
    #[serde(deserialize_with = "null_as_default")]
    pub guest_or_external_user_types: String,
    /// `conditionalAccessExternalTenants`, kept as raw JSON.
    pub external_tenants: Option<serde_json::Value>,
}

/// `conditionalAccessApplications`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Applications {
    /// App ids, `All`, `Office365` or `MicrosoftAdminPortals`.
    #[serde(deserialize_with = "null_as_default")]
    pub include_applications: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub exclude_applications: Vec<String>,
    /// `urn:user:registersecurityinfo`, `urn:user:registerdevice`.
    #[serde(deserialize_with = "null_as_default")]
    pub include_user_actions: Vec<String>,
    pub application_filter: Option<Filter>,
}

/// `conditionalAccessPlatforms`: `android`, `iOS`, `windows`, `windowsPhone`, `macOS`, `linux`, `all`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Platforms {
    #[serde(deserialize_with = "null_as_default")]
    pub include_platforms: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub exclude_platforms: Vec<String>,
}

/// `conditionalAccessLocations`: location ids, `All` or `AllTrusted`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Locations {
    #[serde(deserialize_with = "null_as_default")]
    pub include_locations: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub exclude_locations: Vec<String>,
}

/// `conditionalAccessDevices`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Devices {
    pub device_filter: Option<Filter>,
}

/// `conditionalAccessFilter`: `mode` is `include` or `exclude`; `rule` is the rule text.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Filter {
    #[serde(deserialize_with = "null_as_default")]
    pub mode: String,
    #[serde(deserialize_with = "null_as_default")]
    pub rule: String,
}

/// `conditionalAccessGrantControls`. `operator` is `AND` or `OR`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GrantControls {
    #[serde(deserialize_with = "null_as_default")]
    pub operator: String,
    /// `block`, `mfa`, `compliantDevice`, `domainJoinedDevice`, `approvedApplication`,
    /// `compliantApplication`, `passwordChange`, `riskRemediation`, ...
    #[serde(deserialize_with = "null_as_default")]
    pub built_in_controls: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub custom_authentication_factors: Vec<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub terms_of_use: Vec<String>,
    /// The `authenticationStrength` relationship. Graph expands it on GET policy; when only the
    /// id is present the caller passes the strength list separately.
    pub authentication_strength: Option<PolicyStrength>,
}

/// The `authenticationStrength` object inside `grantControls`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PolicyStrength {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub display_name: String,
    /// Present when Graph expanded the strength; `None` when only the id came back.
    pub allowed_combinations: Option<Vec<String>>,
}

/// `authenticationStrengthPolicy` (from `GET /policies/authenticationStrengthPolicies`).
/// Context7 `/microsoftgraph/microsoft-graph-docs-contrib`, query "authenticationMethodModes enum
/// values list authenticationStrengthPolicy properties allowedCombinations policyType
/// requirementsSatisfied" (resources/authenticationstrengthpolicy.md).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct StrengthPolicy {
    #[serde(deserialize_with = "null_as_default")]
    pub id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub display_name: String,
    /// `builtIn`, `custom`.
    #[serde(deserialize_with = "null_as_default")]
    pub policy_type: String,
    /// `none`, `mfa`.
    #[serde(deserialize_with = "null_as_default")]
    pub requirements_satisfied: String,
    /// Each entry is one combination: one or more `authenticationMethodModes`, comma-separated.
    #[serde(deserialize_with = "null_as_default")]
    pub allowed_combinations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kills the mutant that drops `null_as_default` (Graph sends `"platforms": null` and
    /// `"signInRiskLevels": null`) and the mutant that adds `deny_unknown_fields`.
    #[test]
    fn parses_nulls_and_unknown_fields() {
        let p: Policy = serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000001","state":"enabled",
                "templateId":null,"futureField":{"x":1},
                "conditions":{"platforms":null,"signInRiskLevels":null,"clientAppTypes":["all"],
                  "users":{"includeUsers":["All"],"excludeRoles":null}},
                "grantControls":{"operator":"OR","builtInControls":["mfa"],
                  "authenticationStrength":null},
                "sessionControls":{"signInFrequency":{"isEnabled":true}}}"#,
        )
        .unwrap();
        assert!(p.conditions.platforms.is_none());
        assert!(p.conditions.sign_in_risk_levels.is_empty());
        assert!(p.conditions.users.unwrap().exclude_roles.is_empty());
        assert!(p.session_controls.is_some());
    }
}
