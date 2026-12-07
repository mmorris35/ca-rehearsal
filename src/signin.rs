//! Question 2: what do the policies require for one sign-in case?
//!
//! Every policy is evaluated on its own, then the enabled policies that apply are combined. There
//! is no order and no first match: the trace is sorted by policy id for display only.

use crate::device_filter::{self, DeviceAttributes};
use crate::gate;
use crate::policy::{
    contains_ci, list_set, member_set, GrantControls, GuestsOrExternalUsers, Policy, PolicyState,
};
use crate::strength::{resolve, StrengthCatalog, StrengthStatus};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;

/// The location id of "All Compliant Network locations".
// doc: /microsoftdocs/entra-docs | compliant network check Conditional Access policy Graph location id AllCompliantNetworkLocations exclude | policies that use the compliant network condition reference location id 3d46dbda-8382-466a-856d-eb00cbc6b910 in includeLocations or excludeLocations
pub const COMPLIANT_NETWORK_LOCATION_ID: &str = "3d46dbda-8382-466a-856d-eb00cbc6b910";

/// The device the sign-in comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DeviceState {
    Compliant,
    ManagedNotCompliant,
    Unmanaged,
}

/// One sign-in to evaluate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInCase {
    /// An application (client) id, or `All` for "every application".
    pub application: String,
    /// `browser`, `mobileAppsAndDesktopClients`, `exchangeActiveSync` or `other`.
    pub client_app_type: String,
    /// A conditionalAccessDevicePlatform value, or any other text for an unknown platform.
    pub platform: String,
    pub device_state: DeviceState,
    /// The named location id the sign-in comes from; `None` when it matches no named location.
    #[serde(default)]
    pub location: Option<String>,
    /// Whether the location counts as trusted; `None` when the case does not say.
    #[serde(default)]
    pub trusted_location: Option<bool>,
    /// Whether the sign-in came through the compliant network; `None` when the case does not say.
    #[serde(default)]
    pub compliant_network: Option<bool>,
    #[serde(default)]
    pub sign_in_risk: Option<String>,
    #[serde(default)]
    pub user_risk: Option<String>,
    /// Device attributes for device filter rules; `None` when the case has none.
    #[serde(default)]
    pub device_attributes: Option<DeviceAttributes>,
}

/// The account signing in. Groups are transitive; roles are ACTIVE role template ids.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub id: String,
    /// A guest or external user of any kind.
    #[serde(default)]
    pub guest: bool,
    /// Its conditionalAccessGuestOrExternalUserTypes value, when known.
    #[serde(default)]
    pub guest_type: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// How the account came into the policy's scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Via {
    AllUsers,
    User {
        id: String,
    },
    Group {
        id: String,
    },
    Role {
        id: String,
    },
    GuestType {
        #[serde(rename = "guestType")]
        guest_type: String,
    },
}

/// What kind of exclusion took the account out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExclusionKind {
    User,
    Group,
    Role,
    GuestType,
}

/// Why a policy does not apply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "camelCase")]
pub enum NotApplying {
    Exclusion {
        kind: ExclusionKind,
        id: String,
    },
    Condition {
        condition: String,
        #[serde(rename = "policyValue")]
        policy_value: Value,
        #[serde(rename = "caseValue")]
        case_value: Value,
    },
}

/// One control a grant names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Control {
    Mfa,
    Device {
        name: String,
    },
    Block,
    AuthenticationStrength {
        id: Option<String>,
        /// `None` when the strength could not be resolved.
        multifactor: Option<bool>,
    },
    Other {
        member: String,
        value: String,
    },
}

/// What a policy demands, as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDemand {
    pub operator: Option<String>,
    pub controls: Vec<Control>,
}

/// The result for one policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyResult {
    Applies { via: Via, grant: GrantDemand },
    DoesNotApply(NotApplying),
    NotEvaluated { condition: String },
}

/// A policy id with its result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyTrace {
    pub id: String,
    pub result: PolicyResult,
}

/// The combined outcome over the enabled policies that apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Blocked,
    MfaPlusDevice,
    MfaOnly,
    DeviceOnly,
    NothingRequired,
    NotEvaluated {
        #[serde(rename = "policyId")]
        policy_id: String,
        condition: String,
    },
}

/// Question 2's answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evaluation {
    /// Enabled policies (and policies whose state is unknown), sorted by id.
    pub policies: Vec<PolicyTrace>,
    /// Report-only policies, sorted by id. They never change the outcome.
    pub report_only: Vec<PolicyTrace>,
    /// Disabled policy ids, sorted.
    pub disabled: Vec<String>,
    pub outcome: Outcome,
}

/// Question 2 for one sign-in case.
// doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied how policies are combined | multiple policies can apply at once and all applicable policies must be satisfied; there is no precedence between them
pub fn evaluate(
    policies: &[Policy],
    case: &SignInCase,
    account: &Account,
    catalog: &StrengthCatalog,
) -> Evaluation {
    let mut sorted: Vec<&Policy> = policies.iter().collect();
    sorted.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    let mut enforced = Vec::new();
    let mut report_only = Vec::new();
    let mut disabled = Vec::new();
    for p in sorted {
        // doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied how policies are combined | phase 1 runs for enabled and report-only policies; phase 2 (enforcement) runs for enabled policies only
        match p.state_kind() {
            PolicyState::Disabled => disabled.push(p.id.clone()),
            PolicyState::ReportOnly => report_only.push(PolicyTrace {
                id: p.id.clone(),
                result: applicability(p, case, account, catalog),
            }),
            PolicyState::Enabled => enforced.push((p, applicability(p, case, account, catalog))),
            PolicyState::Unknown => enforced.push((
                p,
                PolicyResult::NotEvaluated {
                    condition: "state".into(),
                },
            )),
        }
    }
    let outcome = combine(&enforced, case, catalog);
    Evaluation {
        policies: enforced
            .into_iter()
            .map(|(p, result)| PolicyTrace {
                id: p.id.clone(),
                result,
            })
            .collect(),
        report_only,
        disabled,
        outcome,
    }
}

/// One condition's verdict.
enum Step {
    Pass,
    Fail(NotApplying),
    Unknown(String),
}

fn condition_fail(condition: &str, policy_value: Value, case_value: Value) -> Step {
    Step::Fail(NotApplying::Condition {
        condition: condition.into(),
        policy_value,
        case_value,
    })
}

/// Whether one policy applies to the case, regardless of its state.
pub fn applicability(
    policy: &Policy,
    case: &SignInCase,
    account: &Account,
    catalog: &StrengthCatalog,
) -> PolicyResult {
    if let Some(condition) = gate::unevaluated_member(policy) {
        return PolicyResult::NotEvaluated { condition };
    }
    let (user_step, via) = users(policy, account);
    let steps = [
        user_step,
        applications(policy, case),
        client_app_types(policy, case),
        platforms(policy, case),
        locations(policy, case),
        device_filter(policy, case),
        risk(
            &policy.conditions.sign_in_risk_levels,
            "conditions.signInRiskLevels",
            &case.sign_in_risk,
        ),
        risk(
            &policy.conditions.user_risk_levels,
            "conditions.userRiskLevels",
            &case.user_risk,
        ),
    ];
    // Nothing becomes coverage by default: a condition the case cannot decide makes the whole
    // policy NotEvaluated, even when another condition fails.
    let mut fail = None;
    for s in steps {
        match s {
            Step::Unknown(condition) => return PolicyResult::NotEvaluated { condition },
            Step::Fail(r) => {
                if fail.is_none() {
                    fail = Some(r);
                }
            }
            Step::Pass => {}
        }
    }
    if let Some(r) = fail {
        return PolicyResult::DoesNotApply(r);
    }
    match via {
        Some(via) => PolicyResult::Applies {
            via,
            grant: demand(policy.grant_controls.as_ref(), catalog),
        },
        // users() returns Pass only with a via.
        None => PolicyResult::NotEvaluated {
            condition: "conditions.users".into(),
        },
    }
}

/// Whether a guest selector matches the account: `Some(type)` when it does, `None` when it does
/// not, `Err(())` when the account lacks the data.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessExternalTenants membershipKind all enumerated conditionalAccessAllExternalTenants JSON example guestOrExternalUserTypes comma separated | guestOrExternalUserTypes is multi-valued; externalTenants is membershipKind all, or enumerated tenant ids
fn guest_selector(sel: &GuestsOrExternalUsers, account: &Account) -> Result<Option<String>, ()> {
    if !account.guest {
        return Ok(None);
    }
    let types: Vec<&str> = sel
        .guest_or_external_user_types
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    let Some(guest_type) = &account.guest_type else {
        return Err(());
    };
    if !types.iter().any(|t| t == guest_type) {
        return Ok(None);
    }
    match &sel.external_tenants {
        None => Ok(Some(guest_type.clone())),
        Some(t) if t.get("membershipKind").and_then(Value::as_str) == Some("all") => {
            Ok(Some(guest_type.clone()))
        }
        // Enumerated tenants: the account does not carry its home tenant.
        Some(_) => Err(()),
    }
}

fn users(policy: &Policy, account: &Account) -> (Step, Option<Via>) {
    let default_users = Default::default();
    let u = policy.conditions.users.as_ref().unwrap_or(&default_users);
    let excluded = |kind: ExclusionKind, id: &str| {
        (
            Step::Fail(NotApplying::Exclusion {
                kind,
                id: id.to_string(),
            }),
            None,
        )
    };
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessUsers properties includeGuestsOrExternalUsers excludeGuestsOrExternalUsers includeRoles excludeRoles | included users, groups and roles are in scope unless explicitly excluded
    for id in u.exclude_users.iter().flatten() {
        if id == &account.id {
            return excluded(ExclusionKind::User, id.as_str());
        }
        if id == "GuestsOrExternalUsers" && account.guest {
            return excluded(ExclusionKind::GuestType, id.as_str());
        }
    }
    // doc: /microsoftdocs/entra-docs | Conditional Access users assignment directory roles active assignment eligible PIM guest or external users types exclude | groups apply to nested users; directory roles apply to users actively assigned a built-in role
    for id in u.exclude_groups.iter().flatten() {
        if account.groups.contains(id) {
            return excluded(ExclusionKind::Group, id.as_str());
        }
    }
    for id in u.exclude_roles.iter().flatten() {
        if account.roles.contains(id) {
            return excluded(ExclusionKind::Role, id.as_str());
        }
    }
    if let Some(sel) = &u.exclude_guests_or_external_users {
        if member_set(&Some(sel)) {
            match guest_selector(sel, account) {
                Ok(Some(t)) => return excluded(ExclusionKind::GuestType, t.as_str()),
                Ok(None) => {}
                Err(()) => {
                    return (
                        Step::Unknown("conditions.users.excludeGuestsOrExternalUsers".into()),
                        None,
                    )
                }
            }
        }
    }
    // doc: /microsoftdocs/entra-docs | Conditional Access users assignment directory roles active assignment eligible PIM guest or external users types exclude | All users means all users in the directory, including B2B guests
    let include_users = u.include_users.as_deref().unwrap_or(&[]);
    if include_users.iter().any(|x| x == "All") {
        return (Step::Pass, Some(Via::AllUsers));
    }
    if include_users.iter().any(|x| x == &account.id) {
        return (
            Step::Pass,
            Some(Via::User {
                id: account.id.clone(),
            }),
        );
    }
    if account.guest && include_users.iter().any(|x| x == "GuestsOrExternalUsers") {
        return (
            Step::Pass,
            Some(Via::GuestType {
                guest_type: "GuestsOrExternalUsers".into(),
            }),
        );
    }
    if let Some(id) = u
        .include_groups
        .iter()
        .flatten()
        .find(|g| account.groups.contains(g))
    {
        return (Step::Pass, Some(Via::Group { id: id.clone() }));
    }
    if let Some(id) = u
        .include_roles
        .iter()
        .flatten()
        .find(|r| account.roles.contains(r))
    {
        return (Step::Pass, Some(Via::Role { id: id.clone() }));
    }
    if let Some(sel) = &u.include_guests_or_external_users {
        if member_set(&Some(sel)) {
            match guest_selector(sel, account) {
                Ok(Some(t)) => return (Step::Pass, Some(Via::GuestType { guest_type: t })),
                Ok(None) => {}
                Err(()) => {
                    return (
                        Step::Unknown("conditions.users.includeGuestsOrExternalUsers".into()),
                        None,
                    )
                }
            }
        }
    }
    (
        condition_fail(
            "conditions.users",
            serde_json::to_value(u).unwrap_or(Value::Null),
            json!(account.id),
        ),
        None,
    )
}

/// Application ids are GUIDs; anything else in the lists (other than All and None) is a suite
/// such as Office365 or MicrosoftAdminPortals, whose members the case does not list.
fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn applications(policy: &Policy, case: &SignInCase) -> Step {
    let default_apps = Default::default();
    let a = policy
        .conditions
        .applications
        .as_ref()
        .unwrap_or(&default_apps);
    let app = case.application.as_str();
    // doc: /microsoftdocs/entra-docs | user actions register security information register or join devices Conditional Access target resources | a policy targets applications, user actions or authentication context; a user-action policy applies when the user performs that action
    if list_set(&a.include_user_actions) {
        return condition_fail(
            "conditions.applications.includeUserActions",
            json!(a.include_user_actions),
            json!(app),
        );
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | applicationFilter selects applications by custom security attributes, which a case does not carry
    if member_set(&a.application_filter) {
        return Step::Unknown("conditions.applications.applicationFilter".into());
    }
    let include = a.include_applications.as_deref().unwrap_or(&[]);
    let exclude = a.exclude_applications.as_deref().unwrap_or(&[]);
    let include_all = include.iter().any(|x| x == "All");
    if app == "All" {
        // "Every application": only a policy for all applications with no exclusion covers it.
        if !include_all {
            return condition_fail(
                "conditions.applications.includeApplications",
                json!(include),
                json!(app),
            );
        }
        if !exclude.is_empty() {
            return condition_fail(
                "conditions.applications.excludeApplications",
                json!(exclude),
                json!(app),
            );
        }
        return Step::Pass;
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | includeApplications applies unless the appId is explicitly excluded in excludeApplications
    if exclude.iter().any(|x| x == app) {
        return condition_fail(
            "conditions.applications.excludeApplications",
            json!(exclude),
            json!(app),
        );
    }
    if exclude.iter().any(|x| !is_guid(x)) {
        return Step::Unknown("conditions.applications.excludeApplications".into());
    }
    if include_all || include.iter().any(|x| x == app) {
        return Step::Pass;
    }
    if include.iter().any(|x| !is_guid(x) && x != "None") {
        return Step::Unknown("conditions.applications.includeApplications".into());
    }
    condition_fail(
        "conditions.applications.includeApplications",
        json!(include),
        json!(app),
    )
}

fn client_app_types(policy: &Policy, case: &SignInCase) -> Step {
    let types = &policy.conditions.client_app_types;
    // doc: /microsoftdocs/entra-docs | client apps condition browser mobile apps and desktop clients Exchange ActiveSync other clients legacy authentication default configured | by default a policy applies to all client app types even if the condition is not configured
    if !list_set(types) || contains_ci(types, "all") || contains_ci(types, &case.client_app_type) {
        return Step::Pass;
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessConditionSet resource type properties | easSupported and the deprecated easUnsupported are subsets of exchangeActiveSync by platform support, which a case does not carry
    if case
        .client_app_type
        .eq_ignore_ascii_case("exchangeActiveSync")
        && (contains_ci(types, "easSupported") || contains_ci(types, "easUnsupported"))
    {
        return Step::Unknown("conditions.clientAppTypes".into());
    }
    condition_fail(
        "conditions.clientAppTypes",
        json!(types),
        json!(case.client_app_type),
    )
}

fn platforms(policy: &Policy, case: &SignInCase) -> Step {
    let Some(p) = &policy.conditions.platforms else {
        return Step::Pass;
    };
    if !list_set(&p.include_platforms) && !list_set(&p.exclude_platforms) {
        return Step::Pass;
    }
    // Exclusions without inclusions: the docs read here do not say what that means.
    if !list_set(&p.include_platforms) {
        return Step::Unknown("conditions.platforms.includePlatforms".into());
    }
    // doc: /microsoftdocs/entra-docs | device platforms condition any device unsupported or unknown platform user agent string | Any device includes unknown and unsupported platforms; excluded platforms are left out
    if contains_ci(&p.exclude_platforms, &case.platform) || contains_ci(&p.exclude_platforms, "all")
    {
        return condition_fail(
            "conditions.platforms.excludePlatforms",
            json!(p.exclude_platforms),
            json!(case.platform),
        );
    }
    if contains_ci(&p.include_platforms, "all") || contains_ci(&p.include_platforms, &case.platform)
    {
        return Step::Pass;
    }
    condition_fail(
        "conditions.platforms.includePlatforms",
        json!(p.include_platforms),
        json!(case.platform),
    )
}

/// Whether one location value matches the case: `Some(bool)`, or `None` when the case does not
/// say.
// doc: /microsoftdocs/entra-docs | network location condition any network or location all trusted networks and locations all compliant network locations selected networks | All is any location; AllTrusted is locations marked trusted (and MFA trusted IPs); selected locations match when the user connects from one of them
fn location_matches(value: &str, case: &SignInCase) -> Option<bool> {
    if value.eq_ignore_ascii_case("All") {
        Some(true)
    } else if value.eq_ignore_ascii_case("AllTrusted") {
        case.trusted_location
    } else if value.eq_ignore_ascii_case(COMPLIANT_NETWORK_LOCATION_ID) {
        case.compliant_network
    } else {
        Some(case.location.as_deref() == Some(value))
    }
}

fn locations(policy: &Policy, case: &SignInCase) -> Step {
    let Some(l) = &policy.conditions.locations else {
        return Step::Pass;
    };
    let case_value = json!({
        "location": case.location,
        "trustedLocation": case.trusted_location,
        "compliantNetwork": case.compliant_network
    });
    let exclude: Vec<Option<bool>> = l
        .exclude_locations
        .iter()
        .flatten()
        .map(|v| location_matches(v, case))
        .collect();
    if exclude.contains(&Some(true)) {
        return condition_fail(
            "conditions.locations.excludeLocations",
            json!(l.exclude_locations),
            case_value,
        );
    }
    if exclude.contains(&None) {
        return Step::Unknown("conditions.locations.excludeLocations".into());
    }
    if !list_set(&l.include_locations) {
        if list_set(&l.exclude_locations) {
            // Exclusions without inclusions: not described in the docs read here.
            return Step::Unknown("conditions.locations.includeLocations".into());
        }
        return Step::Pass;
    }
    let include: Vec<Option<bool>> = l
        .include_locations
        .iter()
        .flatten()
        .map(|v| location_matches(v, case))
        .collect();
    if include.contains(&Some(true)) {
        return Step::Pass;
    }
    if include.contains(&None) {
        return Step::Unknown("conditions.locations.includeLocations".into());
    }
    condition_fail(
        "conditions.locations.includeLocations",
        json!(l.include_locations),
        case_value,
    )
}

fn device_filter(policy: &Policy, case: &SignInCase) -> Step {
    let Some(f) = policy
        .conditions
        .devices
        .as_ref()
        .and_then(|d| d.device_filter.as_ref())
        .filter(|f| member_set(&Some(*f)))
    else {
        return Step::Pass;
    };
    let Some(rule) = f.rule.as_deref() else {
        return Step::Unknown("conditions.devices.deviceFilter.rule".into());
    };
    let usable = case.device_state == DeviceState::Compliant;
    let Some(matched) = device_filter::rule_matches(rule, case.device_attributes.as_ref(), usable)
    else {
        return Step::Unknown("conditions.devices.deviceFilter.rule".into());
    };
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessDevices deviceFilter mode rule conditionalAccessFilter | mode include applies the policy to matching devices; exclude leaves matching devices out
    let applies = match f.mode.as_deref() {
        Some("include") => matched,
        Some("exclude") => !matched,
        _ => return Step::Unknown("conditions.devices.deviceFilter.mode".into()),
    };
    if applies {
        Step::Pass
    } else {
        condition_fail(
            "conditions.devices.deviceFilter",
            serde_json::to_value(f).unwrap_or(Value::Null),
            json!(case.device_attributes),
        )
    }
}

// doc: /microsoftdocs/entra-docs | sign-in risk condition user risk condition policy applies when risk level selected no risk | risk-based policies apply only if the sign-in or user risk level matches a configured level
fn risk(levels: &Option<Vec<String>>, condition: &str, case_level: &Option<String>) -> Step {
    if !list_set(levels) {
        return Step::Pass;
    }
    let Some(level) = case_level else {
        return Step::Unknown(condition.into());
    };
    if contains_ci(levels, level) {
        Step::Pass
    } else {
        condition_fail(condition, json!(levels), json!(level))
    }
}

/// What the grant names, for the trace.
pub fn demand(grant: Option<&GrantControls>, catalog: &StrengthCatalog) -> GrantDemand {
    let Some(g) = grant else {
        return GrantDemand {
            operator: None,
            controls: Vec::new(),
        };
    };
    let mut controls = Vec::new();
    for c in g.built_in_controls.iter().flatten() {
        controls.push(match c.as_str() {
            "mfa" => Control::Mfa,
            "block" => Control::Block,
            "compliantDevice" | "domainJoinedDevice" => Control::Device { name: c.clone() },
            _ => Control::Other {
                member: "builtInControls".into(),
                value: c.clone(),
            },
        });
    }
    if let Some(s) = g
        .authentication_strength
        .as_ref()
        .filter(|s| member_set(&Some(*s)))
    {
        controls.push(Control::AuthenticationStrength {
            id: s.id.clone(),
            multifactor: match resolve(s, catalog) {
                StrengthStatus::Multifactor => Some(true),
                StrengthStatus::NotMultifactor { .. } => Some(false),
                StrengthStatus::Unknown => None,
            },
        });
    }
    for id in g.custom_authentication_factors.iter().flatten() {
        controls.push(Control::Other {
            member: "customAuthenticationFactors".into(),
            value: id.clone(),
        });
    }
    for id in g.terms_of_use.iter().flatten() {
        controls.push(Control::Other {
            member: "termsOfUse".into(),
            value: id.clone(),
        });
    }
    GrantDemand {
        operator: g.operator.clone(),
        controls,
    }
}

// Requirement bits.
const MFA: u8 = 1;
const COMPLIANT: u8 = 2;
const JOINED: u8 = 4;

/// A policy's grant as alternatives of requirement bits.
enum GrantEval {
    Block,
    /// Any one alternative satisfies the policy.
    Alternatives(Vec<u8>),
    /// The grant does not map to an outcome; the member path.
    Unknown(String),
}

enum Item {
    Block,
    Bits(u8),
    Unmapped(String),
}

// doc: /microsoftdocs/entra-docs | grant controls require all the selected controls require one of the selected controls block access custom controls terms of use | AND requires every selected control; OR requires one of them
fn grant_eval(demand: &GrantDemand) -> GrantEval {
    let items: Vec<Item> = demand
        .controls
        .iter()
        .map(|c| match c {
            Control::Block => Item::Block,
            Control::Mfa => Item::Bits(MFA),
            Control::Device { name } if name == "compliantDevice" => Item::Bits(COMPLIANT),
            Control::Device { .. } => Item::Bits(JOINED),
            // doc: /microsoftdocs/entra-docs | authentication strength and require multifactor authentication cannot be used together same policy grant | the built-in Multifactor authentication strength is equivalent to the Require multifactor authentication control
            Control::AuthenticationStrength {
                multifactor: Some(true),
                ..
            } => Item::Bits(MFA),
            Control::AuthenticationStrength { .. } => {
                Item::Unmapped("grantControls.authenticationStrength".into())
            }
            Control::Other { member, .. } => Item::Unmapped(format!("grantControls.{member}")),
        })
        .collect();
    if items.is_empty() {
        return GrantEval::Alternatives(vec![0]);
    }
    let is_or = if items.len() == 1 {
        false
    } else {
        match demand.operator.as_deref() {
            Some("AND") => false,
            Some("OR") => true,
            _ => return GrantEval::Unknown("grantControls.operator".into()),
        }
    };
    if !is_or {
        // doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied how policies are combined | a policy with the block grant control stops enforcement and the user is blocked
        if items.iter().any(|i| matches!(i, Item::Block)) {
            return GrantEval::Block;
        }
        let mut bits: u8 = 0;
        for i in &items {
            match i {
                Item::Bits(b) => bits |= *b,
                Item::Unmapped(p) => return GrantEval::Unknown(p.clone()),
                Item::Block => {}
            }
        }
        return GrantEval::Alternatives(vec![bits]);
    }
    let mut alternatives = Vec::new();
    for i in &items {
        match i {
            Item::Bits(b) => alternatives.push(*b),
            // The weakest alternative might be one the outcome cannot name.
            Item::Unmapped(p) => return GrantEval::Unknown(p.clone()),
            Item::Block => return GrantEval::Unknown("grantControls.builtInControls".into()),
        }
    }
    GrantEval::Alternatives(alternatives)
}

/// Whether the case can meet a set of requirement bits: `Some(bool)` or `None` when unknown.
fn satisfiable(bits: u8, device: DeviceState) -> Option<bool> {
    let mut unknown = false;
    if bits & COMPLIANT != 0 && device != DeviceState::Compliant {
        return Some(false);
    }
    if bits & JOINED != 0 {
        // The case does not say whether a managed device is hybrid joined.
        if device == DeviceState::Unmanaged {
            return Some(false);
        }
        unknown = true;
    }
    if unknown {
        None
    } else {
        Some(true)
    }
}

/// Requirement sets from weakest to strongest. A device the case already meets is weaker than
/// an MFA prompt, so device-only sets come first.
const CANDIDATES: [u8; 8] = [
    0,
    COMPLIANT,
    JOINED,
    COMPLIANT | JOINED,
    MFA,
    MFA | COMPLIANT,
    MFA | JOINED,
    MFA | COMPLIANT | JOINED,
];

fn combine(
    enforced: &[(&Policy, PolicyResult)],
    case: &SignInCase,
    catalog: &StrengthCatalog,
) -> Outcome {
    let mut grants: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut blocked = false;
    for (p, result) in enforced {
        match result {
            PolicyResult::NotEvaluated { condition } => {
                return Outcome::NotEvaluated {
                    policy_id: p.id.clone(),
                    condition: condition.clone(),
                }
            }
            PolicyResult::DoesNotApply(_) => {}
            PolicyResult::Applies { .. } => {
                match grant_eval(&demand(p.grant_controls.as_ref(), catalog)) {
                    GrantEval::Unknown(condition) => {
                        return Outcome::NotEvaluated {
                            policy_id: p.id.clone(),
                            condition,
                        }
                    }
                    GrantEval::Block => blocked = true,
                    GrantEval::Alternatives(a) => grants.push((p.id.as_str(), a)),
                }
            }
        }
    }
    if blocked {
        return Outcome::Blocked;
    }
    let covers = |set: u8| {
        grants
            .iter()
            .all(|(_, alts)| alts.iter().any(|a| a & !set == 0))
    };
    let mut fallback = None;
    for set in CANDIDATES {
        if !covers(set) {
            continue;
        }
        if fallback.is_none() {
            fallback = Some(set);
        }
        match satisfiable(set, case.device_state) {
            Some(true) => return outcome_of(set),
            Some(false) => {}
            None => {
                let id = grants
                    .iter()
                    .find(|(_, alts)| alts.iter().any(|a| a & JOINED != 0))
                    .map(|(id, _)| id.to_string())
                    .unwrap_or_default();
                return Outcome::NotEvaluated {
                    policy_id: id,
                    condition: "grantControls.builtInControls".into(),
                };
            }
        }
    }
    // No set the case can meet: report the weakest requirement.
    outcome_of(fallback.unwrap_or(MFA | COMPLIANT | JOINED))
}

fn outcome_of(set: u8) -> Outcome {
    let mfa = set & MFA != 0;
    let device = set & (COMPLIANT | JOINED) != 0;
    match (mfa, device) {
        (true, true) => Outcome::MfaPlusDevice,
        (true, false) => Outcome::MfaOnly,
        (false, true) => Outcome::DeviceOnly,
        (false, false) => Outcome::NothingRequired,
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Blocked => write!(f, "blocked"),
            Outcome::MfaPlusDevice => write!(f, "MFA and a device control"),
            Outcome::MfaOnly => write!(f, "MFA only"),
            Outcome::DeviceOnly => write!(f, "a device control only"),
            Outcome::NothingRequired => write!(f, "nothing required"),
            Outcome::NotEvaluated {
                policy_id,
                condition,
            } => write!(f, "not evaluated: policy {policy_id}, {condition}"),
        }
    }
}

impl fmt::Display for Via {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Via::AllUsers => write!(f, "all users"),
            Via::User { id } => write!(f, "user {id}"),
            Via::Group { id } => write!(f, "group {id}"),
            Via::Role { id } => write!(f, "role {id}"),
            Via::GuestType { guest_type } => write!(f, "guest type {guest_type}"),
        }
    }
}

impl fmt::Display for NotApplying {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotApplying::Exclusion { kind, id } => write!(f, "excluded ({kind:?}) {id}"),
            NotApplying::Condition {
                condition,
                policy_value,
                case_value,
            } => write!(
                f,
                "{condition} is {policy_value}, the case has {case_value}"
            ),
        }
    }
}

impl fmt::Display for PolicyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyResult::Applies { via, grant } => {
                write!(f, "applies via {via}, grant")?;
                if let Some(op) = &grant.operator {
                    write!(f, " ({op})")?;
                }
                for c in &grant.controls {
                    write!(f, " {c:?}")?;
                }
                Ok(())
            }
            PolicyResult::DoesNotApply(r) => write!(f, "does not apply: {r}"),
            PolicyResult::NotEvaluated { condition } => write!(f, "not evaluated: {condition}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "00000000-0000-0000-0000-000000000050";
    const APP: &str = "00000000-0000-0000-0000-000000000080";

    fn policy(id: &str, state: &str, conditions: Value, grant: Value) -> Policy {
        serde_json::from_value(json!({
            "id": id, "state": state, "conditions": conditions, "grantControls": grant
        }))
        .unwrap()
    }

    fn all(extra: Value) -> Value {
        let mut c = json!({
            "clientAppTypes": ["all"],
            "applications": {"includeApplications": ["All"]},
            "users": {"includeUsers": ["All"]}
        });
        if let (Some(c), Value::Object(e)) = (c.as_object_mut(), extra) {
            for (k, v) in e {
                c.insert(k, v);
            }
        }
        c
    }

    fn grant(op: &str, controls: &[&str]) -> Value {
        json!({"operator": op, "builtInControls": controls})
    }

    fn case(device: DeviceState) -> SignInCase {
        SignInCase {
            application: APP.into(),
            client_app_type: "browser".into(),
            platform: "windows".into(),
            device_state: device,
            location: None,
            trusted_location: None,
            compliant_network: None,
            sign_in_risk: None,
            user_risk: None,
            device_attributes: None,
        }
    }

    fn account() -> Account {
        Account {
            id: USER.into(),
            ..Account::default()
        }
    }

    fn outcome(policies: &[Policy], c: &SignInCase) -> Outcome {
        evaluate(policies, c, &account(), &StrengthCatalog::new()).outcome
    }

    #[test]
    fn or_grant_takes_the_weakest_alternative_the_case_meets() {
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa", "compliantDevice"]),
        )];
        assert_eq!(
            outcome(&p, &case(DeviceState::Compliant)),
            Outcome::DeviceOnly
        );
        assert_eq!(outcome(&p, &case(DeviceState::Unmanaged)), Outcome::MfaOnly);
    }

    #[test]
    fn and_grant_needs_both() {
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("AND", &["mfa", "compliantDevice"]),
        )];
        assert_eq!(
            outcome(&p, &case(DeviceState::Compliant)),
            Outcome::MfaPlusDevice
        );
    }

    #[test]
    fn combination_is_minimal_across_policies() {
        let p = [
            policy(
                "p1",
                "enabled",
                all(json!({})),
                grant("OR", &["mfa", "compliantDevice"]),
            ),
            policy("p2", "enabled", all(json!({})), grant("OR", &["mfa"])),
        ];
        assert_eq!(outcome(&p, &case(DeviceState::Compliant)), Outcome::MfaOnly);
    }

    #[test]
    fn unmapped_control_twins() {
        let t = json!({"operator": "OR", "builtInControls": ["mfa"], "termsOfUse": ["00000000-0000-0000-0000-000000000040"]});
        let p = [policy("p1", "enabled", all(json!({})), t)];
        assert_eq!(
            outcome(&p, &case(DeviceState::Compliant)),
            Outcome::NotEvaluated {
                policy_id: "p1".into(),
                condition: "grantControls.termsOfUse".into()
            }
        );
        let a = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa", "approvedApplication"]),
        )];
        assert_eq!(
            outcome(&a, &case(DeviceState::Compliant)),
            Outcome::NotEvaluated {
                policy_id: "p1".into(),
                condition: "grantControls.builtInControls".into()
            }
        );
    }

    #[test]
    fn joined_device_twins() {
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa", "domainJoinedDevice"]),
        )];
        assert_eq!(outcome(&p, &case(DeviceState::Unmanaged)), Outcome::MfaOnly);
        assert!(matches!(
            outcome(&p, &case(DeviceState::Compliant)),
            Outcome::NotEvaluated { .. }
        ));
    }

    #[test]
    fn block_wins_and_report_only_never_counts() {
        let p = [
            policy("p1", "enabled", all(json!({})), grant("OR", &["mfa"])),
            policy(
                "p2",
                "enabledForReportingButNotEnforced",
                all(json!({})),
                grant("OR", &["block"]),
            ),
            policy("p3", "disabled", all(json!({})), grant("OR", &["block"])),
        ];
        let e = evaluate(
            &p,
            &case(DeviceState::Unmanaged),
            &account(),
            &StrengthCatalog::new(),
        );
        assert_eq!(e.outcome, Outcome::MfaOnly);
        assert_eq!(e.report_only.len(), 1);
        assert_eq!(e.disabled, vec!["p3".to_string()]);
        let b = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["block"]),
        )];
        assert_eq!(outcome(&b, &case(DeviceState::Unmanaged)), Outcome::Blocked);
    }

    #[test]
    fn trace_is_sorted_by_id_and_order_does_not_matter() {
        let a = policy("b", "enabled", all(json!({})), grant("OR", &["mfa"]));
        let b = policy(
            "a",
            "enabled",
            all(json!({})),
            grant("OR", &["compliantDevice"]),
        );
        let c = case(DeviceState::Compliant);
        let e1 = evaluate(
            &[a.clone(), b.clone()],
            &c,
            &account(),
            &StrengthCatalog::new(),
        );
        let e2 = evaluate(&[b, a], &c, &account(), &StrengthCatalog::new());
        assert_eq!(e1, e2);
        assert_eq!(e1.policies[0].id, "a");
        assert_eq!(e1.outcome, Outcome::MfaPlusDevice);
    }

    #[test]
    fn risk_twins() {
        let p = policy(
            "p1",
            "enabled",
            all(json!({"signInRiskLevels": ["high"]})),
            grant("OR", &["mfa"]),
        );
        let mut c = case(DeviceState::Unmanaged);
        let r = |c: &SignInCase| applicability(&p, c, &account(), &StrengthCatalog::new());
        assert_eq!(
            r(&c),
            PolicyResult::NotEvaluated {
                condition: "conditions.signInRiskLevels".into()
            }
        );
        c.sign_in_risk = Some("high".into());
        assert!(matches!(r(&c), PolicyResult::Applies { .. }));
        c.sign_in_risk = Some("low".into());
        assert_eq!(
            r(&c),
            PolicyResult::DoesNotApply(NotApplying::Condition {
                condition: "conditions.signInRiskLevels".into(),
                policy_value: json!(["high"]),
                case_value: json!("low")
            })
        );
    }

    #[test]
    fn unknown_beats_fail_across_conditions() {
        // The app is excluded (a fail) but the risk is unknown: NotEvaluated, never DoesNotApply.
        let p = policy(
            "p1",
            "enabled",
            all(
                json!({"signInRiskLevels": ["high"], "applications": {"includeApplications": ["All"], "excludeApplications": [APP]}}),
            ),
            grant("OR", &["mfa"]),
        );
        let r = applicability(
            &p,
            &case(DeviceState::Unmanaged),
            &account(),
            &StrengthCatalog::new(),
        );
        assert_eq!(
            r,
            PolicyResult::NotEvaluated {
                condition: "conditions.signInRiskLevels".into()
            }
        );
    }

    #[test]
    fn user_exclusion_and_inclusion_twins() {
        let mut acc = account();
        acc.groups = vec!["00000000-0000-0000-0000-000000000060".into()];
        acc.roles = vec!["00000000-0000-0000-0000-000000000070".into()];
        let r = |users: Value, acc: &Account| {
            let p = policy(
                "p1",
                "enabled",
                all(json!({"users": users})),
                grant("OR", &["mfa"]),
            );
            applicability(
                &p,
                &case(DeviceState::Unmanaged),
                acc,
                &StrengthCatalog::new(),
            )
        };
        assert_eq!(
            r(
                json!({"includeUsers": ["All"], "excludeGroups": ["00000000-0000-0000-0000-000000000060"]}),
                &acc
            ),
            PolicyResult::DoesNotApply(NotApplying::Exclusion {
                kind: ExclusionKind::Group,
                id: "00000000-0000-0000-0000-000000000060".into()
            })
        );
        assert!(matches!(
            r(
                json!({"includeRoles": ["00000000-0000-0000-0000-000000000070"]}),
                &acc
            ),
            PolicyResult::Applies {
                via: Via::Role { .. },
                ..
            }
        ));
        assert!(matches!(
            r(
                json!({"includeRoles": ["00000000-0000-0000-0000-000000000071"]}),
                &acc
            ),
            PolicyResult::DoesNotApply(NotApplying::Condition { .. })
        ));
        let mut guest = account();
        guest.guest = true;
        let sel = json!({"includeUsers": ["All"], "excludeGuestsOrExternalUsers": {"guestOrExternalUserTypes": "internalGuest,b2bCollaborationGuest"}});
        assert_eq!(
            r(sel.clone(), &guest),
            PolicyResult::NotEvaluated {
                condition: "conditions.users.excludeGuestsOrExternalUsers".into()
            }
        );
        guest.guest_type = Some("b2bCollaborationGuest".into());
        assert_eq!(
            r(sel.clone(), &guest),
            PolicyResult::DoesNotApply(NotApplying::Exclusion {
                kind: ExclusionKind::GuestType,
                id: "b2bCollaborationGuest".into()
            })
        );
        guest.guest_type = Some("b2bDirectConnectUser".into());
        assert!(matches!(
            r(sel, &guest),
            PolicyResult::Applies {
                via: Via::AllUsers,
                ..
            }
        ));
    }

    #[test]
    fn location_twins() {
        let p = policy(
            "p1",
            "enabled",
            all(
                json!({"locations": {"includeLocations": ["All"], "excludeLocations": [COMPLIANT_NETWORK_LOCATION_ID]}}),
            ),
            grant("OR", &["block"]),
        );
        let mut c = case(DeviceState::Unmanaged);
        assert_eq!(
            outcome(std::slice::from_ref(&p), &c),
            Outcome::NotEvaluated {
                policy_id: "p1".into(),
                condition: "conditions.locations.excludeLocations".into()
            }
        );
        c.compliant_network = Some(true);
        assert_eq!(
            outcome(std::slice::from_ref(&p), &c),
            Outcome::NothingRequired
        );
        c.compliant_network = Some(false);
        assert_eq!(outcome(std::slice::from_ref(&p), &c), Outcome::Blocked);
    }

    #[test]
    fn application_twins() {
        let r = |apps: Value, app: &str| {
            let p = policy(
                "p1",
                "enabled",
                all(json!({"applications": apps})),
                grant("OR", &["mfa"]),
            );
            let mut c = case(DeviceState::Unmanaged);
            c.application = app.into();
            applicability(&p, &c, &account(), &StrengthCatalog::new())
        };
        assert!(matches!(
            r(json!({"includeApplications": [APP]}), APP),
            PolicyResult::Applies { .. }
        ));
        assert!(matches!(
            r(
                json!({"includeApplications": ["00000000-0000-0000-0000-000000000081"]}),
                APP
            ),
            PolicyResult::DoesNotApply(_)
        ));
        assert_eq!(
            r(json!({"includeApplications": ["Office365"]}), APP),
            PolicyResult::NotEvaluated {
                condition: "conditions.applications.includeApplications".into()
            }
        );
        assert!(matches!(
            r(
                json!({"includeApplications": ["All"], "excludeApplications": [APP]}),
                "All"
            ),
            PolicyResult::DoesNotApply(_)
        ));
        assert!(matches!(
            r(json!({"includeApplications": ["All"]}), "All"),
            PolicyResult::Applies { .. }
        ));
    }
}
