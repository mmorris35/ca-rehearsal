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
use std::collections::BTreeMap;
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
    /// The named location id the sign-in comes from. `None` means the sign-in comes from no
    /// named location, IP or country (unless `location_kind_only` is set, which says the case
    /// gives only a network kind and does not say which named location it comes from).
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
    /// The device's join type as a device `trustType` value: `AzureAD` (Entra joined),
    /// `ServerAD` (hybrid joined) or `Workplace` (Entra registered). `None` when the case does not
    /// say; the hybrid joined device control and any `trustType` filter then stay undecided.
    // doc: /microsoftdocs/entra-docs | filter for devices trustType values AzureAD ServerAD Workplace meaning joined hybrid registered | trustType is AzureAD for Entra joined, ServerAD for Entra hybrid joined and Workplace for Entra registered devices
    #[serde(default)]
    pub join_type: Option<String>,
    /// The browser family, for device controls through a browser. `None` when the case does not
    /// say; a device control through a browser then stays undecided. Ignored for other clients.
    /// Private (incognito) mode is out of scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserFamily>,
    /// True when the case gives only a network kind (for example "a trusted named location" or
    /// "another network") and no named location id. A policy that names a specific named
    /// location is then undecided for the case, because the sign-in might come from it. False
    /// (the default) keeps the reading that `location: None` matches no named location.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub location_kind_only: bool,
}

/// A browser family, as the docs' table of browsers that can satisfy a device policy sorts them.
/// The table names browsers by product; the families here are neutral.
// doc: /microsoftdocs/entra-docs | Conditional Access supported browsers operating systems satisfy device policy compliant device requirement device authentication private mode cookies disabled | to satisfy a device policy only the listed browsers per operating system are supported: Microsoft's browser on every listed operating system, and some other browsers per operating system; the device check fails in private mode or with cookies disabled
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BrowserFamily {
    /// Microsoft's browser, with the user signed in to it (the docs' note: otherwise it does not
    /// pass the device identity).
    Microsoft,
    /// Another browser the docs' table lists for the device's operating system, set up as the
    /// table's notes require (for example the single sign-on setting or extension they name).
    ListedOther,
    /// A browser the docs' table does not list for the device's operating system.
    Unlisted,
}

/// The device `trustType` value of a hybrid joined device.
pub const HYBRID_JOINED: &str = "ServerAD";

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
    /// The tenant id the guest or external user comes from, when known. Needed for guest
    /// selectors that enumerate external tenants.
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessEnumeratedExternalTenants members tenant ids home tenant of guest or external user | members is the collection of tenant ids that scopes a policy for guests and external users; a sign-in records the guest's tenant id as externalTenantId
    #[serde(default)]
    pub home_tenant_id: Option<String>,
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
    Applies {
        via: Via,
        grant: GrantDemand,
    },
    DoesNotApply(NotApplying),
    /// A condition the case can't decide. `grant` is what the policy demands if it applies (when
    /// the policy was read), so a combined outcome can say what it would add.
    NotEvaluated {
        condition: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<GrantDemand>,
    },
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
    /// Decided by the policies that could be evaluated, but at least one other policy may also
    /// apply and the case can't tell whether it does. Never counted as its decided outcome alone.
    Partly {
        decided: Box<Outcome>,
        #[serde(rename = "alsoIf")]
        also_if: Vec<AlsoIf>,
    },
}

/// A policy that may also apply: the case can't decide `condition`, and if it applies it `would`
/// do this. Nothing about it is guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlsoIf {
    pub policy_id: String,
    pub condition: String,
    pub would: Would,
}

/// What an undecided policy would add if it applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Would {
    Block,
    /// The weakest requirement the policy accepts.
    Require {
        requirement: Box<Outcome>,
    },
    /// Its grant was not read, or the model doesn't know a control in it.
    NotKnown,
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
    /// Whether the case can meet the requirement in `outcome`. `None` when the outcome is
    /// Blocked or NotEvaluated (there is nothing to meet). The outcome itself still reports what
    /// is required, never Blocked because a requirement can't be met.
    pub can_be_met: Option<CanBeMet>,
    /// Set only when `can_be_met` is No: whether another accepted requirement can be met.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternative: Option<Alternative>,
}

/// Whether the case can meet the reported requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CanBeMet {
    /// The docs confirm the case can satisfy every control in the requirement.
    Yes,
    /// A doc says the case can't satisfy `control`, which policy `policy_id` requires.
    No {
        #[serde(rename = "policyId")]
        policy_id: String,
        control: Control,
        reason: Unmet,
    },
    /// Undecided; `path` names the case input the docs or the case leave open (for example
    /// `case.clientAppType` or `case.browser`).
    Unknown { path: String },
}

/// Why a control can't be met, with the case value that decides it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Unmet {
    /// Legacy authentication clients support neither MFA nor passing device state.
    LegacyClient {
        #[serde(rename = "clientAppType")]
        client_app_type: String,
    },
    /// A compliant device is required and the case device is not compliant.
    DeviceNotCompliant {
        #[serde(rename = "deviceState")]
        device_state: DeviceState,
    },
    /// A hybrid joined device is required and the case device has another join type.
    NotHybridJoined {
        #[serde(rename = "joinType")]
        join_type: String,
    },
    /// The control supports only some platforms, and not this one.
    UnsupportedPlatform { platform: String },
    /// A device control through a browser the docs do not list for device policies.
    UnsupportedBrowser { browser: BrowserFamily },
}

/// When [`CanBeMet`] is No: whether another requirement the applying policies accept could be
/// met by this case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Alternative {
    /// The weakest other requirement that satisfies every applying policy and that the case can
    /// meet, with the controls (as written in the policies) it is made of.
    Available {
        requirement: Outcome,
        controls: Vec<Control>,
    },
    /// No other accepted requirement is known to be met, and at least one is undecided; `path`
    /// names the case input that would decide it.
    Unknown { path: String },
    /// No other accepted control is available: every other requirement the policies accept
    /// can't be met by this case.
    NoneAvailable,
}

/// Application suite name (an `includeApplications`/`excludeApplications` value such as
/// `Office365` or `MicrosoftAdminPortals`) to the application ids it covers. Supplied by the
/// caller; the library holds no suite contents.
pub type ApplicationSuites = BTreeMap<String, Vec<String>>;

/// Inputs to [`evaluate`] beyond the policies, the case, the account and the strength catalog.
/// New inputs are added here, so adding one does not change the signature again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EvaluateOptions {
    /// Suite membership. A suite with no entry stays NotEvaluated.
    pub suites: ApplicationSuites,
}

impl EvaluateOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the suite map.
    pub fn with_suites(mut self, suites: ApplicationSuites) -> Self {
        self.suites = suites;
        self
    }
}

impl Outcome {
    /// The member path of a NotEvaluated outcome (or, for a partly decided one, of the first policy
    /// that may also apply), the key a report groups by.
    pub fn condition_path(&self) -> Option<&str> {
        match self {
            Outcome::NotEvaluated { condition, .. } => Some(condition.as_str()),
            Outcome::Partly { also_if, .. } => also_if.first().map(|a| a.condition.as_str()),
            _ => None,
        }
    }
}

impl PolicyResult {
    /// The member path of a NotEvaluated result, the key a report groups by.
    pub fn condition_path(&self) -> Option<&str> {
        match self {
            PolicyResult::NotEvaluated { condition, .. } => Some(condition.as_str()),
            _ => None,
        }
    }
}

/// Question 2 for one sign-in case.
// doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied how policies are combined | multiple policies can apply at once and all applicable policies must be satisfied; there is no precedence between them
pub fn evaluate(
    policies: &[Policy],
    case: &SignInCase,
    account: &Account,
    catalog: &StrengthCatalog,
    options: &EvaluateOptions,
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
                result: applicability(p, case, account, catalog, options),
            }),
            PolicyState::Enabled => {
                enforced.push((p, applicability(p, case, account, catalog, options)))
            }
            PolicyState::Unknown => enforced.push((
                p,
                PolicyResult::NotEvaluated {
                    condition: "state".into(),
                    grant: Some(demand(p.grant_controls.as_ref(), catalog)),
                },
            )),
        }
    }
    let (outcome, can_be_met, alternative) = combine(&enforced, case);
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
        can_be_met,
        alternative,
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
    options: &EvaluateOptions,
) -> PolicyResult {
    if let Some(condition) = gate::unevaluated_member(policy) {
        return PolicyResult::NotEvaluated {
            condition,
            grant: Some(demand(policy.grant_controls.as_ref(), catalog)),
        };
    }
    let (user_step, via) = users(policy, account);
    let steps = [
        user_step,
        applications(policy, case, &options.suites),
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
            Step::Unknown(condition) => {
                return PolicyResult::NotEvaluated {
                    condition,
                    grant: Some(demand(policy.grant_controls.as_ref(), catalog)),
                }
            }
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
            grant: Some(demand(policy.grant_controls.as_ref(), catalog)),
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
    let Some(tenants) = &sel.external_tenants else {
        return Ok(Some(guest_type.clone()));
    };
    match tenants.get("membershipKind").and_then(Value::as_str) {
        Some("all") => Ok(Some(guest_type.clone())),
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessEnumeratedExternalTenants members tenant ids home tenant of guest or external user | membershipKind enumerated lists the tenant ids, in members, that the policy scopes for guests and external users
        // doc: /microsoftdocs/entra-docs | Conditional Access guest or external users specify external Microsoft Entra organizations tenant ID home tenant of the user | one or more tenants can be specified for the selected user types, or all tenants
        Some("enumerated") => {
            let Some(members) = tenants.get("members").and_then(Value::as_array) else {
                return Err(());
            };
            // Without the home tenant the selector can't be decided.
            let Some(home) = &account.home_tenant_id else {
                return Err(());
            };
            if members.iter().any(|m| m.as_str() == Some(home.as_str())) {
                Ok(Some(guest_type.clone()))
            } else {
                Ok(None)
            }
        }
        // unknownFutureValue or anything else the docs do not describe.
        _ => Err(()),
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
/// such as Office365 or MicrosoftAdminPortals, whose members only the caller's suite map gives.
fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Whether a suite value covers the application: `Some(bool)`, or `None` when the suite has no
/// entry in the caller's map.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications includeApplications Office365 MicrosoftAdminPortals app suite values | includeApplications and excludeApplications hold appIds, or the suites Office365 and MicrosoftAdminPortals whose contents are listed on separate pages
fn suite_covers(suite: &str, app: &str, suites: &ApplicationSuites) -> Option<bool> {
    suites.get(suite).map(|ids| ids.iter().any(|id| id == app))
}

fn applications(policy: &Policy, case: &SignInCase, suites: &ApplicationSuites) -> Step {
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
    let mut exclude_unknown = false;
    for x in exclude {
        let excluded = if x == app {
            Some(true)
        } else if is_guid(x) {
            Some(false)
        } else {
            suite_covers(x, app, suites)
        };
        match excluded {
            Some(true) => {
                return condition_fail(
                    "conditions.applications.excludeApplications",
                    json!(exclude),
                    json!(app),
                )
            }
            Some(false) => {}
            None => exclude_unknown = true,
        }
    }
    if exclude_unknown {
        return Step::Unknown("conditions.applications.excludeApplications".into());
    }
    if include_all || include.iter().any(|x| x == app) {
        return Step::Pass;
    }
    let mut include_unknown = false;
    for x in include
        .iter()
        .filter(|x| !is_guid(x) && x.as_str() != "None")
    {
        match suite_covers(x, app, suites) {
            Some(true) => return Step::Pass,
            Some(false) => {}
            None => include_unknown = true,
        }
    }
    if include_unknown {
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
    } else if case.location.is_none() && case.location_kind_only {
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | namedLocation ipNamedLocation isTrusted countryNamedLocation displayName id conditional access named locations | a named location is an IP range list or a set of countries and regions; trusted is a flag on IP named locations, so a network kind alone does not say which named location a sign-in comes from
        None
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
    // doc: /microsoftdocs/entra-docs | filter for devices condition include exclude mode unregistered devices behavior policy applies | with extensionAttributes1-15 on a registered device not under device management, the policy applies only if the device is compliant or hybrid joined
    let hybrid = case
        .join_type
        .as_deref()
        .is_some_and(|j| j.eq_ignore_ascii_case(HYBRID_JOINED));
    let usable = case.device_state == DeviceState::Compliant || hybrid;
    let Some(attributes) = attributes_with_join_type(case) else {
        return Step::Unknown("conditions.devices.deviceFilter.rule".into());
    };
    let Some(matched) = device_filter::rule_matches(rule, attributes.as_ref(), usable) else {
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

/// The case's device attributes with `trustType` filled from the join type. `None` when the two
/// disagree (the case contradicts itself); `Some(None)` when there is nothing to give.
// doc: /microsoftdocs/entra-docs | filter for devices trustType values AzureAD ServerAD Workplace meaning joined hybrid registered | the device filter attribute trustType takes AzureAD, ServerAD or Workplace
fn attributes_with_join_type(case: &SignInCase) -> Option<Option<DeviceAttributes>> {
    let Some(join) = &case.join_type else {
        return Some(case.device_attributes.clone());
    };
    let mut attrs = case.device_attributes.clone().unwrap_or_default();
    match attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("trustType"))
    {
        Some((_, Some(v))) if v == join => {}
        Some(_) => return None,
        None => {
            attrs.insert("trustType".into(), Some(join.clone()));
        }
    }
    Some(Some(attrs))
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
    /// An AND grant in which some controls map and some don't: every control is required, so the
    /// mapped ones are a decided floor (`bits`) and each unmapped one is named (member path and
    /// value) as a requirement the tool does not model. Never for OR grants.
    Partial {
        bits: u8,
        unmodelled: Vec<String>,
    },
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
        // AND: every control is required. The mapped ones set a decided floor; each unmapped one is
        // named (with its value), never dropped (AND-partial design, key 25542807). All unmapped:
        // nothing is decided, as before.
        let mut bits: u8 = 0;
        let mut mapped = false;
        let mut unmodelled: Vec<String> = Vec::new();
        let mut first_path = None;
        for (i, c) in items.iter().zip(&demand.controls) {
            match i {
                Item::Bits(b) => {
                    bits |= *b;
                    mapped = true;
                }
                Item::Unmapped(p) => {
                    first_path.get_or_insert_with(|| p.clone());
                    unmodelled.push(match c {
                        Control::Other { value, .. } => format!("{p}: {value}"),
                        _ => p.clone(),
                    });
                }
                Item::Block => {}
            }
        }
        if unmodelled.is_empty() {
            return GrantEval::Alternatives(vec![bits]);
        }
        if !mapped {
            return GrantEval::Unknown(first_path.unwrap_or_default());
        }
        return GrantEval::Partial { bits, unmodelled };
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

/// Whether the case can meet a set of requirement bits when choosing the reported requirement:
/// `Some(bool)` or `None` when unknown. MFA is assumed possible here (see [`can_be_met`] for
/// what the docs say about each control).
fn satisfiable(bits: u8, case: &SignInCase) -> Option<bool> {
    let mut unknown = false;
    if bits & COMPLIANT != 0 && case.device_state != DeviceState::Compliant {
        return Some(false);
    }
    if bits & JOINED != 0 {
        match joined(case) {
            Some(true) => {}
            Some(false) => return Some(false),
            None => unknown = true,
        }
    }
    if unknown {
        None
    } else {
        Some(true)
    }
}

/// Whether the case device is hybrid joined: decided by the join type when the case gives one.
// doc: /microsoftdocs/entra-docs | Require Microsoft Entra hybrid joined device grant control domainJoinedDevice trustType ServerAD | the domainJoinedDevice control requires a Microsoft Entra hybrid joined device; trustType ServerAD represents Microsoft Entra hybrid joined devices
fn joined(case: &SignInCase) -> Option<bool> {
    match case.join_type.as_deref() {
        Some(j) if j.eq_ignore_ascii_case(HYBRID_JOINED) => Some(true),
        Some(j) if j.eq_ignore_ascii_case("AzureAD") || j.eq_ignore_ascii_case("Workplace") => {
            Some(false)
        }
        Some(_) => None,
        // Without a join type: an unmanaged device is not hybrid joined; a managed one might be.
        None if case.device_state == DeviceState::Unmanaged => Some(false),
        None => None,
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

/// One applying policy's grant: its id, the alternatives and the controls as written.
struct Grant<'a> {
    id: &'a str,
    alternatives: Vec<u8>,
    demand: GrantDemand,
}

impl<'a> Grant<'a> {
    fn copy(&self) -> Grant<'a> {
        Grant {
            id: self.id,
            alternatives: self.alternatives.clone(),
            demand: self.demand.clone(),
        }
    }
}

/// The combined outcome, whether the case can meet it, and (when it can't) the alternative.
pub type Combined = (Outcome, Option<CanBeMet>, Option<Alternative>);

fn combine(enforced: &[(&Policy, PolicyResult)], case: &SignInCase) -> Combined {
    let results: Vec<(&str, &PolicyResult)> =
        enforced.iter().map(|(p, r)| (p.id.as_str(), r)).collect();
    combine_results(&results, case)
}

/// The combined outcome of already-evaluated policy results, from the grants they carry: the
/// same combination [`evaluate`] applies, replayed from a trace. A caller that wants to know what
/// report-only policies would do passes their results alongside the enforced ones. Results are
/// combined in the given order; pass them sorted by id for the canonical answer.
pub fn combine_results(results: &[(&str, &PolicyResult)], case: &SignInCase) -> Combined {
    // Every result is read; none ends the combination early (a block anywhere blocks, coverage.rs).
    // An undecided policy can't undo a decided block; otherwise it is named in the outcome as
    // something that may also apply: never guessed, and left out only when adding its known
    // grant would change nothing.
    let mut grants: Vec<Grant> = Vec::new();
    let mut blocked = false;
    // What may also apply, with the grant it would add when that grant is known.
    let mut undecided: Vec<(AlsoIf, Option<Grant>)> = Vec::new();
    for (id, result) in results {
        match result {
            PolicyResult::NotEvaluated { condition, grant } => {
                let (would, adds) = match grant.as_ref().map(|g| (g, grant_eval(g))) {
                    Some((_, GrantEval::Block)) => (Would::Block, None),
                    Some((g, GrantEval::Alternatives(alternatives))) => {
                        match alternatives.iter().copied().min_by_key(|a| a.count_ones()) {
                            // It demands no control: it can't change anything.
                            None | Some(0) => continue,
                            Some(weakest) => (
                                Would::Require {
                                    requirement: Box::new(outcome_of(weakest)),
                                },
                                Some(Grant {
                                    id,
                                    alternatives,
                                    demand: g.clone(),
                                }),
                            ),
                        }
                    }
                    Some((_, GrantEval::Unknown(_) | GrantEval::Partial { .. })) | None => {
                        (Would::NotKnown, None)
                    }
                };
                undecided.push((
                    AlsoIf {
                        policy_id: id.to_string(),
                        condition: condition.clone(),
                        would,
                    },
                    adds,
                ));
            }
            PolicyResult::DoesNotApply(_) => {}
            PolicyResult::Applies { grant, .. } => match grant_eval(grant) {
                // It applies, but what it demands can't be read.
                GrantEval::Unknown(condition) => undecided.push((
                    AlsoIf {
                        policy_id: id.to_string(),
                        condition,
                        would: Would::NotKnown,
                    },
                    None,
                )),
                GrantEval::Block => blocked = true,
                GrantEval::Partial { bits, unmodelled } => {
                    grants.push(Grant {
                        id,
                        alternatives: vec![bits],
                        demand: grant.clone(),
                    });
                    for condition in unmodelled {
                        undecided.push((
                            AlsoIf {
                                policy_id: id.to_string(),
                                condition,
                                would: Would::NotKnown,
                            },
                            None,
                        ));
                    }
                }
                GrantEval::Alternatives(alternatives) => grants.push(Grant {
                    id,
                    alternatives,
                    demand: grant.clone(),
                }),
            },
        }
    }
    if blocked {
        return (Outcome::Blocked, None, None);
    }
    if undecided.is_empty() {
        return decided(&grants, case);
    }
    // Even when no decided policy applies, the decided part is known (nothing required), and the
    // undecided policies are named on top of it: "nothing required; also X if ..." (counted only
    // as partly can't tell, never as nothing required).
    let combined = decided(&grants, case);
    if matches!(combined.0, Outcome::NotEvaluated { .. } | Outcome::Blocked) {
        return (combined.0, None, None);
    }
    let also_if: Vec<AlsoIf> = undecided
        .into_iter()
        .filter(|(_, adds)| match adds {
            Some(g) => {
                let mut with: Vec<Grant> = grants.iter().map(Grant::copy).collect();
                with.push(g.copy());
                decided(&with, case) != combined
            }
            None => true,
        })
        .map(|(a, _)| a)
        .collect();
    if also_if.is_empty() {
        return combined;
    }
    let (outcome, can_be_met, alternative) = combined;
    (
        Outcome::Partly {
            decided: Box::new(outcome),
            also_if,
        },
        can_be_met,
        alternative,
    )
}

/// The combined outcome of the decided, non-blocking grants.
fn decided(grants: &[Grant], case: &SignInCase) -> Combined {
    let mut fallback = None;
    for set in CANDIDATES {
        if !covers(set, grants) {
            continue;
        }
        if fallback.is_none() {
            fallback = Some(set);
        }
        match satisfiable(set, case) {
            Some(true) => return chosen(set, grants, case),
            Some(false) => {}
            None => {
                let id = grants
                    .iter()
                    .find(|g| g.alternatives.iter().any(|a| a & JOINED != 0))
                    .map(|g| g.id.to_string())
                    .unwrap_or_default();
                return (
                    Outcome::NotEvaluated {
                        policy_id: id,
                        condition: "grantControls.builtInControls".into(),
                    },
                    None,
                    None,
                );
            }
        }
    }
    // No set the case can meet: report the weakest requirement.
    chosen(fallback.unwrap_or(MFA | COMPLIANT | JOINED), grants, case)
}

/// Whether a requirement set satisfies every applying policy (each through one alternative).
fn covers(set: u8, grants: &[Grant]) -> bool {
    grants
        .iter()
        .all(|g| g.alternatives.iter().any(|a| a & !set == 0))
}

/// The outcome for the chosen set, whether the case can meet it, and the alternative when not.
fn chosen(set: u8, grants: &[Grant], case: &SignInCase) -> Combined {
    let met = can_be_met(set, grants, case);
    let alternative = match met {
        CanBeMet::No { .. } => Some(alternative(set, grants, case)),
        _ => None,
    };
    (outcome_of(set), Some(met), alternative)
}

/// Whether another requirement set the policies accept can be met by the case. Sets are tried
/// from weakest to strongest; the first the case can meet is named.
// doc: /microsoftdocs/entra-docs | grant controls require all the selected controls require one of the selected controls block access custom controls terms of use | with Require one of the selected controls, any one of the selected controls satisfies the policy
// doc: /microsoftdocs/entra-docs | Exchange ActiveSync legacy authentication require compliant device or multifactor authentication grant controls not supported device state blocked | legacy authentication clients don't support MFA and don't pass device state, so they are blocked by grant controls like requiring MFA or compliant devices
fn alternative(picked: u8, grants: &[Grant], case: &SignInCase) -> Alternative {
    let mut unknown = None;
    for set in CANDIDATES {
        if set == picked || !covers(set, grants) {
            continue;
        }
        match can_be_met(set, grants, case) {
            CanBeMet::Yes => {
                let controls = [MFA, COMPLIANT, JOINED]
                    .into_iter()
                    .filter(|bit| set & bit != 0)
                    .map(|bit| requiring_policy(bit, set, grants).1)
                    .collect();
                return Alternative::Available {
                    requirement: outcome_of(set),
                    controls,
                };
            }
            CanBeMet::Unknown { path } => {
                if unknown.is_none() {
                    unknown = Some(path);
                }
            }
            CanBeMet::No { .. } => {}
        }
    }
    match unknown {
        Some(path) => Alternative::Unknown { path },
        None => Alternative::NoneAvailable,
    }
}

/// One control's verdict for the case.
enum Check {
    Yes,
    No(Unmet),
    Unknown(&'static str),
}

/// Whether the case can meet the chosen requirement set. Any control a doc says can't be met
/// gives No; otherwise any undecided control gives Unknown; otherwise Yes.
fn can_be_met(set: u8, grants: &[Grant], case: &SignInCase) -> CanBeMet {
    let mut unknown = None;
    for bit in [MFA, COMPLIANT, JOINED] {
        if set & bit == 0 {
            continue;
        }
        match check(bit, case) {
            Check::Yes if bit == MFA && custom_strength_needed(set, grants) => {
                if unknown.is_none() {
                    unknown = Some("account.authenticationMethods");
                }
            }
            Check::Yes => {}
            Check::No(reason) => {
                let (policy_id, control) = requiring_policy(bit, set, grants);
                return CanBeMet::No {
                    policy_id,
                    control,
                    reason,
                };
            }
            Check::Unknown(path) => {
                if unknown.is_none() {
                    unknown = Some(path);
                }
            }
        }
    }
    match unknown {
        Some(path) => CanBeMet::Unknown { path: path.into() },
        None => CanBeMet::Yes,
    }
}

/// The id of the built-in Multifactor authentication strength.
const BUILT_IN_MULTIFACTOR_STRENGTH: &str = "00000000-0000-0000-0000-000000000002";

/// Whether some policy needs MFA within `set` and asks for it through an authentication strength
/// other than the built-in Multifactor one. Such a strength may allow only methods the account
/// has not registered, which the case does not say.
// doc: /microsoftdocs/entra-docs | authentication strength and require multifactor authentication cannot be used together same policy grant | the built-in Multifactor authentication strength is equivalent to the Require multifactor authentication control
fn custom_strength_needed(set: u8, grants: &[Grant]) -> bool {
    grants.iter().any(|g| {
        let needs_mfa = !g.alternatives.iter().any(|a| a & !set == 0 && a & MFA == 0);
        needs_mfa
            && matches!(
                control_for(MFA, &g.demand.controls),
                Control::AuthenticationStrength { id, .. }
                    if id.as_deref() != Some(BUILT_IN_MULTIFACTOR_STRENGTH)
            )
    })
}

/// The policy (first by id) that needs `bit` within `set`: none of its alternatives inside the
/// set does without it. Returns its id and the control, as written, that carries the bit.
fn requiring_policy(bit: u8, set: u8, grants: &[Grant]) -> (String, Control) {
    let needs = |g: &&Grant| !g.alternatives.iter().any(|a| a & !set == 0 && a & bit == 0);
    let g = grants.iter().find(needs).or_else(|| {
        grants
            .iter()
            .find(|g| g.alternatives.iter().any(|a| a & bit != 0))
    });
    let Some(g) = g else {
        return (String::new(), control_for(bit, &[]));
    };
    (g.id.to_string(), control_for(bit, &g.demand.controls))
}

fn control_for(bit: u8, controls: &[Control]) -> Control {
    let found = controls.iter().find(|c| match c {
        Control::Mfa => bit == MFA,
        Control::AuthenticationStrength {
            multifactor: Some(true),
            ..
        } => bit == MFA,
        Control::Device { name } if name == "compliantDevice" => bit == COMPLIANT,
        Control::Device { .. } => bit == JOINED,
        _ => false,
    });
    match (found, bit) {
        (Some(c), _) => c.clone(),
        (None, MFA) => Control::Mfa,
        (None, COMPLIANT) => Control::Device {
            name: "compliantDevice".into(),
        },
        (None, _) => Control::Device {
            name: "domainJoinedDevice".into(),
        },
    }
}

fn platform_is(case: &SignInCase, names: &[&str]) -> bool {
    names.iter().any(|n| case.platform.eq_ignore_ascii_case(n))
}

/// The documented conditionalAccessDevicePlatform values a case can carry.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessPlatforms includePlatforms excludePlatforms conditionalAccessDevicePlatform values | values: android, iOS, windows, windowsPhone, macOS, linux, all, unknownFutureValue
const KNOWN_PLATFORMS: [&str; 6] = [
    "android",
    "iOS",
    "windows",
    "windowsPhone",
    "macOS",
    "linux",
];

/// What the docs say about one control for this case.
fn check(bit: u8, case: &SignInCase) -> Check {
    let client = case.client_app_type.as_str();
    // doc: /microsoftdocs/entra-docs | legacy authentication Exchange ActiveSync other clients cannot do multifactor authentication blocked when MFA required | legacy authentication clients (Exchange ActiveSync and other clients) don't support MFA and don't pass device state, so grant controls such as MFA or compliant devices block them
    if client.eq_ignore_ascii_case("exchangeActiveSync") || client.eq_ignore_ascii_case("other") {
        return Check::No(Unmet::LegacyClient {
            client_app_type: case.client_app_type.clone(),
        });
    }
    let browser = client.eq_ignore_ascii_case("browser");
    // doc: /microsoftdocs/entra-docs | legacy authentication Exchange ActiveSync other clients cannot do multifactor authentication blocked when MFA required | modern authentication clients are browser, and mobile apps and desktop clients
    if !browser && !client.eq_ignore_ascii_case("mobileAppsAndDesktopClients") {
        return Check::Unknown("case.clientAppType");
    }
    match bit {
        // doc: /microsoftdocs/entra-docs | Require multifactor authentication grant user not registered for MFA prompted to register combined registration | when Conditional Access requires MFA, a user without MFA methods is asked to register them when using the resource
        MFA => Check::Yes,
        COMPLIANT => {
            // doc: /microsoftdocs/entra-docs | Require device to be marked as compliant grant control device not compliant or not enrolled user blocked enroll Intune | a require-compliant-device policy blocks users whose devices aren't enrolled; devices must be registered before they can be marked compliant
            if case.device_state != DeviceState::Compliant {
                return Check::No(Unmet::DeviceNotCompliant {
                    device_state: case.device_state,
                });
            }
            // doc: /microsoftdocs/entra-docs | Conditional Access supported browsers device state compliant device policy browser support | the compliant device control only supports Windows 10+, iOS, Android, macOS and Linux Ubuntu devices
            if platform_is(case, &["windowsPhone"]) {
                return Check::No(Unmet::UnsupportedPlatform {
                    platform: case.platform.clone(),
                });
            }
            if !platform_is(case, &["windows", "iOS", "android", "macOS"]) {
                // linux (the docs name Ubuntu only) or a platform the docs do not list.
                return Check::Unknown("case.platform");
            }
            device_client(case, browser)
        }
        _ => {
            match case.join_type.as_deref() {
                None => return Check::Unknown("case.joinType"),
                Some(j) if j.eq_ignore_ascii_case(HYBRID_JOINED) => {}
                Some(j)
                    if j.eq_ignore_ascii_case("AzureAD") || j.eq_ignore_ascii_case("Workplace") =>
                {
                    return Check::No(Unmet::NotHybridJoined {
                        join_type: j.to_string(),
                    })
                }
                Some(_) => return Check::Unknown("case.joinType"),
            }
            // doc: /microsoftdocs/entra-docs | Require Microsoft Entra hybrid joined device grant control domainJoinedDevice trustType ServerAD | the hybrid joined device control only supports domain-joined Windows down-level and Windows current devices
            if !platform_is(case, &KNOWN_PLATFORMS) {
                return Check::Unknown("case.platform");
            }
            if !platform_is(case, &["windows"]) {
                return Check::No(Unmet::UnsupportedPlatform {
                    platform: case.platform.clone(),
                });
            }
            device_client(case, browser)
        }
    }
}

/// A device control through a browser depends on the browser family. Without one it stays
/// undecided. Through any other modern client it is Yes.
// doc: /microsoftdocs/entra-docs | Conditional Access supported browsers operating systems satisfy device policy compliant device requirement device authentication private mode cookies disabled | to satisfy a device policy, only the listed browsers per operating system support device authentication; the device check fails in private mode or with cookies disabled
fn device_client(case: &SignInCase, through_browser: bool) -> Check {
    if !through_browser {
        return Check::Yes;
    }
    match case.browser {
        None => Check::Unknown("case.browser"),
        // doc: /microsoftdocs/entra-docs | Conditional Access supported browsers operating systems satisfy device policy compliant device requirement device authentication private mode cookies disabled | Microsoft's browser is listed for every operating system in the table (Windows client and server, iOS, Android, macOS, Linux desktop); the user must be signed in to it to pass the device identity
        Some(BrowserFamily::Microsoft) => Check::Yes,
        // doc: /microsoftdocs/entra-docs | Conditional Access supported browsers operating systems satisfy device policy compliant device requirement device authentication private mode cookies disabled | on iOS with a non-Microsoft device management service, only Microsoft's browser supports device policy; the case does not say which service manages the device
        Some(BrowserFamily::ListedOther) if platform_is(case, &["iOS"]) => {
            Check::Unknown("case.deviceManagement")
        }
        Some(BrowserFamily::ListedOther) => Check::Yes,
        Some(BrowserFamily::Unlisted) => Check::No(Unmet::UnsupportedBrowser {
            browser: BrowserFamily::Unlisted,
        }),
    }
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
            Outcome::Partly { decided, also_if } => {
                write!(f, "{decided}")?;
                for a in also_if {
                    write!(
                        f,
                        "; also {} if policy {} applies (can't tell: {})",
                        a.would, a.policy_id, a.condition
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for Would {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Would::Block => write!(f, "blocked"),
            Would::Require { requirement } => write!(f, "{requirement}"),
            Would::NotKnown => write!(f, "a requirement the tool can't read"),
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
            PolicyResult::NotEvaluated { condition, .. } => write!(f, "not evaluated: {condition}"),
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
            join_type: None,
            browser: None,
            location_kind_only: false,
        }
    }

    fn account() -> Account {
        Account {
            id: USER.into(),
            ..Account::default()
        }
    }

    /// Design delta v1 D2: only an undecided policy applies, so nothing is required unless it does.
    fn only_undecided(id: &str, condition: &str, would: Would) -> Outcome {
        Outcome::Partly {
            decided: Box::new(Outcome::NothingRequired),
            also_if: vec![AlsoIf {
                policy_id: id.into(),
                condition: condition.into(),
                would,
            }],
        }
    }

    fn outcome(policies: &[Policy], c: &SignInCase) -> Outcome {
        evaluate(
            policies,
            c,
            &account(),
            &StrengthCatalog::new(),
            &EvaluateOptions::new(),
        )
        .outcome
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
            only_undecided("p1", "grantControls.termsOfUse", Would::NotKnown)
        );
        let a = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa", "approvedApplication"]),
        )];
        assert_eq!(
            outcome(&a, &case(DeviceState::Compliant)),
            only_undecided("p1", "grantControls.builtInControls", Would::NotKnown)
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
            &EvaluateOptions::new(),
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
            &EvaluateOptions::new(),
        );
        let e2 = evaluate(
            &[b, a],
            &c,
            &account(),
            &StrengthCatalog::new(),
            &EvaluateOptions::new(),
        );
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
        let r = |c: &SignInCase| {
            applicability(
                &p,
                c,
                &account(),
                &StrengthCatalog::new(),
                &EvaluateOptions::new(),
            )
        };
        assert_eq!(r(&c).condition_path(), Some("conditions.signInRiskLevels"));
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
            &EvaluateOptions::new(),
        );
        assert_eq!(r.condition_path(), Some("conditions.signInRiskLevels"));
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
                &EvaluateOptions::new(),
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
            r(sel.clone(), &guest).condition_path(),
            Some("conditions.users.excludeGuestsOrExternalUsers")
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
            only_undecided("p1", "conditions.locations.excludeLocations", Would::Block)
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
            applicability(
                &p,
                &c,
                &account(),
                &StrengthCatalog::new(),
                &EvaluateOptions::new(),
            )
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
            r(json!({"includeApplications": ["Office365"]}), APP).condition_path(),
            Some("conditions.applications.includeApplications")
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

    fn eval_with(policies: &[Policy], c: &SignInCase, options: &EvaluateOptions) -> Evaluation {
        evaluate(policies, c, &account(), &StrengthCatalog::new(), options)
    }

    #[test]
    fn two_risk_conditions_give_two_paths() {
        let p = [
            policy(
                "p1",
                "enabled",
                all(json!({"signInRiskLevels": ["high"]})),
                grant("OR", &["mfa"]),
            ),
            policy(
                "p2",
                "enabled",
                all(json!({"userRiskLevels": ["high"]})),
                grant("OR", &["mfa"]),
            ),
        ];
        let e = eval_with(&p, &case(DeviceState::Unmanaged), &EvaluateOptions::new());
        let paths: Vec<Option<&str>> = e
            .policies
            .iter()
            .map(|t| t.result.condition_path())
            .collect();
        assert_eq!(
            paths,
            vec![
                Some("conditions.signInRiskLevels"),
                Some("conditions.userRiskLevels")
            ]
        );
        assert_ne!(paths[0], paths[1]);
        // The outcome names the first policy by id, with the same path as its trace.
        assert_eq!(e.outcome.condition_path(), paths[0]);
        // Only undecided policies: the decided part is "nothing required", which the case meets.
        assert_eq!(e.can_be_met, Some(CanBeMet::Yes));
    }

    #[test]
    fn can_be_met_twins() {
        let mfa = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa"]),
        )];
        let mut c = case(DeviceState::Unmanaged);
        assert_eq!(
            eval_with(&mfa, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Yes)
        );
        c.client_app_type = "exchangeActiveSync".into();
        let e = eval_with(&mfa, &c, &EvaluateOptions::new());
        assert_eq!(e.outcome, Outcome::MfaOnly);
        assert_eq!(
            e.can_be_met,
            Some(CanBeMet::No {
                policy_id: "p1".into(),
                control: Control::Mfa,
                reason: Unmet::LegacyClient {
                    client_app_type: "exchangeActiveSync".into()
                }
            })
        );
        c.client_app_type = "someFutureClient".into();
        assert_eq!(
            eval_with(&mfa, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Unknown {
                path: "case.clientAppType".into()
            })
        );
        let block = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["block"]),
        )];
        assert_eq!(
            eval_with(&block, &c, &EvaluateOptions::new()).can_be_met,
            None
        );
        // Nothing required: nothing to meet.
        assert_eq!(
            eval_with(&[], &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Yes)
        );
    }

    #[test]
    fn can_be_met_names_the_policy_that_needs_the_control() {
        // p1 can be met by MFA alone, p2 needs a compliant device: p2 is named.
        let p = [
            policy("p1", "enabled", all(json!({})), grant("OR", &["mfa"])),
            policy(
                "p2",
                "enabled",
                all(json!({})),
                grant("OR", &["compliantDevice"]),
            ),
        ];
        let e = eval_with(&p, &case(DeviceState::Unmanaged), &EvaluateOptions::new());
        assert_eq!(e.outcome, Outcome::MfaPlusDevice);
        assert_eq!(
            e.can_be_met,
            Some(CanBeMet::No {
                policy_id: "p2".into(),
                control: Control::Device {
                    name: "compliantDevice".into()
                },
                reason: Unmet::DeviceNotCompliant {
                    device_state: DeviceState::Unmanaged
                }
            })
        );
    }

    #[test]
    fn device_control_through_a_browser_is_unknown_and_through_an_app_is_yes() {
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["compliantDevice"]),
        )];
        let mut c = case(DeviceState::Compliant);
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Unknown {
                path: "case.browser".into()
            })
        );
        c.client_app_type = "mobileAppsAndDesktopClients".into();
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Yes)
        );
        c.platform = "windowsPhone".into();
        assert!(matches!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::No {
                reason: Unmet::UnsupportedPlatform { .. },
                ..
            })
        ));
    }

    #[test]
    fn join_type_twins() {
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa", "domainJoinedDevice"]),
        )];
        let mut c = case(DeviceState::ManagedNotCompliant);
        c.client_app_type = "mobileAppsAndDesktopClients".into();
        assert!(matches!(
            eval_with(&p, &c, &EvaluateOptions::new()).outcome,
            Outcome::NotEvaluated { .. }
        ));
        c.join_type = Some("ServerAD".into());
        let e = eval_with(&p, &c, &EvaluateOptions::new());
        assert_eq!(e.outcome, Outcome::DeviceOnly);
        assert_eq!(e.can_be_met, Some(CanBeMet::Yes));
        c.join_type = Some("AzureAD".into());
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).outcome,
            Outcome::MfaOnly
        );
        c.join_type = Some("somethingNew".into());
        assert!(matches!(
            eval_with(&p, &c, &EvaluateOptions::new()).outcome,
            Outcome::NotEvaluated { .. }
        ));
    }

    #[test]
    fn join_type_decides_a_trust_type_filter() {
        let p = policy(
            "p1",
            "enabled",
            all(
                json!({"devices": {"deviceFilter": {"mode": "include", "rule": "device.trustType -eq \"ServerAD\""}}}),
            ),
            grant("OR", &["mfa"]),
        );
        let r = |c: &SignInCase| {
            applicability(
                &p,
                c,
                &account(),
                &StrengthCatalog::new(),
                &EvaluateOptions::new(),
            )
        };
        let mut c = case(DeviceState::ManagedNotCompliant);
        assert_eq!(
            r(&c).condition_path(),
            Some("conditions.devices.deviceFilter.rule")
        );
        c.join_type = Some("ServerAD".into());
        assert!(matches!(r(&c), PolicyResult::Applies { .. }));
        c.join_type = Some("Workplace".into());
        assert!(matches!(r(&c), PolicyResult::DoesNotApply(_)));
        // A case that contradicts itself is not decided.
        let mut attrs = DeviceAttributes::new();
        attrs.insert("trustType".into(), Some("AzureAD".into()));
        c.device_attributes = Some(attrs);
        assert_eq!(
            r(&c).condition_path(),
            Some("conditions.devices.deviceFilter.rule")
        );
    }

    #[test]
    fn home_tenant_twins() {
        let p = policy(
            "p1",
            "enabled",
            all(json!({"users": {"includeGuestsOrExternalUsers": {
                "guestOrExternalUserTypes": "b2bCollaborationGuest",
                "externalTenants": {"membershipKind": "enumerated", "members": ["00000000-0000-0000-0000-000000000001"]}
            }}})),
            grant("OR", &["mfa"]),
        );
        let r = |acc: &Account| {
            applicability(
                &p,
                &case(DeviceState::Unmanaged),
                acc,
                &StrengthCatalog::new(),
                &EvaluateOptions::new(),
            )
        };
        let mut guest = account();
        guest.guest = true;
        guest.guest_type = Some("b2bCollaborationGuest".into());
        assert_eq!(
            r(&guest).condition_path(),
            Some("conditions.users.includeGuestsOrExternalUsers")
        );
        guest.home_tenant_id = Some("00000000-0000-0000-0000-000000000001".into());
        assert!(matches!(r(&guest), PolicyResult::Applies { .. }));
        guest.home_tenant_id = Some("00000000-0000-0000-0000-000000000002".into());
        assert!(matches!(r(&guest), PolicyResult::DoesNotApply(_)));
    }

    #[test]
    fn suite_map_twins() {
        let r = |apps: Value, options: &EvaluateOptions| {
            let p = policy(
                "p1",
                "enabled",
                all(json!({"applications": apps})),
                grant("OR", &["mfa"]),
            );
            applicability(
                &p,
                &case(DeviceState::Unmanaged),
                &account(),
                &StrengthCatalog::new(),
                options,
            )
        };
        let include = json!({"includeApplications": ["SuiteA"]});
        let exclude = json!({"includeApplications": ["All"], "excludeApplications": ["SuiteA"]});
        let none = EvaluateOptions::new();
        let mut map = ApplicationSuites::new();
        map.insert("SuiteA".into(), vec![APP.into()]);
        let with = EvaluateOptions::new().with_suites(map);
        let mut other_map = ApplicationSuites::new();
        other_map.insert(
            "SuiteA".into(),
            vec!["00000000-0000-0000-0000-000000000081".into()],
        );
        let other = EvaluateOptions::new().with_suites(other_map);
        assert_eq!(
            r(include.clone(), &none).condition_path(),
            Some("conditions.applications.includeApplications")
        );
        assert!(matches!(
            r(include.clone(), &with),
            PolicyResult::Applies { .. }
        ));
        assert!(matches!(r(include, &other), PolicyResult::DoesNotApply(_)));
        assert_eq!(
            r(exclude.clone(), &none).condition_path(),
            Some("conditions.applications.excludeApplications")
        );
        assert!(matches!(
            r(exclude.clone(), &with),
            PolicyResult::DoesNotApply(_)
        ));
        assert!(matches!(r(exclude, &other), PolicyResult::Applies { .. }));
    }

    #[test]
    fn custom_strength_twins() {
        let strength = |id: &str| {
            policy(
                "p1",
                "enabled",
                all(json!({})),
                json!({"operator": "OR", "authenticationStrength": {"id": id, "allowedCombinations": ["fido2"]}}),
            )
        };
        let c = case(DeviceState::Unmanaged);
        let custom = eval_with(
            &[strength("00000000-0000-0000-0000-000000000090")],
            &c,
            &EvaluateOptions::new(),
        );
        assert_eq!(custom.outcome, Outcome::MfaOnly);
        assert_eq!(
            custom.can_be_met,
            Some(CanBeMet::Unknown {
                path: "account.authenticationMethods".into()
            })
        );
        let built_in = eval_with(
            &[strength(BUILT_IN_MULTIFACTOR_STRENGTH)],
            &c,
            &EvaluateOptions::new(),
        );
        assert_eq!(built_in.can_be_met, Some(CanBeMet::Yes));
    }

    #[test]
    fn alternative_twins() {
        // Exchange ActiveSync facing "mfa OR compliantDevice" on a device that isn't compliant:
        // MFA is chosen, can't be met, and no other accepted control is available.
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["mfa", "compliantDevice"]),
        )];
        let mut c = case(DeviceState::ManagedNotCompliant);
        c.client_app_type = "exchangeActiveSync".into();
        let e = eval_with(&p, &c, &EvaluateOptions::new());
        assert_eq!(e.outcome, Outcome::MfaOnly);
        assert!(matches!(e.can_be_met, Some(CanBeMet::No { .. })));
        assert_eq!(e.alternative, Some(Alternative::NoneAvailable));
        // Twin: a modern client on a compliant device that the platform can't use for the
        // compliant device control, with MFA accepted too: MFA is available.
        let mut c = case(DeviceState::Compliant);
        c.client_app_type = "mobileAppsAndDesktopClients".into();
        c.platform = "windowsPhone".into();
        let e = eval_with(&p, &c, &EvaluateOptions::new());
        assert_eq!(e.outcome, Outcome::DeviceOnly);
        assert!(matches!(
            e.can_be_met,
            Some(CanBeMet::No {
                reason: Unmet::UnsupportedPlatform { .. },
                ..
            })
        ));
        assert_eq!(
            e.alternative,
            Some(Alternative::Available {
                requirement: Outcome::MfaOnly,
                controls: vec![Control::Mfa]
            })
        );
        // Twin: the same case with only device controls accepted; the hybrid joined control
        // needs a join type the case doesn't give, so the alternative is undecided.
        let q = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["compliantDevice", "domainJoinedDevice"]),
        )];
        assert_eq!(
            eval_with(&q, &c, &EvaluateOptions::new()).alternative,
            Some(Alternative::Unknown {
                path: "case.joinType".into()
            })
        );
        // No alternative is given when the requirement can be met.
        let c = case(DeviceState::Unmanaged);
        let e = eval_with(&p, &c, &EvaluateOptions::new());
        assert_eq!(e.can_be_met, Some(CanBeMet::Yes));
        assert_eq!(e.alternative, None);
    }

    #[test]
    fn browser_twins() {
        let p = [policy(
            "p1",
            "enabled",
            all(json!({})),
            grant("OR", &["compliantDevice", "mfa"]),
        )];
        let mut c = case(DeviceState::Compliant);
        // Without a browser family the device control through a browser stays undecided.
        let e = eval_with(&p, &c, &EvaluateOptions::new());
        assert_eq!(e.outcome, Outcome::DeviceOnly);
        assert_eq!(
            e.can_be_met,
            Some(CanBeMet::Unknown {
                path: "case.browser".into()
            })
        );
        assert_eq!(e.alternative, None);
        c.browser = Some(BrowserFamily::Microsoft);
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Yes)
        );
        c.browser = Some(BrowserFamily::ListedOther);
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Yes)
        );
        c.platform = "iOS".into();
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Unknown {
                path: "case.deviceManagement".into()
            })
        );
        c.platform = "windows".into();
        c.browser = Some(BrowserFamily::Unlisted);
        let e = eval_with(&p, &c, &EvaluateOptions::new());
        assert_eq!(
            e.can_be_met,
            Some(CanBeMet::No {
                policy_id: "p1".into(),
                control: Control::Device {
                    name: "compliantDevice".into()
                },
                reason: Unmet::UnsupportedBrowser {
                    browser: BrowserFamily::Unlisted
                }
            })
        );
        assert_eq!(
            e.alternative,
            Some(Alternative::Available {
                requirement: Outcome::MfaOnly,
                controls: vec![Control::Mfa]
            })
        );
        // The browser family is ignored for other clients.
        c.client_app_type = "mobileAppsAndDesktopClients".into();
        assert_eq!(
            eval_with(&p, &c, &EvaluateOptions::new()).can_be_met,
            Some(CanBeMet::Yes)
        );
    }

    #[test]
    fn location_kind_only_twins() {
        const NAMED: &str = "00000000-0000-0000-0000-000000000070";
        let p = [policy(
            "p1",
            "enabled",
            all(json!({"locations": {"includeLocations": ["All"], "excludeLocations": [NAMED]}})),
            grant("OR", &["mfa"]),
        )];
        let mut c = case(DeviceState::Unmanaged);
        c.trusted_location = Some(false);
        c.compliant_network = Some(false);
        // No location and not kind-only: matches no named location (unchanged reading).
        assert_eq!(outcome(&p, &c), Outcome::MfaOnly);
        // Kind only: the named location is undecided.
        c.location_kind_only = true;
        assert_eq!(
            outcome(&p, &c),
            only_undecided(
                "p1",
                "conditions.locations.excludeLocations",
                Would::Require {
                    requirement: Box::new(Outcome::MfaOnly)
                }
            )
        );
        // The case names the id: decided.
        c.location = Some(NAMED.into());
        assert_eq!(outcome(&p, &c), Outcome::NothingRequired);
        c.location = Some("00000000-0000-0000-0000-000000000071".into());
        assert_eq!(outcome(&p, &c), Outcome::MfaOnly);
    }

    // Real-tenant run 12-16, bug 1: one undecided policy no longer wipes what the others decided.
    fn demand_of(controls: Vec<Control>) -> GrantDemand {
        GrantDemand {
            operator: Some("OR".into()),
            controls,
        }
    }

    fn applies(controls: Vec<Control>) -> PolicyResult {
        PolicyResult::Applies {
            via: Via::AllUsers,
            grant: demand_of(controls),
        }
    }

    fn undecided(condition: &str, grant: Option<Vec<Control>>) -> PolicyResult {
        PolicyResult::NotEvaluated {
            condition: condition.into(),
            grant: grant.map(demand_of),
        }
    }

    const LOC: &str = "conditions.locations.excludeLocations";
    const RISK: &str = "conditions.userRiskLevels";

    #[test]
    fn combine_a_decided_block_wins_over_an_undecided_policy() {
        let c = case(DeviceState::Unmanaged);
        let block = applies(vec![Control::Block]);
        let loc = undecided(LOC, Some(vec![Control::Block]));
        for order in [
            vec![("a", &block), ("b", &loc)],
            vec![("b", &loc), ("a", &block)],
        ] {
            assert_eq!(combine_results(&order, &c).0, Outcome::Blocked);
        }
    }

    #[test]
    fn combine_keeps_the_decided_outcome_and_names_what_may_also_apply() {
        let c = case(DeviceState::Unmanaged);
        let mfa = applies(vec![Control::Mfa]);
        let loc = undecided(LOC, Some(vec![Control::Block]));
        let want = Outcome::Partly {
            decided: Box::new(Outcome::MfaOnly),
            also_if: vec![AlsoIf {
                policy_id: "b".into(),
                condition: LOC.into(),
                would: Would::Block,
            }],
        };
        for order in [
            vec![("a", &mfa), ("b", &loc)],
            vec![("b", &loc), ("a", &mfa)],
        ] {
            assert_eq!(combine_results(&order, &c).0, want);
        }
        assert_eq!(
            want.to_string(),
            "MFA only; also blocked if policy b applies (can't tell: conditions.locations.excludeLocations)"
        );
    }

    #[test]
    fn combine_real_tenant_shape_mfa_for_all_plus_an_unreadable_risk_policy() {
        // An MFA-for-all policy, and a user-risk policy that no generated case can decide, whose
        // grant the model doesn't know (risk remediation): MFA, plus "not known", never wiped.
        let c = case(DeviceState::Unmanaged);
        let mfa = applies(vec![Control::Mfa]);
        let risk = undecided(
            RISK,
            Some(vec![Control::Other {
                member: "builtInControls".into(),
                value: "riskRemediation".into(),
            }]),
        );
        let out = combine_results(&[("mfa", &mfa), ("risk", &risk)], &c).0;
        assert_eq!(
            out,
            Outcome::Partly {
                decided: Box::new(Outcome::MfaOnly),
                also_if: vec![AlsoIf {
                    policy_id: "risk".into(),
                    condition: RISK.into(),
                    would: Would::NotKnown,
                }],
            }
        );
    }

    #[test]
    fn combine_only_undecided_is_nothing_required_plus_what_may_apply_and_a_no_control_policy_adds_nothing(
    ) {
        // Design delta v1 D2: no decided policy applies (for example an excluded account), so the
        // decided part is "nothing required", and every undecided policy is named on top of it.
        let c = case(DeviceState::Unmanaged);
        let loc = undecided(LOC, Some(vec![Control::Block]));
        let risk = undecided(RISK, None);
        assert_eq!(
            combine_results(&[("a", &loc), ("b", &risk)], &c).0,
            Outcome::Partly {
                decided: Box::new(Outcome::NothingRequired),
                also_if: vec![
                    AlsoIf {
                        policy_id: "a".into(),
                        condition: LOC.into(),
                        would: Would::Block,
                    },
                    AlsoIf {
                        policy_id: "b".into(),
                        condition: RISK.into(),
                        would: Would::NotKnown,
                    },
                ],
            }
        );
        // An undecided policy that demands no control can't change anything.
        let mfa = applies(vec![Control::Mfa]);
        let nothing = undecided(LOC, Some(vec![]));
        assert_eq!(
            combine_results(&[("a", &mfa), ("b", &nothing)], &c).0,
            Outcome::MfaOnly
        );
        // An undecided MFA policy over a decided nothing-required: partly, never plain "nothing".
        let none = applies(vec![]);
        let maybe_mfa = undecided(RISK, Some(vec![Control::Mfa]));
        assert_eq!(
            combine_results(&[("a", &none), ("b", &maybe_mfa)], &c).0,
            Outcome::Partly {
                decided: Box::new(Outcome::NothingRequired),
                also_if: vec![AlsoIf {
                    policy_id: "b".into(),
                    condition: RISK.into(),
                    would: Would::Require {
                        requirement: Box::new(Outcome::MfaOnly)
                    },
                }],
            }
        );
    }

    // Design delta v1 D1: an MFA policy for all applications that excludes one application applies
    // to a sign-in to an application no policy names, and not to the excluded one.
    #[test]
    fn all_apps_with_one_exclusion_applies_to_any_other_app_not_the_excluded_one() {
        const X: &str = "00000000-0000-0000-0000-0000000000e1";
        let p = policy(
            "p",
            "enabled",
            all(
                json!({"applications": {"includeApplications": ["All"], "excludeApplications": [X]}}),
            ),
            grant("OR", &["mfa"]),
        );
        let mut c = case(DeviceState::Unmanaged);
        c.application = crate::cases::OTHER_APPLICATION.into();
        assert_eq!(outcome(std::slice::from_ref(&p), &c), Outcome::MfaOnly);
        c.application = X.into();
        assert_eq!(
            outcome(std::slice::from_ref(&p), &c),
            Outcome::NothingRequired
        );
        // The question "All" asks (is every application covered?) still answers no.
        c.application = "All".into();
        assert_eq!(outcome(&[p], &c), Outcome::NothingRequired);
    }

    // AND-partial design (key 25542807): an AND grant keeps its mapped controls as a decided floor
    // and names each unmapped control; OR grants and all-unmapped AND grants stay unknown.
    fn and_of(controls: Vec<Control>, op: &str) -> PolicyResult {
        PolicyResult::Applies {
            via: Via::AllUsers,
            grant: GrantDemand {
                operator: Some(op.into()),
                controls,
            },
        }
    }

    fn remediation() -> Control {
        Control::Other {
            member: "builtInControls".into(),
            value: "riskRemediation".into(),
        }
    }

    fn strength(multifactor: Option<bool>) -> Control {
        Control::AuthenticationStrength {
            id: Some("s".into()),
            multifactor,
        }
    }

    #[test]
    fn and_grant_keeps_its_mapped_controls_and_names_the_unmapped_one() {
        let c = case(DeviceState::Compliant);
        let named = |decided: Outcome| Outcome::Partly {
            decided: Box::new(decided),
            also_if: vec![AlsoIf {
                policy_id: "p".into(),
                condition: "grantControls.builtInControls: riskRemediation".into(),
                would: Would::NotKnown,
            }],
        };
        let r = and_of(vec![strength(Some(true)), remediation()], "AND");
        assert_eq!(combine_results(&[("p", &r)], &c).0, named(Outcome::MfaOnly));
        let r = and_of(
            vec![
                Control::Device {
                    name: "compliantDevice".into(),
                },
                remediation(),
            ],
            "AND",
        );
        assert_eq!(
            combine_results(&[("p", &r)], &c).0,
            named(Outcome::DeviceOnly)
        );
        // A block in an AND grant still blocks.
        let r = and_of(vec![Control::Block, remediation()], "AND");
        assert_eq!(combine_results(&[("p", &r)], &c).0, Outcome::Blocked);
    }

    #[test]
    fn or_grants_and_all_unmapped_and_grants_stay_unknown() {
        let c = case(DeviceState::Compliant);
        let unknown = |condition: &str| Outcome::Partly {
            decided: Box::new(Outcome::NothingRequired),
            also_if: vec![AlsoIf {
                policy_id: "p".into(),
                condition: condition.into(),
                would: Would::NotKnown,
            }],
        };
        // OR: the unmapped control might be the weakest alternative, so nothing is decided.
        let r = and_of(vec![Control::Mfa, remediation()], "OR");
        assert_eq!(
            combine_results(&[("p", &r)], &c).0,
            unknown("grantControls.builtInControls")
        );
        // A single-factor-only strength is not MFA: with risk remediation nothing maps, so the
        // decided part is never "MFA only" (review note on the key).
        let r = and_of(vec![strength(Some(false)), remediation()], "AND");
        let out = combine_results(&[("p", &r)], &c).0;
        assert_eq!(out, unknown("grantControls.authenticationStrength"));
        assert!(
            !matches!(out, Outcome::Partly { ref decided, .. } if **decided == Outcome::MfaOnly)
        );
    }
}
