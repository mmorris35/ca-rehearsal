//! The coverage view: every user against every policy (the matrix) and against every sign-in case
//! (the outcome map).
//!
//! The caller builds a [`TenantSnapshot`] from its reads; this module does no I/O. Each read says
//! whether it is complete, partial (a paging cap was hit) or unavailable. A cell or a pair whose
//! answer depends on a read that is not complete, and that the missing part could change, is
//! "not evaluated", naming the read. Nothing is guessed.
//!
//! The users x cases map runs the existing [`evaluate`] for each user and case. Conditional Access
//! evaluates every applicable policy together and combines them (every grant must be met, any
//! block wins); the trace of a pair is the set of every policy's result and the combined result.

use crate::cases::CaseSpec;
use crate::gate;
use crate::policy::{member_set, GuestsOrExternalUsers, Policy, PolicyState, Users};
use crate::sha256;
use crate::signin::{
    applicability, evaluate, Account, AlsoIf, Alternative, CanBeMet, EvaluateOptions, GrantDemand,
    NotApplying, Outcome, PolicyResult, SignInCase, Via,
};
use crate::strength::StrengthCatalog;
use crate::SCHEMA_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The statement every trace carries about how policies combine.
// doc: /microsoftdocs/entra-docs | multiple Conditional Access policies apply all policies must be satisfied block access overrides grant combined evaluation no precedence | multiple policies can apply at once and all applicable policies must be satisfied; a policy with the block grant control blocks the user; there is no interaction or precedence between policies
pub const COMBINATION: &str = "Conditional Access evaluates every applicable enabled policy \
together: every grant must be satisfied, and a block in any applicable policy blocks. Report-only \
policies are evaluated and never enforced.";

/// The note a report carries when the users read is unavailable.
pub const USERS_NOT_READ: &str =
    "users read unavailable: no user is listed and the whole matrix is not evaluated";

/// The note a report carries when a role may be held through a group.
pub const ROLES_THROUGH_GROUPS: &str = "some roles are assigned through a group: the docs don't \
confirm that Conditional Access counts them as active, so cells that depend on them are not \
evaluated";

/// The note a report carries when the eligible-role read is not complete.
pub const ELIGIBLE_NOT_READ: &str = "eligible roles not read: activated rows not computed";

// ---------------------------------------------------------------------------------------------
// The snapshot the caller builds.

/// Whether a read returned everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReadStatus {
    Complete,
    /// Some results are missing, for example because a paging cap was hit. What was read is
    /// true; what is absent is unknown.
    Partial,
    /// Nothing was read, for example after a 403.
    Unavailable,
}

/// The status of the reads that are not per group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reads {
    pub users: ReadStatus,
    pub active_roles: ReadStatus,
    pub eligible_roles: ReadStatus,
}

/// One user from the users read.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | user resource type externalUserState PendingAcceptance Accepted userType Member Guest accountEnabled creationType Invitation | userType is Member or Guest; externalUserState is PendingAcceptance or Accepted for a guest invited through the invitation API and null for all other users; accountEnabled is true when the account is enabled
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryUser {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub user_principal_name: String,
    #[serde(default)]
    pub user_type: Option<String>,
    #[serde(default)]
    pub external_user_state: Option<String>,
    pub account_enabled: bool,
}

/// The membership read of one group a policy names (include or exclude).
// doc: /microsoftgraph/microsoft-graph-docs-contrib | group transitiveMembers list direct members nested groups members paging nextLink | transitiveMembers returns the members of the group including members of nested groups, as a flat list
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupRead {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    /// Transitive user members (direct and nested).
    #[serde(default)]
    pub members: Vec<String>,
    /// The user members that are direct members.
    #[serde(default)]
    pub direct_members: Vec<String>,
    pub read: ReadStatus,
    /// Transitive members that are not users (devices, service principals, contacts, groups):
    /// dropped, and counted here so the report can say so.
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | group List transitiveMembers permissions delegated GroupMember.Read.All Directory.Read.All returns users devices service principals @odata.type microsoft.graph.user cast | a group's members can be users, groups, devices, service principals and contacts; each member carries @odata.type
    #[serde(default, skip_serializing_if = "is_zero")]
    pub non_user_members_dropped: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// A directory role's name, by role template id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleName {
    pub template_id: String,
    pub display_name: String,
}

/// Active or eligible.
// doc: /microsoftdocs/entra-docs | Conditional Access directory roles assignment eligible Privileged Identity Management role must be activated policy applies only active role assignments | an eligible assignment requires the user to activate the role before using it; an active assignment needs no action
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AssignmentKind {
    Active,
    Eligible,
}

/// One role assignment of a user.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | roleEligibilityScheduleInstance roleAssignmentScheduleInstance principalId roleDefinitionId directory role template id list eligible active assignments | role assignment and eligibility schedule instances carry principalId, roleDefinitionId and directoryScopeId
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleAssignment {
    pub principal_id: String,
    pub role_template_id: String,
    pub kind: AssignmentKind,
    /// `/` for the whole directory. `None` is read as `/`.
    #[serde(default)]
    pub directory_scope_id: Option<String>,
}

/// A role assignment that may reach a user through a group: either the principal is a group (a
/// role-assignable group), or the principal is a user whose assignment the read marks as not
/// direct. The docs don't confirm that Conditional Access counts such a role as "actively
/// assigned", so a cell that depends on one is not evaluated.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleAssignmentScheduleInstances directory active assignments permissions RoleAssignmentSchedule.Read.Directory RoleManagement.Read.Directory assignmentType Assigned Activated memberType Direct Group Inherited | principalId is a user, group or service principal; memberType says how the assignment is inherited: Inherited, Direct or Group
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupRoleAssignment {
    pub principal_id: String,
    pub role_template_id: String,
    pub kind: AssignmentKind,
    /// The group whose members hold the role; `None` when the principal is a user whose
    /// assignment comes through a group the read does not name.
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub directory_scope_id: Option<String>,
}

/// A named location, for its name and trusted flag.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | namedLocation ipNamedLocation isTrusted countryNamedLocation displayName id conditional access named locations | named locations have id and displayName; IP named locations carry isTrusted
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedLocation {
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub is_trusted: Option<bool>,
    /// The Graph type, `#microsoft.graph.ipNamedLocation` or
    /// `#microsoft.graph.countryNamedLocation`, when the read gave it.
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | List namedLocations permissions Policy.Read.All GET /identity/conditionalAccess/namedLocations countryNamedLocation countriesAndRegions includeUnknownCountriesAndRegions ipNamedLocation ipRanges | named locations are listed as ipNamedLocation or countryNamedLocation objects; a country location lists its countriesAndRegions
    #[serde(
        default,
        rename = "@odata.type",
        skip_serializing_if = "Option::is_none"
    )]
    pub odata_type: Option<String>,
    /// The countries and regions of a country named location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub countries_and_regions: Option<Vec<String>>,
}

impl NamedLocation {
    /// Whether this is a country named location.
    pub fn is_country(&self) -> bool {
        self.odata_type.as_deref() == Some("#microsoft.graph.countryNamedLocation")
            || self.countries_and_regions.is_some()
    }
}

/// Everything the coverage view reads. Service principals are out of scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantSnapshot {
    pub policies: Vec<Policy>,
    #[serde(default)]
    pub named_locations: Vec<NamedLocation>,
    pub users: Vec<DirectoryUser>,
    /// One entry per group a policy names. A named group without an entry counts as unavailable.
    #[serde(default)]
    pub groups: Vec<GroupRead>,
    #[serde(default)]
    pub roles: Vec<RoleName>,
    #[serde(default)]
    pub role_assignments: Vec<RoleAssignment>,
    /// Role assignments that reach users through a group (see [`GroupRoleAssignment`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_role_assignments: Vec<GroupRoleAssignment>,
    /// Eligibility rows whose principal is not a user of the users read: not counted as a user's
    /// role, and counted here so the report can say so. The caller lists them as
    /// `group_role_assignments` too (only users and groups can be eligible).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub eligible_rows_not_users: usize,
    pub reads: Reads,
    /// Object ids the operator marks as intended exceptions.
    #[serde(default)]
    pub exceptions: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Matrix states.

/// The data a "not evaluated" names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "missing", rename_all = "camelCase")]
pub enum Missing {
    /// The users read can't say (for example the guest kind).
    Users,
    /// The membership read of one group is partial or unavailable.
    GroupMembers {
        #[serde(rename = "groupId")]
        group_id: String,
        #[serde(rename = "groupName")]
        group_name: String,
    },
    ActiveRoles,
    EligibleRoles,
    /// The user may hold the role through a group; the docs don't confirm that this counts as an
    /// active assignment for Conditional Access.
    RoleThroughGroup {
        #[serde(rename = "roleId")]
        role_id: String,
        #[serde(rename = "roleName")]
        role_name: String,
        #[serde(rename = "principalId")]
        principal_id: String,
    },
    /// A policy member under `conditions.users` (or the policy root) the matcher does not
    /// evaluate.
    Member {
        member: String,
    },
}

impl Missing {
    /// Whether this names a read (as opposed to a policy member).
    pub fn is_read(&self) -> bool {
        !matches!(self, Missing::Member { .. })
    }
}

/// How a user comes into (or out of) a policy's user scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ScopePath {
    AllUsers,
    User,
    Group {
        id: String,
        name: String,
        /// `Some(false)` direct, `Some(true)` nested, `None` when a partial read can't say.
        nested: Option<bool>,
    },
    /// An active role (at rest), or an eligible role in an activated row.
    Role {
        id: String,
        name: String,
    },
    GuestType {
        #[serde(rename = "guestType")]
        guest_type: String,
    },
}

impl ScopePath {
    /// The object id an exception list would hold for this path.
    fn object_id<'a>(&'a self, user_id: &'a str) -> Option<&'a str> {
        match self {
            ScopePath::User => Some(user_id),
            ScopePath::Group { id, .. } | ScopePath::Role { id, .. } => Some(id.as_str()),
            ScopePath::AllUsers | ScopePath::GuestType { .. } => None,
        }
    }
}

/// One cell's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum CellState {
    InScope {
        via: ScopePath,
    },
    Excluded {
        via: ScopePath,
        #[serde(rename = "listedException")]
        listed_exception: bool,
        /// The include path the user also matches (exclude wins over include).
        #[serde(rename = "includedVia")]
        included_via: Option<ScopePath>,
    },
    NotInScope,
    /// In scope only while an eligible role is active; never in scope at rest.
    InScopeWhenActivated {
        #[serde(rename = "roleId")]
        role_id: String,
        #[serde(rename = "roleName")]
        role_name: String,
    },
    NotEvaluated {
        because: Missing,
    },
}

/// The activated state of a cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "activated", rename_all = "camelCase")]
pub enum Activation {
    /// The user holds no eligible-only role.
    NoEligibleRole,
    /// The state with all of the user's eligible roles active at once.
    Computed { state: CellState },
    /// The eligible-role read is not complete.
    NotComputed,
}

/// One user x policy cell: the one state, the at-rest state and the activated state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Cell {
    pub policy_id: String,
    pub state: CellState,
    pub at_rest: CellState,
    pub activated: Activation,
}

/// One user's row of the matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatrixRow {
    pub user_id: String,
    pub cells: Vec<Cell>,
}

// ---------------------------------------------------------------------------------------------
// Outcome map.

/// A policy's state, as named in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyStateName {
    Enabled,
    ReportOnly,
    Disabled,
    Unknown,
}

impl From<PolicyState> for PolicyStateName {
    fn from(s: PolicyState) -> Self {
        match s {
            PolicyState::Enabled => PolicyStateName::Enabled,
            PolicyState::ReportOnly => PolicyStateName::ReportOnly,
            PolicyState::Disabled => PolicyStateName::Disabled,
            PolicyState::Unknown => PolicyStateName::Unknown,
        }
    }
}

impl PolicyStateName {
    /// Whether the policy is counted: enabled, or a state the docs don't list (which the matcher
    /// treats as enforced and NotEvaluated). Report-only and disabled policies never count.
    pub fn counted(self) -> bool {
        matches!(self, PolicyStateName::Enabled | PolicyStateName::Unknown)
    }
}

/// One policy's result in a trace: the matcher's typed result, or a read that is missing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TraceResult {
    Applies {
        via: Via,
        grant: GrantDemand,
    },
    DoesNotApply(NotApplying),
    NotEvaluated {
        condition: String,
        /// What the policy demands if it applies (see [`PolicyResult::NotEvaluated`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<GrantDemand>,
    },
    /// The user's membership can't be decided from the reads, and it would change whether the
    /// policy applies.
    NotEvaluatedRead {
        because: Missing,
    },
    Disabled,
}

impl From<PolicyResult> for TraceResult {
    fn from(r: PolicyResult) -> Self {
        match r {
            PolicyResult::Applies { via, grant } => TraceResult::Applies { via, grant },
            PolicyResult::DoesNotApply(n) => TraceResult::DoesNotApply(n),
            PolicyResult::NotEvaluated { condition, grant } => {
                TraceResult::NotEvaluated { condition, grant }
            }
        }
    }
}

/// One policy in a trace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceEntry {
    pub id: String,
    pub name: String,
    pub state: PolicyStateName,
    pub counted: bool,
    /// The matrix cell for this row (at rest, or activated). Absent for disabled policies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<CellState>,
    pub result: TraceResult,
}

/// The combined outcome of one (user, case) pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PairOutcome {
    Blocked,
    MfaPlusDevice,
    MfaOnly,
    DeviceOnly,
    NothingRequired,
    /// The matcher could not decide a condition or grant.
    NotEvaluated {
        #[serde(rename = "policyId")]
        policy_id: String,
        condition: String,
    },
    /// A read the membership depends on is missing.
    NotEvaluatedRead {
        #[serde(rename = "policyId")]
        policy_id: String,
        because: Missing,
    },
    /// Decided by the policies that could be evaluated, while another may also apply (see
    /// [`Outcome::Partly`]). Counted only as "partly can't tell", never as its decided outcome.
    Partly {
        decided: Box<PairOutcome>,
        #[serde(rename = "alsoIf")]
        also_if: Vec<AlsoIf>,
    },
}

impl PairOutcome {
    pub fn is_not_evaluated(&self) -> bool {
        matches!(
            self,
            PairOutcome::NotEvaluated { .. } | PairOutcome::NotEvaluatedRead { .. }
        )
    }
}

impl From<Outcome> for PairOutcome {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::Blocked => PairOutcome::Blocked,
            Outcome::MfaPlusDevice => PairOutcome::MfaPlusDevice,
            Outcome::MfaOnly => PairOutcome::MfaOnly,
            Outcome::DeviceOnly => PairOutcome::DeviceOnly,
            Outcome::NothingRequired => PairOutcome::NothingRequired,
            Outcome::NotEvaluated {
                policy_id,
                condition,
            } => PairOutcome::NotEvaluated {
                policy_id,
                condition,
            },
            Outcome::Partly { decided, also_if } => PairOutcome::Partly {
                decided: Box::new(PairOutcome::from(*decided)),
                also_if,
            },
        }
    }
}

/// The trace of one (user, case) pair: every policy, as a set, and the combined result. Stored
/// once, keyed by [`trace_key`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Trace {
    pub combination: String,
    /// Every policy, sorted by id (the canonical order; displays sort by name, then id).
    pub policies: Vec<TraceEntry>,
    pub outcome: PairOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_be_met: Option<CanBeMet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternative: Option<Alternative>,
}

/// One (user, case) row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeRow {
    pub user_id: String,
    pub case_id: String,
    /// False for the at-rest row; true for the row with every eligible role active.
    pub activated: bool,
    pub outcome: PairOutcome,
    pub can_be_met: Option<CanBeMet>,
    /// Whether a counted policy excludes the user through a listed exception in this row.
    pub listed_exception: bool,
    /// The key of the row's trace.
    pub trace: String,
}

/// One bin set. The counts partition the rows: a not-evaluated row counts in `not_evaluated`;
/// a row whose requirement the case can't meet counts in `cannot_be_met`; any other row counts
/// under its outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bins {
    pub rows: usize,
    pub blocked: usize,
    pub mfa_plus_device: usize,
    pub mfa_only: usize,
    pub device_only: usize,
    pub nothing_required: usize,
    pub not_evaluated: usize,
    /// Decided by some policies while another may also apply: never counted under its decided
    /// outcome, so an undecided policy can't make a count look better than it is.
    #[serde(default)]
    pub partly_cant_tell: usize,
    /// Required, but this case cannot meet it.
    pub cannot_be_met: usize,
}

impl Bins {
    fn add(&mut self, row: &OutcomeRow) {
        self.rows += 1;
        if row.outcome.is_not_evaluated() {
            self.not_evaluated += 1;
            return;
        }
        if matches!(row.outcome, PairOutcome::Partly { .. }) {
            self.partly_cant_tell += 1;
            return;
        }
        if matches!(row.can_be_met, Some(CanBeMet::No { .. })) {
            self.cannot_be_met += 1;
            return;
        }
        match row.outcome {
            PairOutcome::Blocked => self.blocked += 1,
            PairOutcome::MfaPlusDevice => self.mfa_plus_device += 1,
            PairOutcome::MfaOnly => self.mfa_only += 1,
            PairOutcome::DeviceOnly => self.device_only += 1,
            PairOutcome::NothingRequired => self.nothing_required += 1,
            PairOutcome::NotEvaluated { .. }
            | PairOutcome::NotEvaluatedRead { .. }
            | PairOutcome::Partly { .. } => {}
        }
    }

    /// The sum of the counts, which equals `rows`.
    pub fn total(&self) -> usize {
        self.blocked
            + self.mfa_plus_device
            + self.mfa_only
            + self.device_only
            + self.nothing_required
            + self.not_evaluated
            + self.partly_cant_tell
            + self.cannot_be_met
    }
}

/// The two bin sets: at-rest rows, and activated rows. Enabled accounts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinSets {
    pub at_rest: Bins,
    pub activated: Bins,
}

/// The guest kind resolved from the users read.
// doc: /microsoftdocs/entra-docs | Conditional Access guest or external user types internal guest B2B collaboration guest user B2B collaboration member userType Guest Member externalUserState | B2B collaboration guests have an external account and UserType Guest; B2B collaboration members have an external account and UserType Member; local guests have credentials in the directory and UserType Guest; B2B collaboration guests include invited and self-service sign-up users
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum GuestKind {
    /// userType Member and never invited: an internal member, not a guest or external user.
    Member,
    /// A guest or external user whose conditionalAccessGuestOrExternalUserTypes value is known.
    Guest {
        #[serde(rename = "guestType")]
        guest_type: String,
    },
    /// A guest or external user whose type the users read can't tell (userType Guest, not
    /// invited: a local guest or a self-service sign-up).
    GuestTypeUnresolved,
    /// The users read can't tell whether this is a guest or external user.
    Unresolved,
}

/// A user as the report lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntry {
    pub id: String,
    pub display_name: String,
    pub user_principal_name: String,
    pub user_type: Option<String>,
    pub external_user_state: Option<String>,
    pub account_enabled: bool,
    pub guest_kind: GuestKind,
}

/// A policy as the report lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEntry {
    pub id: String,
    pub name: String,
    pub state: PolicyStateName,
    /// Counted in the bins and the header (enabled, or an unknown state).
    pub counted: bool,
    /// A column of the matrix (every policy but the disabled ones).
    pub mapped: bool,
}

/// The header counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    /// Every user listed, enabled or not.
    pub users: usize,
    pub enabled_users: usize,
    /// Disabled accounts: listed and marked, in no bin.
    pub disabled_accounts: usize,
    /// Policies in the matrix (enabled, report-only and unknown-state).
    pub policies: usize,
    pub counted_policies: usize,
    pub report_only_policies: usize,
    /// Disabled policies: listed in the traces, not mapped.
    pub disabled_policies: usize,
    pub cases: usize,
    /// Not-evaluated cells for enabled users and counted policies.
    pub not_evaluated_cells: usize,
    /// At-rest pairs of enabled users that involve a listed exception.
    pub pairs_with_listed_exception: usize,
    /// Activated pairs of enabled users that involve a listed exception.
    pub activated_pairs_with_listed_exception: usize,
    pub at_rest_rows: usize,
    pub activated_rows: usize,
    /// True when the users read is unavailable: no user is listed and the whole matrix is not
    /// evaluated (nothing is guessed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub matrix_not_evaluated: bool,
}

/// The coverage view.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub schema_version: u32,
    pub header: Header,
    /// What was not read, and what that leaves out.
    pub notes: Vec<String>,
    pub reads: Reads,
    pub users: Vec<UserEntry>,
    /// Sorted by name, then id.
    pub policies: Vec<PolicyEntry>,
    pub named_locations: Vec<NamedLocation>,
    pub cases: Vec<CaseSpec>,
    pub matrix: Vec<MatrixRow>,
    pub outcomes: Vec<OutcomeRow>,
    pub bins: BinSets,
    pub traces: BTreeMap<String, Trace>,
}

// ---------------------------------------------------------------------------------------------
// The directory, indexed.

/// A three-way answer for one scope test.
enum Tri {
    Yes(ScopePath),
    No,
    Unknown(Missing),
}

struct Person<'a> {
    user: &'a DirectoryUser,
    guest: Option<bool>,
    guest_type: Option<String>,
    kind: GuestKind,
}

/// Resolves the guest kind from userType and externalUserState.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | user resource type externalUserState PendingAcceptance Accepted userType Member Guest accountEnabled creationType Invitation | externalUserState is PendingAcceptance or Accepted for users invited through the invitation API, null for all other users; userType is Member or Guest
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessGuestOrExternalUserTypes values none internalGuest b2bCollaborationGuest b2bCollaborationMember b2bDirectConnectUser otherExternalUser serviceProvider | guestOrExternalUserTypes values: none, internalGuest, b2bCollaborationGuest, b2bCollaborationMember, b2bDirectConnectUser, otherExternalUser, serviceProvider, unknownFutureValue
fn person(user: &DirectoryUser) -> Person<'_> {
    let user_type = user.user_type.as_deref().unwrap_or("");
    let invited = matches!(
        user.external_user_state.as_deref(),
        Some("PendingAcceptance") | Some("Accepted")
    );
    let (guest, guest_type, kind) = if user_type.eq_ignore_ascii_case("Member") {
        match &user.external_user_state {
            None => (Some(false), None, GuestKind::Member),
            Some(_) if invited => guest_kind("b2bCollaborationMember"),
            Some(_) => (None, None, GuestKind::Unresolved),
        }
    } else if user_type.eq_ignore_ascii_case("Guest") {
        if invited {
            guest_kind("b2bCollaborationGuest")
        } else {
            (Some(true), None, GuestKind::GuestTypeUnresolved)
        }
    } else {
        (None, None, GuestKind::Unresolved)
    };
    Person {
        user,
        guest,
        guest_type,
        kind,
    }
}

fn guest_kind(t: &str) -> (Option<bool>, Option<String>, GuestKind) {
    (
        Some(true),
        Some(t.to_string()),
        GuestKind::Guest {
            guest_type: t.to_string(),
        },
    )
}

struct Directory<'a> {
    snapshot: &'a TenantSnapshot,
    groups: BTreeMap<&'a str, &'a GroupRead>,
    role_names: BTreeMap<&'a str, &'a str>,
    active: BTreeMap<&'a str, BTreeSet<&'a str>>,
    eligible: BTreeMap<&'a str, BTreeSet<&'a str>>,
    group_roles: Vec<&'a GroupRoleAssignment>,
    exceptions: BTreeSet<&'a str>,
}

impl<'a> Directory<'a> {
    fn new(snapshot: &'a TenantSnapshot) -> Self {
        let mut active: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut eligible: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for a in &snapshot.role_assignments {
            // doc: /microsoftdocs/entra-docs | concept-conditional-access-users-groups directory roles include exclude administrative unit scoped role assignments eligible roles not supported | Conditional Access policies don't support directory roles scoped to an administrative unit or to an object
            if a.directory_scope_id.as_deref().is_some_and(|s| s != "/") {
                continue;
            }
            let map = match a.kind {
                AssignmentKind::Active => &mut active,
                AssignmentKind::Eligible => &mut eligible,
            };
            map.entry(a.principal_id.as_str())
                .or_default()
                .insert(a.role_template_id.as_str());
        }
        Directory {
            snapshot,
            groups: snapshot.groups.iter().map(|g| (g.id.as_str(), g)).collect(),
            role_names: snapshot
                .roles
                .iter()
                .map(|r| (r.template_id.as_str(), r.display_name.as_str()))
                .collect(),
            active,
            eligible,
            group_roles: snapshot
                .group_role_assignments
                .iter()
                .filter(|a| !a.directory_scope_id.as_deref().is_some_and(|s| s != "/"))
                .collect(),
            exceptions: snapshot.exceptions.iter().map(String::as_str).collect(),
        }
    }

    fn group_name(&self, id: &str) -> String {
        self.groups
            .get(id)
            .map(|g| g.display_name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| id.to_string())
    }

    fn role_name(&self, id: &str) -> String {
        self.role_names
            .get(id)
            .map(|n| n.to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| id.to_string())
    }

    /// The eligible roles the user does not also hold as active (empty when the eligible read is
    /// not complete).
    fn eligible_only(&self, user: &str) -> BTreeSet<&'a str> {
        if self.snapshot.reads.eligible_roles != ReadStatus::Complete {
            return BTreeSet::new();
        }
        let active = self.active.get(user);
        self.eligible
            .get(user)
            .map(|e| {
                e.iter()
                    .filter(|r| !active.is_some_and(|a| a.contains(*r)))
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether the user is a member of a group a policy names.
    // doc: /microsoftdocs/entra-docs | concept-conditional-access-users-groups directory roles include exclude administrative unit scoped role assignments eligible roles not supported | a group can be any type of user group; policy is applied to nested users and groups
    fn group_member(&self, group: &str, user: &str) -> Tri {
        let missing = || {
            Tri::Unknown(Missing::GroupMembers {
                group_id: group.to_string(),
                group_name: self.group_name(group),
            })
        };
        let Some(g) = self.groups.get(group) else {
            return missing();
        };
        let in_members = g.members.iter().any(|m| m == user);
        let direct = g.direct_members.iter().any(|m| m == user);
        if in_members || direct {
            let nested = if direct {
                Some(false)
            } else if g.read == ReadStatus::Complete {
                Some(true)
            } else {
                // A partial read may have missed the direct membership.
                None
            };
            return Tri::Yes(ScopePath::Group {
                id: group.to_string(),
                name: self.group_name(group),
                nested,
            });
        }
        match g.read {
            ReadStatus::Complete => Tri::No,
            _ => missing(),
        }
    }

    /// Whether the user holds a role: active at rest; active or eligible when activated.
    // doc: /microsoftdocs/entra-docs | concept-conditional-access-users-groups directory roles include exclude administrative unit scoped role assignments eligible roles not supported | directory roles target users actively assigned a built-in role
    // doc: /microsoftdocs/entra-docs | Conditional Access directory roles assignment eligible Privileged Identity Management role must be activated policy applies only active role assignments | during activation the user doesn't have the role yet, so a policy scoped to the directory role wouldn't apply; an activated user is active for the role
    fn role_held(&self, role: &str, user: &str, activated: bool) -> Tri {
        if holds(&self.active, user, role) || (activated && holds(&self.eligible, user, role)) {
            return Tri::Yes(ScopePath::Role {
                id: role.to_string(),
                name: self.role_name(role),
            });
        }
        // A role that may come through a group: not confirmed to count, so not evaluated.
        for a in &self.group_roles {
            if a.role_template_id != role || (a.kind == AssignmentKind::Eligible && !activated) {
                continue;
            }
            let reaches = match &a.group_id {
                Some(group) => !matches!(self.group_member(group, user), Tri::No),
                None => a.principal_id == user,
            };
            if reaches {
                return Tri::Unknown(Missing::RoleThroughGroup {
                    role_id: role.to_string(),
                    role_name: self.role_name(role),
                    principal_id: a.principal_id.clone(),
                });
            }
        }
        if self.snapshot.reads.active_roles != ReadStatus::Complete {
            return Tri::Unknown(Missing::ActiveRoles);
        }
        Tri::No
    }
}

fn holds(map: &BTreeMap<&str, BTreeSet<&str>>, user: &str, role: &str) -> bool {
    map.get(user).is_some_and(|s| s.contains(role))
}

/// The `GuestsOrExternalUsers` keyword in includeUsers or excludeUsers.
fn guest_keyword(p: &Person) -> Tri {
    match p.guest {
        Some(true) => Tri::Yes(ScopePath::GuestType {
            guest_type: "GuestsOrExternalUsers".into(),
        }),
        Some(false) => Tri::No,
        None => Tri::Unknown(Missing::Users),
    }
}

/// A guest or external user selector. The users read gives no home tenant, so a selector that
/// enumerates tenants can't be decided for a guest whose type it names.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessExternalTenants membershipKind all enumerated conditionalAccessAllExternalTenants JSON example guestOrExternalUserTypes comma separated | guestOrExternalUserTypes is multi-valued; externalTenants is all, or enumerated tenant ids
fn selector(sel: &GuestsOrExternalUsers, p: &Person) -> Tri {
    match p.guest {
        Some(false) => return Tri::No,
        None => return Tri::Unknown(Missing::Users),
        Some(true) => {}
    }
    let Some(kind) = &p.guest_type else {
        return Tri::Unknown(Missing::Users);
    };
    let named = sel
        .guest_or_external_user_types
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .any(|t| t == kind);
    if !named {
        return Tri::No;
    }
    let yes = || {
        Tri::Yes(ScopePath::GuestType {
            guest_type: kind.clone(),
        })
    };
    match &sel.external_tenants {
        None => yes(),
        Some(t) => match t.get("membershipKind").and_then(Value::as_str) {
            Some("all") => yes(),
            _ => Tri::Unknown(Missing::Users),
        },
    }
}

/// The first decided path.
fn first_yes(tests: &[Tri]) -> Option<&ScopePath> {
    tests.iter().find_map(|t| match t {
        Tri::Yes(p) => Some(p),
        _ => None,
    })
}

fn first_unknown(tests: &[Tri]) -> Option<&Missing> {
    tests.iter().find_map(|t| match t {
        Tri::Unknown(m) => Some(m),
        _ => None,
    })
}

/// The user-scope state of one policy for one user, at rest or with every eligible role active.
// doc: /microsoftdocs/entra-docs | Conditional Access users and groups exclusions take precedence over inclusions user both included and excluded | when a user or group is both included and excluded, the user or group is excluded: the exclude action overrides the include action
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessGuestOrExternalUserTypes values none internalGuest b2bCollaborationGuest b2bCollaborationMember b2bDirectConnectUser otherExternalUser serviceProvider | conditionalAccessUsers: includeUsers holds user ids, None, All or GuestsOrExternalUsers; include groups and roles are in scope of the policy unless explicitly excluded
fn scope(dir: &Directory, p: &Person, policy: &Policy, activated: bool) -> CellState {
    // An unevaluated member under the users condition (or at the policy root) leaves the user
    // scope undecided. Other unevaluated members leave it decided; the outcome map reports them.
    if let Some(member) = gate::unevaluated_member(policy) {
        if member.starts_with("conditions.users") || !member.contains('.') {
            return CellState::NotEvaluated {
                because: Missing::Member { member },
            };
        }
    }
    let default_users = Users::default();
    let u = policy.conditions.users.as_ref().unwrap_or(&default_users);
    let uid = p.user.id.as_str();
    let mut exclude = Vec::new();
    for id in u.exclude_users.iter().flatten() {
        if id == uid {
            exclude.push(Tri::Yes(ScopePath::User));
        } else if id == "GuestsOrExternalUsers" {
            exclude.push(guest_keyword(p));
        }
    }
    for g in u.exclude_groups.iter().flatten() {
        exclude.push(dir.group_member(g, uid));
    }
    for r in u.exclude_roles.iter().flatten() {
        exclude.push(dir.role_held(r, uid, activated));
    }
    if let Some(sel) = u
        .exclude_guests_or_external_users
        .as_ref()
        .filter(|s| member_set(&Some(*s)))
    {
        exclude.push(selector(sel, p));
    }
    let mut include = Vec::new();
    // doc: /microsoftdocs/entra-docs | Conditional Access users assignment directory roles active assignment eligible PIM guest or external users types exclude | All users means all users in the directory, including B2B guests
    for id in u.include_users.iter().flatten() {
        if id == "All" {
            include.push(Tri::Yes(ScopePath::AllUsers));
        } else if id == uid {
            include.push(Tri::Yes(ScopePath::User));
        } else if id == "GuestsOrExternalUsers" {
            include.push(guest_keyword(p));
        }
    }
    for g in u.include_groups.iter().flatten() {
        include.push(dir.group_member(g, uid));
    }
    for r in u.include_roles.iter().flatten() {
        include.push(dir.role_held(r, uid, activated));
    }
    if let Some(sel) = u
        .include_guests_or_external_users
        .as_ref()
        .filter(|s| member_set(&Some(*s)))
    {
        include.push(selector(sel, p));
    }
    let included_via = first_yes(&include).cloned();
    if let Some(via) = first_yes(&exclude) {
        let listed_exception = via
            .object_id(uid)
            .is_some_and(|id| dir.exceptions.contains(id));
        return CellState::Excluded {
            via: via.clone(),
            listed_exception,
            included_via,
        };
    }
    // A missing read could still exclude the user: excluded is the highest state.
    if let Some(m) = first_unknown(&exclude) {
        return CellState::NotEvaluated { because: m.clone() };
    }
    if let Some(via) = included_via {
        return CellState::InScope { via };
    }
    if let Some(m) = first_unknown(&include) {
        return CellState::NotEvaluated { because: m.clone() };
    }
    CellState::NotInScope
}

/// The one state of a cell. Precedence: excluded (decided) > in scope at rest > in scope only when
/// activated > not in scope; a missing read wins only where its answer could move the cell up.
fn one_state(at_rest: &CellState, activated: &Activation) -> CellState {
    match at_rest {
        CellState::NotInScope => match activated {
            Activation::Computed {
                state:
                    CellState::InScope {
                        via: ScopePath::Role { id, name },
                    },
            } => CellState::InScopeWhenActivated {
                role_id: id.clone(),
                role_name: name.clone(),
            },
            Activation::Computed {
                state: s @ CellState::NotEvaluated { .. },
            } => s.clone(),
            _ => CellState::NotInScope,
        },
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Canonical JSON and the trace key.

/// JSON with object keys sorted at every level and no whitespace.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(&map[k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The trace key: sha256 over the canonical JSON of the trace (policies are already sorted by
/// id), as lowercase hex.
pub fn trace_key(trace: &Trace) -> String {
    let v = serde_json::to_value(trace).unwrap_or(Value::Null);
    sha256::hex(canonical_json(&v).as_bytes())
}

// ---------------------------------------------------------------------------------------------
// Building the report.

/// The users x policies matrix and the users x cases outcome map for a snapshot.
pub fn coverage(
    snapshot: &TenantSnapshot,
    cases: &[CaseSpec],
    catalog: &StrengthCatalog,
    options: &EvaluateOptions,
) -> CoverageReport {
    let dir = Directory::new(snapshot);
    let mut by_id: Vec<&Policy> = snapshot.policies.iter().collect();
    by_id.sort_by(|a, b| a.id.cmp(&b.id));
    let mut policies: Vec<PolicyEntry> = by_id
        .iter()
        .map(|p| {
            let state = PolicyStateName::from(p.state_kind());
            PolicyEntry {
                id: p.id.clone(),
                name: p.display_name.clone().unwrap_or_default(),
                state,
                counted: state.counted(),
                mapped: state != PolicyStateName::Disabled,
            }
        })
        .collect();
    policies
        .sort_by(|a, b| (a.name.as_str(), a.id.as_str()).cmp(&(b.name.as_str(), b.id.as_str())));
    let mapped: Vec<&Policy> = policies
        .iter()
        .filter(|e| e.mapped)
        .filter_map(|e| by_id.iter().find(|p| p.id == e.id).copied())
        .collect();
    let counted: BTreeSet<&str> = policies
        .iter()
        .filter(|e| e.counted)
        .map(|e| e.id.as_str())
        .collect();

    let mut users: Vec<&DirectoryUser> = snapshot.users.iter().collect();
    users.sort_by(|a, b| a.id.cmp(&b.id));
    let eligible_complete = snapshot.reads.eligible_roles == ReadStatus::Complete;

    let sign_in_cases: Vec<SignInCase> = cases.iter().map(CaseSpec::sign_in_case).collect();
    let mut header = Header {
        cases: cases.len(),
        policies: mapped.len(),
        counted_policies: counted.len(),
        report_only_policies: policies
            .iter()
            .filter(|e| e.state == PolicyStateName::ReportOnly)
            .count(),
        disabled_policies: policies.iter().filter(|e| !e.mapped).count(),
        matrix_not_evaluated: snapshot.reads.users == ReadStatus::Unavailable,
        ..Header::default()
    };
    let mut user_entries = Vec::new();
    let mut matrix = Vec::new();
    let mut outcomes = Vec::new();
    let mut traces = BTreeMap::new();
    let mut bins = BinSets::default();

    for user in users {
        let p = person(user);
        header.users += 1;
        if user.account_enabled {
            header.enabled_users += 1;
        } else {
            header.disabled_accounts += 1;
        }
        user_entries.push(UserEntry {
            id: user.id.clone(),
            display_name: user.display_name.clone(),
            user_principal_name: user.user_principal_name.clone(),
            user_type: user.user_type.clone(),
            external_user_state: user.external_user_state.clone(),
            account_enabled: user.account_enabled,
            guest_kind: p.kind.clone(),
        });
        let eligible_only = dir.eligible_only(&user.id);
        let has_activated_row = eligible_complete && !eligible_only.is_empty();
        let cells: Vec<Cell> = mapped
            .iter()
            .map(|policy| {
                let at_rest = scope(&dir, &p, policy, false);
                let activated = if !eligible_complete {
                    Activation::NotComputed
                } else if eligible_only.is_empty() {
                    Activation::NoEligibleRole
                } else {
                    Activation::Computed {
                        state: scope(&dir, &p, policy, true),
                    }
                };
                Cell {
                    policy_id: policy.id.clone(),
                    state: one_state(&at_rest, &activated),
                    at_rest,
                    activated,
                }
            })
            .collect();
        if user.account_enabled {
            header.not_evaluated_cells += cells
                .iter()
                .filter(|c| counted.contains(c.policy_id.as_str()))
                .filter(|c| matches!(c.state, CellState::NotEvaluated { .. }))
                .count();
        }
        for (case, sic) in cases.iter().zip(&sign_in_cases) {
            let modes: &[bool] = if has_activated_row {
                &[false, true]
            } else {
                &[false]
            };
            for &activated in modes {
                let trace = pair_trace(&dir, &p, &by_id, &cells, sic, activated, catalog, options);
                let listed_exception = cells.iter().any(|c| {
                    let state = if activated {
                        match &c.activated {
                            Activation::Computed { state } => state,
                            _ => &c.at_rest,
                        }
                    } else {
                        &c.at_rest
                    };
                    counted.contains(c.policy_id.as_str())
                        && matches!(
                            state,
                            CellState::Excluded {
                                listed_exception: true,
                                ..
                            }
                        )
                });
                let key = trace_key(&trace);
                let row = OutcomeRow {
                    user_id: user.id.clone(),
                    case_id: case.id.clone(),
                    activated,
                    outcome: trace.outcome.clone(),
                    can_be_met: trace.can_be_met.clone(),
                    listed_exception,
                    trace: key.clone(),
                };
                traces.entry(key).or_insert(trace);
                if activated {
                    header.activated_rows += 1;
                } else {
                    header.at_rest_rows += 1;
                }
                // Bins count enabled accounts only; disabled accounts are listed, in no bin.
                if user.account_enabled {
                    if activated {
                        bins.activated.add(&row);
                        header.activated_pairs_with_listed_exception +=
                            usize::from(listed_exception);
                    } else {
                        bins.at_rest.add(&row);
                        header.pairs_with_listed_exception += usize::from(listed_exception);
                    }
                }
                outcomes.push(row);
            }
        }
        matrix.push(MatrixRow {
            user_id: user.id.clone(),
            cells,
        });
    }

    CoverageReport {
        schema_version: SCHEMA_VERSION,
        header,
        notes: notes(&dir),
        reads: snapshot.reads,
        users: user_entries,
        policies,
        named_locations: snapshot.named_locations.clone(),
        cases: cases.to_vec(),
        matrix,
        outcomes,
        bins,
        traces,
    }
}

fn notes(dir: &Directory) -> Vec<String> {
    let reads = dir.snapshot.reads;
    let mut out = Vec::new();
    let word = |s: ReadStatus| match s {
        ReadStatus::Partial => "partial",
        _ => "unavailable",
    };
    match reads.users {
        ReadStatus::Complete => {}
        ReadStatus::Partial => {
            out.push("users read partial: users that were not read are not listed".to_string())
        }
        ReadStatus::Unavailable => out.push(USERS_NOT_READ.to_string()),
    }
    if reads.active_roles != ReadStatus::Complete {
        out.push(format!(
            "active roles read {}: cells that depend on a role are not evaluated",
            word(reads.active_roles)
        ));
    }
    match reads.eligible_roles {
        ReadStatus::Complete => {}
        ReadStatus::Unavailable => out.push(ELIGIBLE_NOT_READ.to_string()),
        ReadStatus::Partial => {
            out.push("eligible roles read partial: activated rows not computed".to_string())
        }
    }
    let mut named: BTreeSet<&str> = BTreeSet::new();
    for p in &dir.snapshot.policies {
        if let Some(u) = &p.conditions.users {
            for g in u.include_groups.iter().flatten() {
                named.insert(g);
            }
            for g in u.exclude_groups.iter().flatten() {
                named.insert(g);
            }
        }
    }
    for g in named {
        match dir.groups.get(g).map(|r| r.read) {
            Some(ReadStatus::Complete) => {}
            Some(s) => out.push(format!(
                "members of group {} read {}",
                dir.group_name(g),
                word(s)
            )),
            None => out.push(format!("members of group {} not read", dir.group_name(g))),
        }
    }
    for g in &dir.snapshot.groups {
        if g.non_user_members_dropped > 0 {
            out.push(format!(
                "group {}: {} members that are not users (devices, service principals, contacts \
                 or groups) are not counted",
                dir.group_name(&g.id),
                g.non_user_members_dropped
            ));
        }
    }
    if dir.snapshot.eligible_rows_not_users > 0 {
        out.push(format!(
            "eligible roles: {} eligibility rows name a principal that is not a user in the users \
             read: not counted as a user's role; activated rows that may depend on them are not \
             evaluated",
            dir.snapshot.eligible_rows_not_users
        ));
    }
    if !dir.group_roles.is_empty() {
        out.push(ROLES_THROUGH_GROUPS.to_string());
    }
    out
}

/// The trace of one (user, case) pair. Every policy is listed (disabled ones as Disabled).
#[allow(clippy::too_many_arguments)]
fn pair_trace(
    dir: &Directory,
    p: &Person,
    policies: &[&Policy],
    cells: &[Cell],
    case: &SignInCase,
    activated: bool,
    catalog: &StrengthCatalog,
    options: &EvaluateOptions,
) -> Trace {
    let uid = p.user.id.as_str();
    let mut groups: Vec<String> = dir
        .snapshot
        .groups
        .iter()
        .filter(|g| g.members.iter().chain(&g.direct_members).any(|m| m == uid))
        .map(|g| g.id.clone())
        .collect();
    groups.sort();
    groups.dedup();
    let mut roles: BTreeSet<&str> = dir.active.get(uid).cloned().unwrap_or_default();
    if activated {
        roles.extend(dir.eligible_only(uid));
    }
    let account = Account {
        id: uid.to_string(),
        // An undecided guest flag only matters where the matrix cell is not evaluated, and
        // those policies are replaced below.
        guest: p.guest.unwrap_or(false),
        guest_type: p.guest_type.clone(),
        home_tenant_id: None,
        groups,
        roles: roles.into_iter().map(str::to_string).collect(),
    };
    let ev = evaluate(&dir.snapshot.policies, case, &account, catalog, options);
    let mut results: BTreeMap<&str, PolicyResult> = BTreeMap::new();
    for t in ev.policies.iter().chain(&ev.report_only) {
        results.insert(t.id.as_str(), t.result.clone());
    }
    let mut entries = Vec::new();
    let mut read_missing: Option<(String, Missing)> = None;
    for policy in policies {
        let state = PolicyStateName::from(policy.state_kind());
        let name = policy.display_name.clone().unwrap_or_default();
        if state == PolicyStateName::Disabled {
            entries.push(TraceEntry {
                id: policy.id.clone(),
                name,
                state,
                counted: false,
                scope: None,
                result: TraceResult::Disabled,
            });
            continue;
        }
        let cell = cells.iter().find(|c| c.policy_id == policy.id);
        let scope_state = cell.map(|c| match (&c.activated, activated) {
            (Activation::Computed { state }, true) => state.clone(),
            _ => c.at_rest.clone(),
        });
        let base = results
            .get(policy.id.as_str())
            .cloned()
            .unwrap_or(PolicyResult::NotEvaluated {
                condition: "state".into(),
                grant: None,
            });
        let result = match &scope_state {
            Some(CellState::NotEvaluated { because }) if because.is_read() => {
                membership_probe(policy, case, &account, catalog, options, because)
            }
            _ => TraceResult::from(base),
        };
        if state.counted() && read_missing.is_none() {
            if let TraceResult::NotEvaluatedRead { because } = &result {
                read_missing = Some((policy.id.clone(), because.clone()));
            }
        }
        entries.push(TraceEntry {
            id: policy.id.clone(),
            name,
            state,
            counted: state.counted(),
            scope: scope_state,
            result,
        });
    }
    // The combined result. A missing read that could change whether a counted policy applies
    // makes the pair not evaluated; the matcher's own NotEvaluated stands when it names a policy
    // with a lower id (both name the lowest id, so the choice doesn't depend on input order).
    let (outcome, can_be_met, alternative) = match (ev.outcome, read_missing) {
        (outcome, None) => (PairOutcome::from(outcome), ev.can_be_met, ev.alternative),
        (
            Outcome::NotEvaluated {
                policy_id,
                condition,
            },
            Some((rid, _)),
        ) if policy_id < rid => (
            PairOutcome::NotEvaluated {
                policy_id,
                condition,
            },
            None,
            None,
        ),
        (_, Some((policy_id, because))) => (
            PairOutcome::NotEvaluatedRead { policy_id, because },
            None,
            None,
        ),
    };
    Trace {
        combination: COMBINATION.to_string(),
        policies: entries,
        outcome,
        can_be_met,
        alternative,
    }
}

/// For a policy whose user scope is undecided because of a missing read: whether the policy's
/// other conditions decide it anyway. The policy is evaluated with every user in scope; if a
/// condition then fails, membership can't change the result. Otherwise the read decides it.
fn membership_probe(
    policy: &Policy,
    case: &SignInCase,
    account: &Account,
    catalog: &StrengthCatalog,
    options: &EvaluateOptions,
    because: &Missing,
) -> TraceResult {
    let mut probe = policy.clone();
    probe.conditions.users = Some(Users {
        include_users: Some(vec!["All".into()]),
        ..Users::default()
    });
    match applicability(&probe, case, account, catalog, options) {
        PolicyResult::DoesNotApply(r @ NotApplying::Condition { .. }) => {
            TraceResult::DoesNotApply(r)
        }
        PolicyResult::NotEvaluated { condition, grant } => {
            TraceResult::NotEvaluated { condition, grant }
        }
        _ => TraceResult::NotEvaluatedRead {
            because: because.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(outcome: PairOutcome) -> OutcomeRow {
        OutcomeRow {
            user_id: "u".into(),
            case_id: "c".into(),
            activated: false,
            outcome,
            can_be_met: Some(CanBeMet::Yes),
            listed_exception: false,
            trace: "t".into(),
        }
    }

    // Review B1 on the cover design: a partly decided row is never counted under its decided
    // outcome (so "nothing required" or "MFA only" can't be inflated by an undecided policy).
    #[test]
    fn a_partly_decided_row_counts_only_as_partly_cant_tell() {
        let mut b = Bins::default();
        for decided in [PairOutcome::NothingRequired, PairOutcome::MfaOnly] {
            b.add(&row(PairOutcome::Partly {
                decided: Box::new(decided),
                also_if: vec![AlsoIf {
                    policy_id: "p".into(),
                    condition: "conditions.userRiskLevels".into(),
                    would: crate::signin::Would::Block,
                }],
            }));
        }
        assert_eq!(
            (b.partly_cant_tell, b.nothing_required, b.mfa_only),
            (2, 0, 0)
        );
        assert_eq!(b.total(), b.rows);
        // Positive control: the same decided outcomes alone count under themselves.
        b.add(&row(PairOutcome::NothingRequired));
        b.add(&row(PairOutcome::MfaOnly));
        assert_eq!(
            (b.partly_cant_tell, b.nothing_required, b.mfa_only),
            (2, 1, 1)
        );
        assert_eq!(b.total(), b.rows);
    }
}
