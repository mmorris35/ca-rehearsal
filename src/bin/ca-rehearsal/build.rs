//! From the raw reads to the library's [`TenantSnapshot`]. Pure: the same reads always give the
//! same snapshot, so a replay gives the same report as the live run.
//!
//! A read that is not complete stays not complete, and a read whose items can't all be used is
//! marked partial: nothing is guessed.

use crate::graph::{
    RawRead, RawSnapshot, ACTIVE_ROLES, ELIGIBLE_ROLES, GROUP, GROUP_DIRECT, GROUP_TRANSITIVE,
    NAMED_LOCATIONS, POLICIES, ROLE_DEFINITIONS, SIGN_INS, STRENGTHS, USERS,
};
use ca_rehearsal::coverage::{
    AssignmentKind, DirectoryUser, GroupRead, GroupRoleAssignment, NamedLocation, ReadStatus,
    Reads, RoleAssignment, RoleName, TenantSnapshot,
};
use ca_rehearsal::{AuthenticationStrengthPolicy, Policy, StrengthCatalog};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The snapshot, the strength catalog, and the status of the reads the snapshot itself does not
/// carry.
pub struct Built {
    pub snapshot: TenantSnapshot,
    pub catalog: StrengthCatalog,
    pub policies_read: ReadStatus,
    pub named_locations_read: ReadStatus,
}

fn find<'a>(reads: &'a [RawRead], key: &str) -> Option<&'a RawRead> {
    reads.iter().find(|r| r.key == key)
}

/// The items of a collection read, across its pages.
fn items(read: &RawRead) -> impl Iterator<Item = &Value> {
    read.pages
        .iter()
        .filter_map(|p| p.body.get("value").and_then(Value::as_array))
        .flatten()
}

/// A missing read counts as unavailable.
fn status(read: Option<&RawRead>) -> ReadStatus {
    read.map_or(ReadStatus::Unavailable, |r| r.status)
}

/// A complete read with an item that can't be used becomes partial.
fn downgraded(s: ReadStatus, unusable: bool) -> ReadStatus {
    if unusable && s == ReadStatus::Complete {
        ReadStatus::Partial
    } else {
        s
    }
}

/// Parses every item of a read; an item that does not parse makes the read partial.
fn parsed<T: serde::de::DeserializeOwned>(read: Option<&RawRead>) -> (Vec<T>, ReadStatus) {
    let Some(read) = read else {
        return (Vec::new(), ReadStatus::Unavailable);
    };
    let mut out = Vec::new();
    let mut unusable = false;
    for v in items(read) {
        match serde_json::from_value(v.clone()) {
            Ok(t) => out.push(t),
            Err(_) => unusable = true,
        }
    }
    (out, downgraded(read.status, unusable))
}

pub fn policies(reads: &[RawRead]) -> (Vec<Policy>, ReadStatus) {
    parsed(find(reads, POLICIES))
}

/// The sign-ins of the window as Graph returned them, with the read's status (a missing read is
/// unavailable).
pub fn sign_ins(reads: &[RawRead]) -> (Vec<Value>, ReadStatus) {
    let read = find(reads, SIGN_INS);
    let values = read
        .map(|r| items(r).cloned().collect())
        .unwrap_or_default();
    (values, status(read))
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

/// Users with the fields the coverage view needs. A user without an id or accountEnabled is not
/// listed, and the read becomes partial.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List users permissions delegated User.Read.All Directory.Read.All $select userType externalUserState accountEnabled $top maximum page size 999 | userType is Member or Guest and needs $select; accountEnabled is true when the account is enabled and needs $select
fn users(reads: &[RawRead]) -> (Vec<DirectoryUser>, ReadStatus) {
    let Some(read) = find(reads, USERS) else {
        return (Vec::new(), ReadStatus::Unavailable);
    };
    let mut out = Vec::new();
    let mut unusable = false;
    for v in items(read) {
        let (Some(id), Some(account_enabled)) = (
            v.get("id").and_then(Value::as_str),
            v.get("accountEnabled").and_then(Value::as_bool),
        ) else {
            unusable = true;
            continue;
        };
        out.push(DirectoryUser {
            id: id.to_string(),
            display_name: text(v, "displayName").unwrap_or_default(),
            user_principal_name: text(v, "userPrincipalName").unwrap_or_default(),
            user_type: text(v, "userType"),
            external_user_state: text(v, "externalUserState"),
            account_enabled,
        });
    }
    (out, downgraded(read.status, unusable))
}

/// The group ids policies name in their user scope, include and exclude.
fn policy_groups(policies: &[Policy]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in policies {
        if let Some(u) = &p.conditions.users {
            out.extend(u.include_groups.iter().flatten().cloned());
            out.extend(u.exclude_groups.iter().flatten().cloned());
        }
    }
    out
}

/// The role template ids policies name in their user scope, include and exclude.
fn policy_roles(policies: &[Policy]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for p in policies {
        if let Some(u) = &p.conditions.users {
            out.extend(u.include_roles.iter().flatten().cloned());
            out.extend(u.exclude_roles.iter().flatten().cloned());
        }
    }
    out
}

/// The role reads, sorted into confirmed user assignments and assignments that may come through
/// a group.
struct Roles {
    names: Vec<RoleName>,
    direct: Vec<RoleAssignment>,
    through_groups: Vec<GroupRoleAssignment>,
    active: ReadStatus,
    eligible: ReadStatus,
    /// Eligibility rows whose principal is not a user of the users read.
    eligible_not_users: usize,
}

/// Sorts the role instances. A user principal with memberType Direct (or none) is a confirmed
/// assignment; a user principal with another memberType, or a group principal, may hold the
/// role through a group (not confirmed to count, see the notes); service principals are out of
/// scope. A principal without a type is a user when the users read names it, and is otherwise
/// read as a group whose members are unknown.
///
/// Eligibility rows carry no expanded principal: they are joined on principalId against the
/// users read. A row whose principal is not a user read here is dropped from the users' roles
/// and counted; since only users and groups can be eligible, it is kept as a role held through
/// a group, so the activated rows that depend on it stay not evaluated.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | unifiedRoleEligibilityScheduleInstance properties principalId memberType relationships principal directoryObject group eligible members PIM | an eligibility schedule instance carries principalId (the user, group or service principal), roleDefinitionId, directoryScopeId and memberType (Inherited, Direct or Group)
// doc: /microsoftdocs/entra-docs | Microsoft Graph PowerShell 14d82eec-204b-4c2f-b7e8-296a70dab67e block users from using Microsoft Graph PowerShell service principal assignment required | service principals can't be assigned as eligible to Microsoft Entra roles (only a time-limited active assignment)
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleAssignmentScheduleInstances directory active assignments permissions RoleAssignmentSchedule.Read.Directory RoleManagement.Read.Directory assignmentType Assigned Activated memberType Direct Group Inherited | principalId is the user, group or service principal the role is assigned to; memberType is Inherited, Direct or Group
// doc: /microsoftdocs/entra-docs | assign Microsoft Entra roles to groups group members get role active assignment members of role-assignable group are assigned the role Conditional Access | a role can be assigned to a role-assignable group in the same way as to a user
fn roles(reads: &[RawRead], user_ids: &BTreeSet<&str>) -> Roles {
    let defs = find(reads, ROLE_DEFINITIONS);
    let mut template_of: BTreeMap<String, String> = BTreeMap::new();
    let mut names = Vec::new();
    for v in defs.into_iter().flat_map(items) {
        let Some(id) = text(v, "id") else { continue };
        let template = text(v, "templateId").unwrap_or_else(|| id.clone());
        names.push(RoleName {
            template_id: template.clone(),
            display_name: text(v, "displayName").unwrap_or_default(),
        });
        template_of.insert(id, template);
    }
    let mut out = Roles {
        names,
        direct: Vec::new(),
        through_groups: Vec::new(),
        active: status(find(reads, ACTIVE_ROLES)),
        eligible: status(find(reads, ELIGIBLE_ROLES)),
        eligible_not_users: 0,
    };
    for (key, kind) in [
        (ACTIVE_ROLES, AssignmentKind::Active),
        (ELIGIBLE_ROLES, AssignmentKind::Eligible),
    ] {
        let Some(read) = find(reads, key) else {
            continue;
        };
        let mut unusable = false;
        for v in items(read) {
            let (Some(principal), Some(definition)) =
                (text(v, "principalId"), text(v, "roleDefinitionId"))
            else {
                unusable = true;
                continue;
            };
            let role_template_id = template_of.get(&definition).cloned().unwrap_or(definition);
            let directory_scope_id = text(v, "directoryScopeId");
            let principal_type = match kind {
                AssignmentKind::Active => v
                    .get("principal")
                    .and_then(|p| p.get("@odata.type"))
                    .and_then(Value::as_str),
                // Joined on principalId against the users read only.
                AssignmentKind::Eligible => None,
            };
            let direct = !matches!(
                v.get("memberType").and_then(Value::as_str),
                Some(m) if m != "Direct"
            );
            let (is_user, is_group) = match principal_type {
                Some("#microsoft.graph.user") => (true, false),
                Some("#microsoft.graph.group") => (false, true),
                Some(_) => (false, false),
                None if user_ids.contains(principal.as_str()) => (true, false),
                None => (false, true),
            };
            if kind == AssignmentKind::Eligible && !is_user {
                out.eligible_not_users += 1;
            }
            if is_user && direct {
                out.direct.push(RoleAssignment {
                    principal_id: principal,
                    role_template_id,
                    kind,
                    directory_scope_id,
                });
            } else if is_user || is_group {
                out.through_groups.push(GroupRoleAssignment {
                    group_id: is_group.then(|| principal.clone()),
                    principal_id: principal,
                    role_template_id,
                    kind,
                    directory_scope_id,
                });
            }
        }
        if unusable {
            match kind {
                AssignmentKind::Active => out.active = downgraded(out.active, true),
                AssignmentKind::Eligible => out.eligible = downgraded(out.eligible, true),
            }
        }
    }
    out
}

/// The groups to read: every group a policy names, and every group that holds a role a policy
/// names. Sorted, so the reads come in the same order on every run.
pub fn groups_to_read(reads: &[RawRead]) -> Vec<String> {
    let (policies, _) = policies(reads);
    let (users, _) = users(reads);
    let user_ids: BTreeSet<&str> = users.iter().map(|u| u.id.as_str()).collect();
    let mut out = policy_groups(&policies);
    let named_roles = policy_roles(&policies);
    for a in roles(reads, &user_ids).through_groups {
        if let Some(g) = a.group_id {
            if named_roles.contains(&a.role_template_id) {
                out.insert(g);
            }
        }
    }
    out.into_iter().collect()
}

/// The user ids among a membership read's items, the count of members that are not users, and
/// whether a member had no type (so users and others can't be told apart).
// doc: /microsoftgraph/microsoft-graph-docs-contrib | group List transitiveMembers permissions delegated GroupMember.Read.All Directory.Read.All returns users devices service principals @odata.type microsoft.graph.user cast | members of every type come back with @odata.type; a user member is #microsoft.graph.user
fn user_members(read: &RawRead) -> (Vec<String>, usize, bool) {
    let mut ids = Vec::new();
    let mut others = 0;
    let mut untyped = false;
    for v in items(read) {
        match v.get("@odata.type").and_then(Value::as_str) {
            Some("#microsoft.graph.user") => match text(v, "id") {
                Some(id) => ids.push(id),
                None => untyped = true,
            },
            Some(_) => others += 1,
            None => untyped = true,
        }
    }
    (ids, others, untyped)
}

fn group(reads: &[RawRead], id: &str) -> Option<GroupRead> {
    let transitive = find(reads, &format!("{GROUP_TRANSITIVE}{id}"))?;
    let display_name = find(reads, &format!("{GROUP}{id}"))
        .filter(|r| r.status == ReadStatus::Complete)
        .and_then(|r| r.pages.first())
        .and_then(|p| text(&p.body, "displayName"))
        .unwrap_or_default();
    let (members, dropped, untyped) = user_members(transitive);
    let (direct_members, direct_ok) = match find(reads, &format!("{GROUP_DIRECT}{id}")) {
        Some(d) => {
            let (ids, _, untyped) = user_members(d);
            (ids, d.status == ReadStatus::Complete && !untyped)
        }
        None => (Vec::new(), false),
    };
    // The transitive read decides membership. If the direct read is not complete, a member can't
    // be told direct or nested, which the library reads from a partial status.
    let read = if transitive.status != ReadStatus::Complete {
        transitive.status
    } else {
        downgraded(ReadStatus::Complete, untyped || !direct_ok)
    };
    Some(GroupRead {
        id: id.to_string(),
        display_name,
        members,
        direct_members,
        read,
        non_user_members_dropped: dropped,
    })
}

/// The snapshot for the coverage view.
pub fn build(raw: &RawSnapshot, exceptions: &[String]) -> Built {
    let reads = &raw.reads;
    let (policies, policies_read) = policies(reads);
    let (named_locations, named_locations_read) =
        parsed::<NamedLocation>(find(reads, NAMED_LOCATIONS));
    let (strengths, _) = parsed::<AuthenticationStrengthPolicy>(find(reads, STRENGTHS));
    let (users, users_read) = users(reads);
    let user_ids: BTreeSet<&str> = users.iter().map(|u| u.id.as_str()).collect();
    let roles = roles(reads, &user_ids);
    let groups = groups_to_read(reads)
        .iter()
        .filter_map(|id| group(reads, id))
        .collect();
    Built {
        snapshot: TenantSnapshot {
            policies,
            named_locations,
            users,
            groups,
            roles: roles.names,
            role_assignments: roles.direct,
            group_role_assignments: roles.through_groups,
            eligible_rows_not_users: roles.eligible_not_users,
            reads: Reads {
                users: users_read,
                active_roles: roles.active,
                eligible_roles: roles.eligible,
            },
            exceptions: exceptions.to_vec(),
        },
        catalog: StrengthCatalog::from(strengths),
        policies_read,
        named_locations_read,
    }
}
