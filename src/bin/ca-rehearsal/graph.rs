//! The Graph reads. Each read follows `@odata.nextLink` to the end, up to a page cap; every URL,
//! the first and each nextLink, must be https on the cloud's Graph host exactly, or it is not
//! requested. A 429 or 503 is retried after Retry-After a bounded number of times. Every page is
//! kept as Graph returned it, with the read's status, so a run can be replayed offline.

use crate::build;
use crate::clouds::Cloud;
use crate::http::{AccessToken, Clock, HttpResponse, NetworkError, Transport};
use crate::limits::Limits;
use ca_rehearsal::coverage::ReadStatus;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The snapshot file's format name and version.
pub const FORMAT: &str = "ca-rehearsal-snapshot";
pub const FORMAT_VERSION: u32 = 1;

/// The read keys.
pub const POLICIES: &str = "policies";
pub const NAMED_LOCATIONS: &str = "namedLocations";
pub const STRENGTHS: &str = "authenticationStrengthPolicies";
pub const USERS: &str = "users";
pub const ROLE_DEFINITIONS: &str = "roleDefinitions";
pub const ACTIVE_ROLES: &str = "roleAssignmentScheduleInstances";
pub const ELIGIBLE_ROLES: &str = "roleEligibilityScheduleInstances";
pub const GROUP: &str = "group:";
pub const GROUP_TRANSITIVE: &str = "groupTransitiveMembers:";
pub const GROUP_DIRECT: &str = "groupMembers:";
pub const SIGN_INS: &str = "signIns";

/// The request header that makes Graph return the report-only results of
/// appliedConditionalAccessPolicies. Without it they come back as unknownFutureValue.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | appliedConditionalAccessPolicy resource type result enum values reportOnlySuccess reportOnlyFailure reportOnlyNotApplied reportOnlyInterrupted Prefer include-unknown-enum-members header | use the Prefer: include-unknown-enum-members request header to get reportOnlySuccess, reportOnlyFailure, reportOnlyNotApplied and reportOnlyInterrupted
pub const PREFER_UNKNOWN_ENUMS: &str = "include-unknown-enum-members";

/// Every read, raw.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSnapshot {
    pub format: String,
    pub format_version: u32,
    pub cloud: String,
    pub reads: Vec<RawRead>,
}

/// One read: its first URL, its status, why it stopped (when it did not complete) and every
/// page it returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawRead {
    pub key: String,
    pub url: String,
    pub status: ReadStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<ReadStop>,
    #[serde(default)]
    pub pages: Vec<RawPage>,
}

/// One page as Graph returned it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawPage {
    pub url: String,
    pub body: Value,
}

/// Why a read stopped before its last page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "camelCase")]
pub enum ReadStop {
    /// The page cap of `data/cli_limits.json` was reached with a nextLink still to follow.
    PageCap { pages: usize },
    /// 429 or 503 after the last allowed retry (or a Retry-After longer than the limit).
    Throttled { status: u16, retries: u32 },
    /// A nextLink that is not https on the cloud's Graph host. It was not requested.
    OffHostLink,
    /// Any other HTTP status, with the Graph error code (nothing else from the body).
    HttpStatus {
        status: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    /// No HTTP answer.
    Network { kind: String },
    /// An answer that is not the documented JSON shape.
    NotJson,
    /// An object id that is not safe to put in a URL. Nothing was requested.
    InvalidId,
}

impl ReadStop {
    /// A short text for the summary: the status and the Graph error code only.
    pub fn text(&self) -> String {
        match self {
            ReadStop::PageCap { pages } => format!("page cap reached after {pages} pages"),
            ReadStop::Throttled { status, retries } => {
                format!("HTTP {status} after {retries} retries")
            }
            ReadStop::OffHostLink => "a nextLink outside the Graph host was refused".into(),
            ReadStop::HttpStatus {
                status,
                code: Some(code),
            } => format!("HTTP {status}, {code}"),
            ReadStop::HttpStatus { status, code: None } => format!("HTTP {status}"),
            ReadStop::Network { kind } => format!("no answer ({kind})"),
            ReadStop::NotJson => "an answer in an unexpected form".into(),
            ReadStop::InvalidId => "an object id that can't be requested".into(),
        }
    }
}

/// The run stops: Graph refused the token itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unauthorized {
    pub code: Option<String>,
}

/// Graph GETs. Implemented with the operator's token by [`TokenGraph`], and by recorded pages
/// in the tests.
pub trait GraphApi {
    fn get(&mut self, url: &str, prefer: Option<&str>) -> Result<HttpResponse, NetworkError>;
}

/// The Graph client with the operator's token. It refuses any URL that is not https on the
/// cloud's Graph host, so the token can't be sent anywhere else.
pub struct TokenGraph<'a> {
    pub transport: &'a mut dyn Transport,
    pub token: &'a AccessToken,
    pub cloud: &'a Cloud,
}

impl GraphApi for TokenGraph<'_> {
    fn get(&mut self, url: &str, prefer: Option<&str>) -> Result<HttpResponse, NetworkError> {
        if !self.cloud.graph_url_allowed(url) {
            return Err(NetworkError {
                kind: "refused: not the Graph host".into(),
            });
        }
        self.transport.get(url, Some(self.token), prefer)
    }
}

/// The Graph error code of an error body, kept only when it is a plain code word.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | error responses 503 Service Unavailable Retry-After header retry; error resource type code message innerError JSON error body | an error body is {"error": {"code", "message", "innerError"}}; code is machine-readable, message is for developers and may hold request details
pub fn graph_error_code(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let code = v.get("error")?.get("code")?.as_str()?;
    let ok = code.len() <= 64
        && code.starts_with(|c: char| c.is_ascii_alphabetic())
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
    ok.then(|| code.to_string())
}

/// The wait before the next retry: Retry-After in seconds, or a doubling back-off when the
/// response has none. `None` when the wait is longer than the limit.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | Microsoft Graph throttling guidance 429 Too Many Requests Retry-After header 503 Service Unavailable best practices | on 429 wait the number of seconds in Retry-After, then retry; without Retry-After use an exponential backoff
fn wait_seconds(r: &HttpResponse, limits: &Limits, retries: u32) -> Option<u64> {
    let seconds = match r
        .retry_after
        .as_deref()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        Some(s) => s,
        None => limits
            .backoff_seconds
            .saturating_mul(1u64 << retries.min(16)),
    };
    (seconds <= limits.max_retry_after_seconds).then_some(seconds)
}

/// One GET, retried after a 429 or 503. `Ok(Err(stop))` when the read must stop there.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | error responses 503 Service Unavailable Retry-After header retry; error resource type code message innerError JSON error body | 403: the signed-in user doesn't have access; 404: not found; 429: back off with Retry-After; 503: the service is busy, back off as for 429
fn fetch(
    api: &mut dyn GraphApi,
    clock: &mut dyn Clock,
    limits: &Limits,
    url: &str,
    prefer: Option<&str>,
) -> Result<Result<HttpResponse, ReadStop>, Unauthorized> {
    let mut retries = 0;
    loop {
        let r = match api.get(url, prefer) {
            Ok(r) => r,
            Err(e) => return Ok(Err(ReadStop::Network { kind: e.kind })),
        };
        match r.status {
            200..=299 => return Ok(Ok(r)),
            401 => {
                return Err(Unauthorized {
                    code: graph_error_code(&r.body),
                })
            }
            429 | 503 => {
                let wait =
                    wait_seconds(&r, limits, retries).filter(|_| retries < limits.max_retries);
                match wait {
                    Some(seconds) => {
                        clock.sleep(seconds);
                        retries += 1;
                    }
                    None => {
                        return Ok(Err(ReadStop::Throttled {
                            status: r.status,
                            retries,
                        }))
                    }
                }
            }
            status => {
                return Ok(Err(ReadStop::HttpStatus {
                    status,
                    code: graph_error_code(&r.body),
                }))
            }
        }
    }
}

/// Reads every page of `url`. A collection read follows `@odata.nextLink`; an object read is
/// one page.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | paging Microsoft Graph data in your app @odata.nextLink follow entire URL until no nextLink | use the entire @odata.nextLink URL, as an opaque string, for the next page; keep going until a response has no @odata.nextLink; a page may hold zero or more results
// The eighth argument is the per-read Prefer header; only the sign-ins read sets it.
#[allow(clippy::too_many_arguments)]
pub fn read_all(
    api: &mut dyn GraphApi,
    clock: &mut dyn Clock,
    cloud: &Cloud,
    limits: &Limits,
    key: &str,
    url: String,
    collection: bool,
    prefer: Option<&str>,
) -> Result<RawRead, Unauthorized> {
    let mut pages: Vec<RawPage> = Vec::new();
    let mut stop = None;
    let mut next = Some(url.clone());
    while let Some(u) = next.take() {
        if !cloud.graph_url_allowed(&u) {
            stop = Some(ReadStop::OffHostLink);
            break;
        }
        if pages.len() >= limits.max_pages_per_read {
            stop = Some(ReadStop::PageCap { pages: pages.len() });
            break;
        }
        let response = match fetch(api, clock, limits, &u, prefer)? {
            Ok(r) => r,
            Err(s) => {
                stop = Some(s);
                break;
            }
        };
        let Ok(body) = serde_json::from_str::<Value>(&response.body) else {
            stop = Some(ReadStop::NotJson);
            break;
        };
        if collection && !body.get("value").is_some_and(Value::is_array) {
            stop = Some(ReadStop::NotJson);
            break;
        }
        if collection {
            next = body
                .get("@odata.nextLink")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        pages.push(RawPage { url: u, body });
    }
    let status = match &stop {
        None => ReadStatus::Complete,
        Some(_) if !pages.is_empty() => ReadStatus::Partial,
        // Throttling (or a refused link) is never silently short: what was read is partial.
        Some(ReadStop::Throttled { .. } | ReadStop::OffHostLink | ReadStop::PageCap { .. }) => {
            ReadStatus::Partial
        }
        Some(_) => ReadStatus::Unavailable,
    };
    Ok(RawRead {
        key: key.to_string(),
        url,
        status,
        stop,
        pages,
    })
}

/// Whether an object id is safe to put in a URL path (a GUID's characters only).
pub fn safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// The users read: the fields the coverage view needs, 999 per page.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List users permissions delegated User.Read.All Directory.Read.All $select userType externalUserState accountEnabled $top maximum page size 999 | GET /users; default and maximum page sizes are 100 and 999; accountEnabled and userType are returned only with $select
pub const USERS_PATH: &str = "/users?$select=id,displayName,userPrincipalName,userType,externalUserState,accountEnabled&$top=999";

/// The sign-ins read: every sign-in from the start (UTC) of `since_day` (days since 1970-01-01).
/// The v1.0 read lists interactive user sign-ins; a time filter keeps the request from timing
/// out; the page size is 1,000 by default; `Prefer: include-unknown-enum-members` is sent with
/// it (see [`PREFER_UNKNOWN_ENUMS`]).
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List signIns non-interactive user sign-ins service principal sign-ins $filter signInEventTypes any nonInteractiveUser servicePrincipal managedIdentity permissions AuditLog.Read.All Directory.Read.All | GET /auditLogs/signIns, delegated AuditLog.Read.All; interactive sign-ins and successful federated sign-ins are included; the maximum and default page size is 1,000, most recent first; apply $filter with a time range to avoid a timeout; createdDateTime supports $filter (eq, le, ge)
pub fn sign_ins_path(since_day: i64) -> String {
    let (y, m, d) = ca_rehearsal::rehearsal::civil_from_days(since_day);
    format!("/auditLogs/signIns?$filter=createdDateTime%20ge%20{y:04}-{m:02}-{d:02}T00:00:00Z")
}

/// The first day of the window: today (UTC) less `window_days`.
pub fn window_start(now_unix_seconds: u64, window_days: u32) -> i64 {
    (now_unix_seconds / 86_400) as i64 - window_days as i64
}

/// Every read, in a fixed order: policies, named locations, authentication strengths, users,
/// role definitions, active and eligible role instances, then for every group a policy names
/// (and every group that holds a role a policy names) the group, its transitive members and its
/// direct members.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List conditionalAccessPolicies permissions delegated Policy.Read.All least privileged roles GET /identity/conditionalAccess/policies | GET /identity/conditionalAccess/policies, Policy.Read.All
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List namedLocations permissions Policy.Read.All GET /identity/conditionalAccess/namedLocations countryNamedLocation countriesAndRegions includeUnknownCountriesAndRegions ipNamedLocation ipRanges | GET /identity/conditionalAccess/namedLocations, Policy.Read.All
// doc: /microsoftgraph/microsoft-graph-docs-contrib | authenticationStrengthPolicies list permissions table delegated least privileged Policy.Read.AuthenticationMethod Policy.Read.All supported roles | GET /policies/authenticationStrengthPolicies returns built-in and custom strengths; Policy.Read.All is accepted (Policy.Read.AuthenticationMethod is lower)
// doc: /microsoftgraph/microsoft-graph-docs-contrib | unifiedRoleDefinition list roleDefinitions templateId isBuiltIn roleDefinitionId equals templateId for built-in roles RoleManagement.Read.Directory | GET /roleManagement/directory/roleDefinitions gives id, displayName and templateId; for built-in roles id and templateId are equal
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleAssignmentScheduleInstances directory active assignments permissions RoleAssignmentSchedule.Read.Directory RoleManagement.Read.Directory assignmentType Assigned Activated memberType Direct Group Inherited | GET /roleManagement/directory/roleAssignmentScheduleInstances lists active assignments (assigned and activated) with principalId, roleDefinitionId, directoryScopeId and memberType; supports $expand
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List roleEligibilityScheduleInstances optional query parameters $select $filter $expand principal roleDefinition permissions least privileged RoleEligibilitySchedule.Read.Directory | GET /roleManagement/directory/roleEligibilityScheduleInstances lists eligible assignments, each with principalId, roleDefinitionId, directoryScopeId and memberType
pub fn collect(
    api: &mut dyn GraphApi,
    clock: &mut dyn Clock,
    cloud: &Cloud,
    limits: &Limits,
    window_days: u32,
) -> Result<RawSnapshot, Unauthorized> {
    let plan: [(&str, &str, bool); 7] = [
        (POLICIES, "/identity/conditionalAccess/policies", true),
        (
            NAMED_LOCATIONS,
            "/identity/conditionalAccess/namedLocations",
            true,
        ),
        (STRENGTHS, "/policies/authenticationStrengthPolicies", true),
        (USERS, USERS_PATH, true),
        (
            ROLE_DEFINITIONS,
            "/roleManagement/directory/roleDefinitions?$select=id,displayName,templateId",
            true,
        ),
        (
            ACTIVE_ROLES,
            "/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal",
            true,
        ),
        // No $expand: eligibility rows are joined on principalId against the users read.
        (
            ELIGIBLE_ROLES,
            "/roleManagement/directory/roleEligibilityScheduleInstances",
            true,
        ),
    ];
    let mut reads = Vec::new();
    for (key, path, collection) in plan {
        reads.push(read_all(
            api,
            clock,
            cloud,
            limits,
            key,
            cloud.graph_url(path),
            collection,
            None,
        )?);
    }
    // The sign-ins of the window, for the rehearsal view, always with the Prefer header.
    let since = window_start(clock.now_unix_seconds(), window_days);
    reads.push(read_all(
        api,
        clock,
        cloud,
        limits,
        SIGN_INS,
        cloud.graph_url(&sign_ins_path(since)),
        true,
        Some(PREFER_UNKNOWN_ENUMS),
    )?);
    for id in build::groups_to_read(&reads) {
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | group List transitiveMembers permissions delegated GroupMember.Read.All Directory.Read.All returns users devices service principals @odata.type microsoft.graph.user cast | GET /groups/{id}/transitiveMembers lists direct and nested members of every type, each with @odata.type; Directory.Read.All reads all member types
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | List group members direct members permissions GroupMember.Read.All Directory.Read.All GET /groups/{id}/members | GET /groups/{id}/members lists the direct members (users, contacts, devices, service principals, groups); not transitive
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | group-list-members response example $select=id @odata.type #microsoft.graph.user value members response directoryObjects | Microsoft Graph returns @odata.type for APIs that may return objects of different types, for example List group members (#microsoft.graph.user for users)
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | limited information returned for inaccessible member objects directoryObject only @odata.type and id permissions to read member type GroupMember.Read.All User.ReadBasic.All | with GroupMember.Read.All only id and @odata.type are populated for every member returned
        // doc: /microsoftgraph/microsoft-graph-docs-contrib | advanced query capabilities directory objects OData cast transitiveMembers microsoft.graph.user requires ConsistencyLevel eventual $count table | the OData cast (/transitiveMembers/microsoft.graph.user) needs ConsistencyLevel: eventual and $count, and uses an index that might not be up to date with recent changes: so the reads without the cast, where every member carries its type, are kept (a member without a type still makes the read partial)
        let parts = [
            (GROUP, format!("/groups/{id}?$select=id,displayName"), false),
            (
                GROUP_TRANSITIVE,
                format!("/groups/{id}/transitiveMembers?$select=id"),
                true,
            ),
            (
                GROUP_DIRECT,
                format!("/groups/{id}/members?$select=id"),
                true,
            ),
        ];
        for (prefix, path, collection) in parts {
            let key = format!("{prefix}{id}");
            if !safe_id(&id) {
                reads.push(RawRead {
                    key,
                    url: String::new(),
                    status: ReadStatus::Unavailable,
                    stop: Some(ReadStop::InvalidId),
                    pages: Vec::new(),
                });
                continue;
            }
            reads.push(read_all(
                api,
                clock,
                cloud,
                limits,
                &key,
                cloud.graph_url(&path),
                collection,
                None,
            )?);
        }
    }
    Ok(RawSnapshot {
        format: FORMAT.to_string(),
        format_version: FORMAT_VERSION,
        cloud: cloud.name.clone(),
        reads,
    })
}
