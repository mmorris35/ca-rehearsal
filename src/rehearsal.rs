//! The rehearsal view: from a window of sign-ins and the Conditional Access policies, the
//! sign-ins a REPORT-ONLY policy would block or challenge, grouped by what they have in common,
//! each group explained by a row of the cause table ([`crate::causes`]), and the headline
//! "ready to enforce: yes/no" with its counts.
//!
//! Only the report-only results `reportOnlyFailure` (would block) and `reportOnlyInterrupted`
//! (would challenge) count. A snapshot whose results hold `unknownFutureValue` is refused by
//! name: Graph returns the report-only results only with the request header
//! `Prefer: include-unknown-enum-members`.
//!
//! Nothing here does I/O. The caller passes the sign-ins as Graph returned them (JSON values),
//! the status of that read, the policies, the cause table, the optional-column table
//! (`data/signin_fields.json`) and the minimum days.

use crate::causes::{Cause, OutcomeKind};
use crate::coverage::ReadStatus;
use crate::policy::{Policy, PolicyState};
use crate::SCHEMA_VERSION;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The optional-column table, compiled in.
pub const DEFAULT_FIELDS: &str = include_str!("../data/signin_fields.json");
/// The window and the minimum days, compiled in.
pub const DEFAULT_SETTINGS: &str = include_str!("../data/rehearsal.json");

/// The result values that count, as the docs name them.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | appliedConditionalAccessPolicy resource type result enum values reportOnlySuccess reportOnlyFailure reportOnlyNotApplied reportOnlyInterrupted Prefer include-unknown-enum-members header | result is one of success, failure, notApplied, notEnabled, unknown, unknownFutureValue, reportOnlySuccess, reportOnlyFailure, reportOnlyNotApplied, reportOnlyInterrupted; the four reportOnly values come back only with the Prefer: include-unknown-enum-members request header
pub const WOULD_BLOCK: &str = "reportOnlyFailure";
pub const WOULD_CHALLENGE: &str = "reportOnlyInterrupted";
const UNKNOWN_FUTURE_VALUE: &str = "unknownFutureValue";

/// The window and the minimum days (`data/rehearsal.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub window_days: u32,
    pub minimum_days: u32,
}

impl Settings {
    pub fn from_data() -> Settings {
        serde_json::from_str(DEFAULT_SETTINGS).expect("data/rehearsal.json is valid")
    }
}

/// One optional column of the group key: read from a named sign-in property, or not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptionalColumn {
    pub column: String,
    pub read: bool,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub note: String,
}

/// The optional columns (`data/signin_fields.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldTable {
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "_source")]
    pub source: Option<String>,
    pub columns: Vec<OptionalColumn>,
}

impl FieldTable {
    pub fn from_data() -> FieldTable {
        serde_json::from_str(DEFAULT_FIELDS).expect("data/signin_fields.json is valid")
    }

    /// The value of a column for one sign-in: `NotRead` when the table says the column is not
    /// read (or names no field), else the property's text (`unknown` when the sign-in lacks it).
    pub fn column(&self, name: &str, sign_in: &Value) -> Column {
        let Some(c) = self.columns.iter().find(|c| c.column == name) else {
            return Column::NotRead;
        };
        match (&c.read, &c.field) {
            (true, Some(field)) => Column::Read(value_text(sign_in.get(field))),
            _ => Column::NotRead,
        }
    }

    /// The columns that are not read, with why.
    pub fn not_read(&self) -> Vec<NotRead> {
        self.columns
            .iter()
            .filter(|c| !c.read || c.field.is_none())
            .map(|c| NotRead {
                column: c.column.clone(),
                why: c.note.clone(),
            })
            .collect()
    }
}

/// A column that is not read, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotRead {
    pub column: String,
    pub why: String,
}

/// An optional key column's value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Column {
    NotRead,
    Read(String),
}

impl Column {
    /// The text of the column: `not read`, or the value.
    pub fn text(&self) -> &str {
        match self {
            Column::NotRead => "not read",
            Column::Read(s) => s,
        }
    }

    /// The text a cause predicate compares against: `notRead`, or the value.
    fn predicate_text(&self) -> String {
        match self {
            Column::NotRead => "notRead".into(),
            Column::Read(s) => s.clone(),
        }
    }
}

/// A JSON scalar as text; `unknown` when absent or null.
fn value_text(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "unknown".into(),
        Some(Value::String(s)) if s.is_empty() => "unknown".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(other) => other.to_string(),
    }
}

/// A three-way text: `true`, `false` or `unknown`.
fn tri_text(b: Option<bool>) -> String {
    match b {
        Some(true) => "true".into(),
        Some(false) => "false".into(),
        None => "unknown".into(),
    }
}

/// The device part of the key.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | signIn deviceDetail resource type isCompliant isManaged trustType operatingSystem | deviceDetail has browser, deviceId, displayName, isCompliant, isManaged, operatingSystem and trustType
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceKey {
    pub compliant: Option<bool>,
    pub managed: Option<bool>,
    pub trust_type: Option<String>,
    pub operating_system: Option<String>,
}

/// What the sign-ins of a group have in common. Every field is a key field: two sign-ins that
/// differ in any one of them land in two groups.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | signIn deviceDetail resource type isCompliant isManaged trustType operatingSystem; signIn clientAppUsed isInteractive conditionalAccessStatus appId appDisplayName userId createdDateTime | v1.0 signIn has appId, appDisplayName, userId, userPrincipalName, userDisplayName, clientAppUsed (Browser, modern clients; legacy: Exchange ActiveSync, IMAP, MAPI, SMTP, POP, other clients), isInteractive, deviceDetail, createdDateTime (UTC), riskLevelDuringSignIn, riskLevelAggregated, appliedConditionalAccessPolicies
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupKey {
    pub policy_id: String,
    pub policy_name: String,
    pub user_id: String,
    pub user_name: String,
    pub app_id: String,
    pub app_name: String,
    pub client_app_used: Option<String>,
    pub interactive: Option<bool>,
    pub device: DeviceKey,
    pub compliant_network: Column,
    pub sign_in_risk: Column,
    pub user_risk: Column,
    pub named_location: Column,
}

impl GroupKey {
    /// The value of a predicate field ([`crate::causes::PREDICATE_FIELDS`]) for this key.
    pub fn field(&self, name: &str) -> String {
        match name {
            "policy" => self.policy_id.clone(),
            "clientAppUsed" => self.client_app_used.clone().unwrap_or("unknown".into()),
            "interactive" => tri_text(self.interactive),
            "deviceCompliant" => tri_text(self.device.compliant),
            "deviceManaged" => tri_text(self.device.managed),
            "trustType" => self.device.trust_type.clone().unwrap_or("unknown".into()),
            "operatingSystem" => self
                .device
                .operating_system
                .clone()
                .unwrap_or("unknown".into()),
            "compliantNetwork" => self.compliant_network.predicate_text(),
            "signInRisk" => self.sign_in_risk.predicate_text(),
            "userRisk" => self.user_risk.predicate_text(),
            "namedLocation" => self.named_location.predicate_text(),
            _ => "unknown".into(),
        }
    }
}

/// One matching cause row, as the report shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CauseMatch {
    pub id: String,
    pub outcome: OutcomeKind,
    pub cause: String,
    pub fix: String,
}

/// How a group is explained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Explanation {
    /// No cause row matches.
    Unexplained,
    /// Exactly one cause row matches.
    Cause(CauseMatch),
    /// Two or more cause rows match: every one is listed, none is picked.
    Ambiguous { matches: Vec<CauseMatch> },
}

impl Explanation {
    pub fn word(&self) -> &'static str {
        match self {
            Explanation::Unexplained => "unexplained",
            Explanation::Cause(c) => match c.outcome {
                OutcomeKind::Intended => "intended",
                OutcomeKind::FixFirst => "fix-first",
            },
            Explanation::Ambiguous { .. } => "ambiguous",
        }
    }
}

/// One group: the key, how many sign-ins, how many of each result, when, and the explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub key: GroupKey,
    pub sign_ins: usize,
    pub would_block: usize,
    pub would_challenge: usize,
    pub first_seen: String,
    pub last_seen: String,
    pub explanation: Explanation,
}

/// One report-only policy, with its group count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLine {
    pub id: String,
    pub name: String,
    /// Whether the policies read lists it as report-only now.
    pub listed: bool,
    pub groups: usize,
    pub would_block: usize,
    pub would_challenge: usize,
}

/// The headline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Verdict {
    Yes,
    No,
    /// The sign-ins read was not complete, so the groups may be missing.
    NotDecided,
}

impl Verdict {
    pub fn text(&self) -> &'static str {
        match self {
            Verdict::Yes => "yes",
            Verdict::No => "no",
            Verdict::NotDecided => "not decided",
        }
    }
}

/// "Ready to enforce" and the three counts that are printed every time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Readiness {
    pub verdict: Verdict,
    /// First to last sign-in in the data, inclusive, in UTC calendar days (0 with no sign-ins).
    pub days_of_data: u32,
    pub minimum_days: u32,
    /// Unexplained groups plus ambiguous groups: neither has one cause.
    pub unexplained_or_ambiguous: usize,
    pub fix_first: usize,
    pub intended: usize,
    pub sign_ins_read: ReadStatus,
}

impl Readiness {
    /// The one-line headline.
    pub fn headline(&self) -> String {
        format!(
            "ready to enforce: {} (days of data {} of minimum {}, unexplained or ambiguous groups \
             {}, fix-first groups {})",
            self.verdict.text(),
            self.days_of_data,
            self.minimum_days,
            self.unexplained_or_ambiguous,
            self.fix_first
        )
    }
}

/// The rehearsal report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RehearsalReport {
    pub schema_version: u32,
    pub view: String,
    pub readiness: Readiness,
    /// Sign-ins in the window (every kind), and the ones with a counted result.
    pub sign_ins: usize,
    pub counted_sign_ins: usize,
    /// What the sign-ins read covers, as the docs say.
    pub coverage: String,
    pub policies: Vec<PolicyLine>,
    pub groups: Vec<Group>,
    pub not_read: Vec<NotRead>,
    /// Every observed sign-in path with today's ending and the with-report-only ending (one row
    /// per distinct person, operating system, app and client). Absent in older reports.
    #[serde(default)]
    pub paths: Vec<crate::paths::ObservedPath>,
}

/// Why no report was built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RehearsalError {
    /// A result of `unknownFutureValue`: the snapshot was fetched without the header.
    UnknownFutureValue { sign_in_id: String },
}

impl fmt::Display for RehearsalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RehearsalError::UnknownFutureValue { sign_in_id } => write!(
                f,
                "sign-in {sign_in_id} has a Conditional Access result of unknownFutureValue: the \
                 sign-ins were fetched without the Prefer: include-unknown-enum-members header, so \
                 the report-only results are hidden. Fetch them again with the header."
            ),
        }
    }
}

/// What the v1.0 sign-ins read covers.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | List signIns non-interactive user sign-ins service principal sign-ins $filter signInEventTypes any nonInteractiveUser servicePrincipal managedIdentity permissions AuditLog.Read.All Directory.Read.All | v1.0 List signIns: sign-ins that are interactive in nature and successful federated sign-ins are included; delegated permission AuditLog.Read.All. The beta filter for non-interactive, service principal and managed identity sign-ins was not confirmed at build time.
pub const COVERAGE_TEXT: &str = "interactive user sign-ins only (the v1.0 sign-ins read); \
    non-interactive, service principal and managed identity sign-ins are not read";

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The UTC calendar day of a Graph timestamp (`YYYY-MM-DD...`) as days since 1970-01-01.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | signIn deviceDetail resource type isCompliant isManaged trustType operatingSystem; signIn clientAppUsed isInteractive conditionalAccessStatus appId appDisplayName userId createdDateTime | createdDateTime is the UTC date and time the sign-in was initiated, for example 2014-01-01T00:00:00Z
pub fn day_number(timestamp: &str) -> Option<i64> {
    let mut parts = timestamp.get(..10)?.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The proleptic Gregorian date of a day number (the inverse of [`days_from_civil`]).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The days of data: first to last sign-in, inclusive. 0 with no datable sign-in.
pub fn days_of_data(sign_ins: &[Value]) -> u32 {
    let days: Vec<i64> = sign_ins
        .iter()
        .filter_map(|s| s.get("createdDateTime").and_then(Value::as_str))
        .filter_map(day_number)
        .collect();
    match (days.iter().min(), days.iter().max()) {
        (Some(first), Some(last)) => u32::try_from(last - first + 1).unwrap_or(u32::MAX),
        _ => 0,
    }
}

/// The explanation of a key: every matching row, then unexplained, one cause, or ambiguous.
/// The rows are tried all together; their order in the file plays no part.
pub fn explain(key: &GroupKey, causes: &[Cause]) -> Explanation {
    let mut matches: Vec<CauseMatch> = causes
        .iter()
        .filter(|c| c.matches(|f| key.field(f)))
        .map(|c| CauseMatch {
            id: c.id.clone(),
            outcome: c.outcome,
            cause: c.cause.clone(),
            fix: c.fix.clone(),
        })
        .collect();
    // Listed by id, so the file's order cannot show through.
    matches.sort_by(|a, b| a.id.cmp(&b.id));
    match matches.len() {
        0 => Explanation::Unexplained,
        1 => Explanation::Cause(matches.remove(0)),
        _ => Explanation::Ambiguous { matches },
    }
}

struct Tally {
    sign_ins: usize,
    would_block: usize,
    would_challenge: usize,
    first_seen: String,
    last_seen: String,
}

/// The rehearsal view.
///
/// `sign_ins` are the sign-in objects as Graph returned them; `sign_ins_read` is that read's
/// status (a read that is not complete makes the verdict "not decided"). `policies` is the
/// policies read, used to list every report-only policy (with or without groups) and to name
/// them. `causes` is the cause table, `fields` the optional-column table, `minimum_days` the
/// days of data a "yes" needs.
pub fn rehearsal(
    sign_ins: &[Value],
    sign_ins_read: ReadStatus,
    policies: &[Policy],
    causes: &[Cause],
    fields: &FieldTable,
    minimum_days: u32,
    catalog: &crate::strength::StrengthCatalog,
) -> Result<RehearsalReport, RehearsalError> {
    // The report-only policies the policies read lists now.
    let listed: BTreeMap<String, String> = policies
        .iter()
        .filter(|p| p.state_kind() == PolicyState::ReportOnly)
        .map(|p| (p.id.clone(), p.display_name.clone().unwrap_or_default()))
        .collect();

    let mut tallies: BTreeMap<GroupKey, Tally> = BTreeMap::new();
    let mut counted = 0usize;
    for s in sign_ins {
        let applied = s
            .get("appliedConditionalAccessPolicies")
            .and_then(Value::as_array);
        let Some(applied) = applied else {
            continue;
        };
        // The refusal comes before any counting: a hidden result anywhere spoils the window.
        if applied
            .iter()
            .any(|a| a.get("result").and_then(Value::as_str) == Some(UNKNOWN_FUTURE_VALUE))
        {
            return Err(RehearsalError::UnknownFutureValue {
                sign_in_id: text(s, "id").unwrap_or_default(),
            });
        }
        let mut counted_here = false;
        for a in applied {
            let result = a.get("result").and_then(Value::as_str).unwrap_or("");
            // Only the two report-only results that would have stopped or challenged the
            // sign-in count; reportOnlySuccess and reportOnlyNotApplied do not.
            if result != WOULD_BLOCK && result != WOULD_CHALLENGE {
                continue;
            }
            counted_here = true;
            let policy_id = text(a, "id").unwrap_or_default();
            let policy_name = listed
                .get(&policy_id)
                .cloned()
                .or_else(|| text(a, "displayName"))
                .unwrap_or_default();
            let device = s.get("deviceDetail");
            let key = GroupKey {
                policy_id,
                policy_name,
                user_id: text(s, "userId").unwrap_or_default(),
                user_name: text(s, "userPrincipalName")
                    .or_else(|| text(s, "userDisplayName"))
                    .unwrap_or_default(),
                app_id: text(s, "appId").unwrap_or_default(),
                app_name: text(s, "appDisplayName").unwrap_or_default(),
                client_app_used: text(s, "clientAppUsed"),
                interactive: s.get("isInteractive").and_then(Value::as_bool),
                device: DeviceKey {
                    compliant: device
                        .and_then(|d| d.get("isCompliant"))
                        .and_then(Value::as_bool),
                    managed: device
                        .and_then(|d| d.get("isManaged"))
                        .and_then(Value::as_bool),
                    trust_type: device.and_then(|d| text(d, "trustType")),
                    operating_system: device.and_then(|d| text(d, "operatingSystem")),
                },
                compliant_network: fields.column("compliantNetwork", s),
                sign_in_risk: fields.column("signInRisk", s),
                user_risk: fields.column("userRisk", s),
                named_location: fields.column("namedLocation", s),
            };
            let when = text(s, "createdDateTime").unwrap_or_default();
            let t = tallies.entry(key).or_insert_with(|| Tally {
                sign_ins: 0,
                would_block: 0,
                would_challenge: 0,
                first_seen: when.clone(),
                last_seen: when.clone(),
            });
            t.sign_ins += 1;
            if result == WOULD_BLOCK {
                t.would_block += 1;
            } else {
                t.would_challenge += 1;
            }
            if when < t.first_seen {
                t.first_seen = when.clone();
            }
            if when > t.last_seen {
                t.last_seen = when;
            }
        }
        if counted_here {
            counted += 1;
        }
    }

    let groups: Vec<Group> = tallies
        .into_iter()
        .map(|(key, t)| {
            let explanation = explain(&key, causes);
            Group {
                key,
                sign_ins: t.sign_ins,
                would_block: t.would_block,
                would_challenge: t.would_challenge,
                first_seen: t.first_seen,
                last_seen: t.last_seen,
                explanation,
            }
        })
        .collect();

    // Every report-only policy the read lists, plus any policy a counted result names.
    let mut policy_ids: BTreeSet<String> = listed.keys().cloned().collect();
    policy_ids.extend(groups.iter().map(|g| g.key.policy_id.clone()));
    let policy_lines: Vec<PolicyLine> = policy_ids
        .into_iter()
        .map(|id| {
            let mine: Vec<&Group> = groups.iter().filter(|g| g.key.policy_id == id).collect();
            PolicyLine {
                name: listed
                    .get(&id)
                    .cloned()
                    .or_else(|| mine.first().map(|g| g.key.policy_name.clone()))
                    .unwrap_or_default(),
                listed: listed.contains_key(&id),
                groups: mine.len(),
                would_block: mine.iter().map(|g| g.would_block).sum(),
                would_challenge: mine.iter().map(|g| g.would_challenge).sum(),
                id,
            }
        })
        .collect();

    let mut unexplained_or_ambiguous = 0;
    let mut fix_first = 0;
    let mut intended = 0;
    for g in &groups {
        match &g.explanation {
            Explanation::Unexplained | Explanation::Ambiguous { .. } => {
                unexplained_or_ambiguous += 1
            }
            Explanation::Cause(c) if c.outcome == OutcomeKind::FixFirst => fix_first += 1,
            Explanation::Cause(_) => intended += 1,
        }
    }
    let days = days_of_data(sign_ins);
    let verdict = if sign_ins_read != ReadStatus::Complete {
        Verdict::NotDecided
    } else if days >= minimum_days && unexplained_or_ambiguous == 0 && fix_first == 0 {
        Verdict::Yes
    } else {
        Verdict::No
    };
    Ok(RehearsalReport {
        schema_version: SCHEMA_VERSION,
        view: "rehearsal".into(),
        readiness: Readiness {
            verdict,
            days_of_data: days,
            minimum_days,
            unexplained_or_ambiguous,
            fix_first,
            intended,
            sign_ins_read,
        },
        sign_ins: sign_ins.len(),
        counted_sign_ins: counted,
        coverage: COVERAGE_TEXT.into(),
        policies: policy_lines,
        groups,
        not_read: fields.not_read(),
        paths: crate::paths::observed_paths(sign_ins, policies, catalog, fields),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_numbers_round_trip() {
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2026, 12, 15), (1999, 12, 31)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(
            day_number("2026-12-15T23:08:37Z"),
            Some(days_from_civil(2026, 12, 15))
        );
        assert_eq!(day_number("garbage"), None);
    }

    #[test]
    fn the_data_files_parse() {
        let f = FieldTable::from_data();
        assert_eq!(f.not_read().len(), 2);
        let s = Settings::from_data();
        assert_eq!(s.minimum_days, 7);
    }
}
