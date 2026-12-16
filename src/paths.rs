//! Every observed sign-in path with two endings: today's, and the one with every report-only
//! policy turned on. A path is one person on one kind of device (operating system) in one app
//! through one client. The sign-ins of a path can still differ in the fields that decide the
//! ending (compliance, risk, network, interactive or not); when they end differently the path
//! says "mixed" with the count per ending and the deciding field in plain words. It never shows
//! one ending for all.
//!
//! Which policies applied to a sign-in comes from the sign-in log itself (the tenant's own
//! evaluation at the time); what the applied policies add up to comes from the library's
//! [`combine_results`], the same combination the coverage traces use.

use crate::policy::{Policy, PolicyState};
use crate::rehearsal::{standing, Column, FieldTable, LogResult, Met, Standing};
use crate::signin::{
    combine_results, demand, CanBeMet, DeviceState, Outcome, PolicyResult, SignInCase, Via,
};
use crate::strength::StrengthCatalog;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// One ending: the outcome and whether the case can meet it.
pub type PathOutcome = (Outcome, Option<CanBeMet>);
/// Policy results by id.
pub type Results = Vec<(String, PolicyResult)>;

/// One observed path: the person, the kind of device, the app and the client.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathKey {
    pub user_id: String,
    pub user_name: String,
    pub app_id: String,
    pub app_name: String,
    pub client_app_used: Option<String>,
    pub operating_system: Option<String>,
}

/// The fields of one sign-in, beyond the path key, that can decide its ending.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Deciders {
    pub interactive: Option<bool>,
    pub compliant: Option<bool>,
    pub managed: Option<bool>,
    pub trust_type: Option<String>,
    pub compliant_network: Column,
    pub sign_in_risk: Column,
    pub user_risk: Column,
    pub named_location: Column,
    /// The ids of the policies the log says applied (not "not applied"), sorted.
    pub applied: Vec<String>,
}

/// One ending of a path with how many of its sign-ins reach it and, when the path is mixed,
/// the deciding fields in plain words ("when the sign-in risk is medium").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EndingPart {
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_be_met: Option<CanBeMet>,
    /// The with-on ending's standing from the one classifier ([`crate::rehearsal::standing`]):
    /// the worst report-only log result of the sign-in against the replay's can-be-met. `None`
    /// for today's ending, and for a with-on ending the classifier does not count (the sign-in
    /// passes, or no report-only policy applied).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standing: Option<Standing>,
    pub sign_ins: usize,
    /// Empty when the path has one ending.
    pub when: String,
}

/// One observed path with its two endings. `today` and `with_on` hold one part each when
/// every sign-in of the path ends the same way, and one part per distinct ending otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedPath {
    pub key: PathKey,
    pub sign_ins: usize,
    pub today: Vec<EndingPart>,
    pub with_on: Vec<EndingPart>,
}

impl ObservedPath {
    /// True when today's ending and the with-on ending differ in any part.
    pub fn changed(&self) -> bool {
        ending_keys(&self.today) != ending_keys(&self.with_on)
    }
}

fn ending_keys(parts: &[EndingPart]) -> Vec<(String, u8, Option<&'static str>, usize)> {
    parts
        .iter()
        .map(|p| {
            (
                serde_json::to_string(&p.outcome).unwrap_or_default(),
                met_class(&p.can_be_met),
                p.standing.as_ref().map(Standing::word),
                p.sign_ins,
            )
        })
        .collect()
}

/// The standing of one logged sign-in with the report-only policies on: the worst report-only
/// result the log holds for it, against the replay's can-be-met of the with-on ending. `None`
/// when no report-only policy applied, or the classifier does not count it.
pub fn with_on_standing(s: &Value, with_on: &PathOutcome) -> Option<Standing> {
    let worst = s
        .get("appliedConditionalAccessPolicies")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(|a| LogResult::parse(a.get("result").and_then(Value::as_str).unwrap_or("")))
        .max()?;
    standing(worst, Met::of(&with_on.1, None))
}

/// The matcher's results for one logged sign-in: the case, the results of the policies that
/// are enforced today, and the results of every policy (enforced and report-only), each sorted
/// by id. A policy the log names that the policies read does not hold is "not evaluated"
/// (its grant is unknown), so the ending becomes "can't tell", never a guess.
pub fn sign_in_results(
    s: &Value,
    policies: &[Policy],
    catalog: &StrengthCatalog,
) -> Option<(SignInCase, Results, Results)> {
    let applied = s
        .get("appliedConditionalAccessPolicies")
        .and_then(Value::as_array)?;
    let by_id: BTreeMap<&str, &Policy> = policies.iter().map(|p| (p.id.as_str(), p)).collect();
    let device = s.get("deviceDetail");
    let compliant = device
        .and_then(|d| d.get("isCompliant"))
        .and_then(Value::as_bool);
    let managed = device
        .and_then(|d| d.get("isManaged"))
        .and_then(Value::as_bool);
    let device_state = match (compliant, managed) {
        (Some(true), _) => DeviceState::Compliant,
        (_, Some(true)) => DeviceState::ManagedNotCompliant,
        _ => DeviceState::Unmanaged,
    };
    let case = SignInCase {
        application: text(s, "appId").unwrap_or_default(),
        client_app_type: client_app_type(text(s, "clientAppUsed").as_deref()),
        platform: platform(device.and_then(|d| text(d, "operatingSystem")).as_deref()),
        device_state,
        location: None,
        trusted_location: None,
        compliant_network: None,
        sign_in_risk: text(s, "riskLevelDuringSignIn"),
        user_risk: text(s, "riskLevelAggregated"),
        device_attributes: None,
        join_type: device.and_then(|d| text(d, "trustType")).and_then(|t| {
            match t.to_ascii_lowercase().as_str() {
                "azure ad joined" | "azuread" => Some("AzureAD".to_string()),
                "hybrid azure ad joined" | "serverad" => Some("ServerAD".to_string()),
                "azure ad registered" | "workplace" => Some("Workplace".to_string()),
                _ => None,
            }
        }),
        browser: None,
        location_kind_only: true,
    };
    let mut enforced = Vec::new();
    let mut all = Vec::new();
    for a in applied {
        let id = text(a, "id").unwrap_or_default();
        let result = text(a, "result").unwrap_or_default();
        let policy = by_id.get(id.as_str());
        let applies = match policy {
            Some(p) => PolicyResult::Applies {
                via: Via::AllUsers,
                grant: demand(p.grant_controls.as_ref(), catalog),
            },
            None => PolicyResult::NotEvaluated {
                condition: format!("policy {id} is in the sign-in log but was not read"),
                grant: None,
            },
        };
        match result.as_str() {
            "success" | "failure" => {
                enforced.push((id.clone(), applies.clone()));
                all.push((id, applies));
            }
            "reportOnlySuccess" | "reportOnlyFailure" | "reportOnlyInterrupted" => {
                all.push((id, applies));
            }
            "notApplied" | "reportOnlyNotApplied" | "notEnabled" => {}
            other => {
                let r = PolicyResult::NotEvaluated {
                    condition: format!("the sign-in log says \"{other}\" for policy {id}"),
                    grant: policy.map(|p| demand(p.grant_controls.as_ref(), catalog)),
                };
                let report_only = policy.map(|p| p.state_kind()) == Some(PolicyState::ReportOnly);
                if !report_only {
                    enforced.push((id.clone(), r.clone()));
                }
                all.push((id, r));
            }
        }
    }
    enforced.sort_by(|a, b| a.0.cmp(&b.0));
    all.sort_by(|a, b| a.0.cmp(&b.0));
    Some((case, enforced, all))
}

/// The two endings of one logged sign-in: today's and with the report-only policies on.
pub fn sign_in_endings(
    s: &Value,
    policies: &[Policy],
    catalog: &StrengthCatalog,
) -> Option<(PathOutcome, PathOutcome)> {
    let (case, enforced, all) = sign_in_results(s, policies, catalog)?;
    let refs = |v: &[(String, PolicyResult)]| -> Vec<(String, PolicyResult)> { v.to_vec() };
    let e = refs(&enforced);
    let e: Vec<(&str, &PolicyResult)> = e.iter().map(|(i, r)| (i.as_str(), r)).collect();
    let a = refs(&all);
    let a: Vec<(&str, &PolicyResult)> = a.iter().map(|(i, r)| (i.as_str(), r)).collect();
    let (t, tm, _) = combine_results(&e, &case);
    let (w, wm, _) = combine_results(&a, &case);
    Some(((t, tm), (w, wm)))
}

/// The deciding fields of one logged sign-in.
pub fn deciders(s: &Value, fields: &FieldTable) -> Deciders {
    let device = s.get("deviceDetail");
    let mut applied: Vec<String> = s
        .get("appliedConditionalAccessPolicies")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|p| {
                    !matches!(
                        text(p, "result").as_deref(),
                        Some("notApplied" | "reportOnlyNotApplied" | "notEnabled")
                    )
                })
                .filter_map(|p| text(p, "id"))
                .collect()
        })
        .unwrap_or_default();
    applied.sort();
    Deciders {
        interactive: s.get("isInteractive").and_then(Value::as_bool),
        compliant: device
            .and_then(|d| d.get("isCompliant"))
            .and_then(Value::as_bool),
        managed: device
            .and_then(|d| d.get("isManaged"))
            .and_then(Value::as_bool),
        trust_type: device.and_then(|d| text(d, "trustType")),
        compliant_network: fields.column("compliantNetwork", s),
        sign_in_risk: fields.column("signInRisk", s),
        user_risk: fields.column("userRisk", s),
        named_location: fields.column("namedLocation", s),
        applied,
    }
}

/// Every observed path, by key, with its two endings. One row per distinct
/// (person, operating system, app, client); sign-ins without an applied-policies list are not
/// paths (the log did not evaluate them).
pub fn observed_paths(
    sign_ins: &[Value],
    policies: &[Policy],
    catalog: &StrengthCatalog,
    fields: &FieldTable,
) -> Vec<ObservedPath> {
    type Seen = (Deciders, PathOutcome, PathOutcome, Option<Standing>);
    let mut by_key: BTreeMap<PathKey, Vec<Seen>> = BTreeMap::new();
    for s in sign_ins {
        let Some((today, with_on)) = sign_in_endings(s, policies, catalog) else {
            continue;
        };
        let st = with_on_standing(s, &with_on);
        let device = s.get("deviceDetail");
        let key = PathKey {
            user_id: text(s, "userId").unwrap_or_default(),
            user_name: text(s, "userPrincipalName")
                .or_else(|| text(s, "userDisplayName"))
                .unwrap_or_default(),
            app_id: text(s, "appId").unwrap_or_default(),
            app_name: text(s, "appDisplayName").unwrap_or_default(),
            client_app_used: text(s, "clientAppUsed"),
            operating_system: device.and_then(|d| text(d, "operatingSystem")),
        };
        by_key
            .entry(key)
            .or_default()
            .push((deciders(s, fields), today, with_on, st));
    }
    by_key
        .into_iter()
        .map(|(key, list)| ObservedPath {
            key,
            sign_ins: list.len(),
            today: parts(list.iter().map(|(d, t, _, _)| (d, t, &None))),
            with_on: parts(list.iter().map(|(d, _, w, st)| (d, w, st))),
        })
        .collect()
}

/// The ending parts of one path: one per distinct ending, in the order first seen, each with
/// its count; when there are two or more, each says which deciding fields set it apart.
fn parts<'a>(
    list: impl Iterator<Item = (&'a Deciders, &'a PathOutcome, &'a Option<Standing>)>,
) -> Vec<EndingPart> {
    type Bucket<'a> = ((&'a PathOutcome, &'a Option<Standing>), Vec<&'a Deciders>);
    let mut groups: Vec<Bucket> = Vec::new();
    for (d, e, st) in list {
        match groups.iter_mut().find(|((g, gs), _)| {
            same_ending(g, e) && gs.as_ref().map(Standing::word) == st.as_ref().map(Standing::word)
        }) {
            Some((_, ds)) => ds.push(d),
            None => groups.push(((e, st), vec![d])),
        }
    }
    let mixed = groups.len() > 1;
    let all: Vec<&Deciders> = groups
        .iter()
        .flat_map(|(_, ds)| ds.iter().copied())
        .collect();
    groups
        .iter()
        .map(|((e, st), ds)| EndingPart {
            outcome: e.0.clone(),
            can_be_met: e.1.clone(),
            standing: (*st).clone(),
            sign_ins: ds.len(),
            when: if mixed {
                when_words(ds, &all)
            } else {
                String::new()
            },
        })
        .collect()
}

/// A deciding field in plain words.
type Words = fn(&Deciders) -> String;

fn same_ending(a: &PathOutcome, b: &PathOutcome) -> bool {
    a.0 == b.0 && met_class(&a.1) == met_class(&b.1)
}

/// Whether the case can meet the requirement: 0 yes (or no requirement), 1 undecided, 2 no.
pub fn met_class(m: &Option<CanBeMet>) -> u8 {
    match m {
        Some(CanBeMet::No { .. }) => 2,
        Some(CanBeMet::Unknown { .. }) => 1,
        _ => 0,
    }
}

/// The deciding fields of a part in plain words: every field whose values in this part do not
/// overlap the values in the rest of the path. "when the sign-in is risky (medium)".
fn when_words(mine: &[&Deciders], all: &[&Deciders]) -> String {
    let others: Vec<&Deciders> = all
        .iter()
        .copied()
        .filter(|d| !mine.iter().any(|m| std::ptr::eq(*m, *d)))
        .collect();
    let mut clauses = Vec::new();
    let fields: [(&str, Words); 8] = [
        ("the sign-in is", |d| match d.interactive {
            Some(true) => "interactive".into(),
            Some(false) => "not interactive".into(),
            None => "of unknown kind".into(),
        }),
        ("the device is", |d| match d.compliant {
            Some(true) => "compliant".into(),
            Some(false) => "not compliant".into(),
            None => "of unknown compliance".into(),
        }),
        ("the device is", |d| match d.managed {
            Some(true) => "managed".into(),
            Some(false) => "not managed".into(),
            None => "of unknown management".into(),
        }),
        ("the device join type is", |d| {
            d.trust_type
                .clone()
                .filter(|t| !t.is_empty())
                .unwrap_or("unknown".into())
        }),
        ("the network is", |d| d.compliant_network.text().to_string()),
        ("the sign-in risk is", |d| d.sign_in_risk.text().to_string()),
        ("the user risk is", |d| d.user_risk.text().to_string()),
        ("the location is", |d| d.named_location.text().to_string()),
    ];
    for (label, f) in fields {
        let mut vals: Vec<String> = mine.iter().map(|d| f(d)).collect();
        vals.sort();
        vals.dedup();
        let theirs: Vec<String> = others.iter().map(|d| f(d)).collect();
        if !vals.iter().any(|v| theirs.contains(v)) {
            clauses.push(format!("{label} {}", vals.join(" or ")));
        }
    }
    if clauses.is_empty() {
        let mut vals: Vec<usize> = mine.iter().map(|d| d.applied.len()).collect();
        vals.sort();
        vals.dedup();
        clauses.push(format!(
            "{} applied",
            vals.iter()
                .map(|n| crate::overview::plural(*n, "policy", "policies"))
                .collect::<Vec<_>>()
                .join(" or ")
        ));
    }
    format!("when {}", clauses.join(" and "))
}

/// The matcher's platform value for a logged `deviceDetail.operatingSystem` ("Windows 10" is
/// `windows`). Text that names no documented platform is kept as is, so the matcher reports
/// it as undecided rather than guessing.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessPlatforms includePlatforms excludePlatforms conditionalAccessDevicePlatform values | values: android, iOS, windows, windowsPhone, macOS, linux, all, unknownFutureValue
pub fn platform(operating_system: Option<&str>) -> String {
    let os = operating_system.unwrap_or("").trim().to_ascii_lowercase();
    let os = os.replace(' ', "");
    if os.starts_with("windowsphone") {
        "windowsPhone"
    } else if os.starts_with("windows") {
        "windows"
    } else if os.starts_with("macos") || os.starts_with("osx") {
        "macOS"
    } else if os.starts_with("ios") || os.starts_with("ipados") || os.starts_with("iphone") {
        "iOS"
    } else if os.starts_with("android") {
        "android"
    } else if os.starts_with("linux") || os.starts_with("ubuntu") {
        "linux"
    } else {
        return operating_system.unwrap_or("").to_string();
    }
    .to_string()
}

/// The matcher's client type for a logged `clientAppUsed`.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | signIn clientAppUsed values Browser Mobile Apps and Desktop clients Exchange ActiveSync IMAP MAPI POP SMTP Other clients | legacy protocols are Exchange ActiveSync, IMAP, MAPI, POP, SMTP, Other clients
pub fn client_app_type(client_app_used: Option<&str>) -> String {
    match client_app_used.unwrap_or("").to_ascii_lowercase().as_str() {
        "browser" => "browser",
        "mobile apps and desktop clients" => "mobileAppsAndDesktopClients",
        "exchange activesync" => "exchangeActiveSync",
        _ => "other",
    }
    .to_string()
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}
