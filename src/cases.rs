//! The sign-in cases of the coverage view, read from `data/cases.toml` (or from text in the same
//! form that the caller passes).
//!
//! The reader accepts the small part of TOML the file uses: comments, `[[case]]` tables, and
//! `key = "text"` or `key = ["text", ...]` on one line. Anything else is an error that names the
//! line, so a file is never half read.

use crate::coverage::NamedLocation;
use crate::policy::{Policy, PolicyState};
use crate::signin::{BrowserFamily, DeviceState, SignInCase};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// The default case file, compiled in.
pub const DEFAULT_CASES_TOML: &str = include_str!("../data/cases.toml");

/// The network a case signs in from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetworkKind {
    /// Through the compliant network, and not from a trusted location.
    CompliantNetwork,
    /// From a trusted named location, and not through the compliant network.
    TrustedNamedLocation,
    /// Neither trusted nor the compliant network.
    Other,
}

/// One case of the coverage view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseSpec {
    /// A readable key built from the values, for example `compliant/windows/browser/other/All`.
    pub id: String,
    pub device: DeviceState,
    pub platform: String,
    pub client: String,
    pub network: NetworkKind,
    pub application: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserFamily>,
    /// For a case from a country named location: the countries and regions it lists (the
    /// sign-in comes from one of them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<String>,
    /// True for a case from outside every named location the tenant has (built by
    /// [`tenant_cases`] from a complete named-locations read). It names no location and is not
    /// kind-only, so a policy that names a specific named location is decided for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outside_named_locations: bool,
    /// The user risk level of the case, when the tenant's policies name user risk levels (see
    /// [`split_risk`]). Unset: the case carries no user risk, and a risk condition is undecided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_risk: Option<String>,
    /// The sign-in risk level of the case, the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_risk: Option<String>,
}

/// An error in a case file, with its 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasesError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for CasesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cases line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for CasesError {}

const DEVICES: [&str; 3] = ["compliant", "managedNotCompliant", "unmanaged"];
const PLATFORMS: [&str; 6] = ["windows", "macOS", "linux", "iOS", "android", "unknown"];
const CLIENTS: [&str; 4] = [
    "browser",
    "mobileAppsAndDesktopClients",
    "exchangeActiveSync",
    "other",
];
const NETWORKS: [&str; 3] = ["compliantNetwork", "trustedNamedLocation", "other"];
const BROWSERS: [&str; 3] = ["microsoft", "listedOther", "unlisted"];
/// Keys in the order they vary when a table expands (the last varies fastest).
const KEYS: [&str; 7] = [
    "device",
    "platform",
    "client",
    "network",
    "application",
    "location",
    "browser",
];
const REQUIRED: [&str; 5] = ["device", "platform", "client", "network", "application"];

/// The cases of the default file.
pub fn default_cases() -> Vec<CaseSpec> {
    parse_cases(DEFAULT_CASES_TOML).expect("data/cases.toml is valid")
}

/// One `[[case]]` table: each key with its values, and the line of the header.
struct Table {
    line: usize,
    values: Vec<(String, Vec<String>, usize)>,
}

/// Reads case text in the form of `data/cases.toml`.
pub fn parse_cases(text: &str) -> Result<Vec<CaseSpec>, CasesError> {
    let mut tables: Vec<Table> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let err = |message: &str| CasesError {
            line,
            message: message.to_string(),
        };
        let content = strip_comment(raw).trim();
        if content.is_empty() {
            continue;
        }
        if content == "[[case]]" {
            tables.push(Table {
                line,
                values: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = content.split_once('=') else {
            return Err(err("expected [[case]] or key = value"));
        };
        let key = key.trim();
        if !KEYS.contains(&key) {
            return Err(err(&format!("unknown key {key:?}")));
        }
        let Some(table) = tables.last_mut() else {
            return Err(err("a key before the first [[case]]"));
        };
        if table.values.iter().any(|(k, _, _)| k == key) {
            return Err(err(&format!("key {key:?} given twice")));
        }
        let values = parse_value(value.trim()).map_err(|m| err(&m))?;
        table.values.push((key.to_string(), values, line));
    }
    let mut out = Vec::new();
    let mut ids = BTreeSet::new();
    for table in &tables {
        for case in expand(table)? {
            if !ids.insert(case.id.clone()) {
                return Err(CasesError {
                    line: table.line,
                    message: format!("case {} given twice", case.id),
                });
            }
            out.push(case);
        }
    }
    Ok(out)
}

/// The line without a `#` comment (a `#` inside a quoted value is kept).
pub(crate) fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

pub(crate) fn parse_string(s: &str) -> Result<String, String> {
    let inner = s
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .ok_or_else(|| format!("expected a quoted value, got {s}"))?;
    if inner.contains('"') || inner.contains('\\') {
        return Err("quotes and backslashes inside a value are not supported".into());
    }
    if inner.is_empty() {
        return Err("empty value".into());
    }
    Ok(inner.to_string())
}

pub(crate) fn parse_value(s: &str) -> Result<Vec<String>, String> {
    if let Some(inner) = s.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .ok_or("a list must close on the same line")?;
        let items: Vec<String> = inner
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(parse_string)
            .collect::<Result<_, _>>()?;
        if items.is_empty() {
            return Err("empty list".into());
        }
        Ok(items)
    } else {
        Ok(vec![parse_string(s)?])
    }
}

fn check(key: &str, value: &str, allowed: &[&str], line: usize) -> Result<(), CasesError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(CasesError {
            line,
            message: format!("{key} {value:?} is not one of {allowed:?}"),
        })
    }
}

fn expand(table: &Table) -> Result<Vec<CaseSpec>, CasesError> {
    for key in REQUIRED {
        if !table.values.iter().any(|(k, _, _)| k == key) {
            return Err(CasesError {
                line: table.line,
                message: format!("[[case]] without {key}"),
            });
        }
    }
    for (key, values, line) in &table.values {
        for v in values {
            match key.as_str() {
                "device" => check(key, v, &DEVICES, *line)?,
                "platform" => check(key, v, &PLATFORMS, *line)?,
                "client" => check(key, v, &CLIENTS, *line)?,
                "network" => check(key, v, &NETWORKS, *line)?,
                "browser" => check(key, v, &BROWSERS, *line)?,
                _ => {}
            }
        }
    }
    let lists: Vec<Vec<Option<String>>> = KEYS
        .iter()
        .map(|key| match table.values.iter().find(|(k, _, _)| k == key) {
            Some((_, values, _)) => values.iter().cloned().map(Some).collect(),
            None => vec![None],
        })
        .collect();
    let mut combos: Vec<Vec<Option<String>>> = vec![Vec::new()];
    for list in &lists {
        let mut next = Vec::new();
        for combo in &combos {
            for v in list {
                let mut c = combo.clone();
                c.push(v.clone());
                next.push(c);
            }
        }
        combos = next;
    }
    Ok(combos.into_iter().map(spec).collect())
}

fn spec(values: Vec<Option<String>>) -> CaseSpec {
    let get = |i: usize| values[i].clone().unwrap_or_default();
    let device = match get(0).as_str() {
        "compliant" => DeviceState::Compliant,
        "managedNotCompliant" => DeviceState::ManagedNotCompliant,
        _ => DeviceState::Unmanaged,
    };
    let network = match get(3).as_str() {
        "compliantNetwork" => NetworkKind::CompliantNetwork,
        "trustedNamedLocation" => NetworkKind::TrustedNamedLocation,
        _ => NetworkKind::Other,
    };
    let browser = values[6].as_deref().map(|b| match b {
        "microsoft" => BrowserFamily::Microsoft,
        "listedOther" => BrowserFamily::ListedOther,
        _ => BrowserFamily::Unlisted,
    });
    let mut id = format!("{}/{}/{}/{}/{}", get(0), get(1), get(2), get(3), get(4));
    if let Some(l) = &values[5] {
        id.push_str(&format!("/location={l}"));
    }
    if let Some(b) = &values[6] {
        id.push_str(&format!("/browser={b}"));
    }
    CaseSpec {
        id,
        device,
        platform: get(1),
        client: get(2),
        network,
        application: get(4),
        location: values[5].clone(),
        browser,
        countries: Vec::new(),
        outside_named_locations: false,
        user_risk: None,
        sign_in_risk: None,
    }
}

/// The tenant's case count passed the cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooManyCases {
    pub cases: usize,
    pub max: usize,
    pub named_locations: usize,
    /// Cases per named location (and for the outside set).
    pub per_location: usize,
    /// Excluded applications each all-application case is split by (see [`split_all_applications`]).
    pub excluded_apps: usize,
    /// User-risk and sign-in-risk classes every case is crossed with (see [`split_risk`]); 0 when not split.
    pub risk_classes: (usize, usize),
}

impl fmt::Display for TooManyCases {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the tenant gives {} sign-in cases ({} per named location for {} named locations, \
             the same for the set outside every named location, plus the compliant network \
             cases), more than the cap of {}",
            self.cases, self.per_location, self.named_locations, self.max
        )?;
        if self.excluded_apps > 0 {
            write!(
                f,
                "; each all-application case is split into {} (an application no policy names, \
                 plus {} excluded applications)",
                self.excluded_apps + 1,
                self.excluded_apps
            )?;
        }
        if self.risk_classes != (0, 0) {
            write!(
                f,
                "; each case is crossed with {} user-risk and {} sign-in-risk classes",
                self.risk_classes.0, self.risk_classes.1
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for TooManyCases {}

fn device_word(d: DeviceState) -> &'static str {
    match d {
        DeviceState::Compliant => "compliant",
        DeviceState::ManagedNotCompliant => "managedNotCompliant",
        DeviceState::Unmanaged => "unmanaged",
    }
}

fn network_word(n: NetworkKind) -> &'static str {
    match n {
        NetworkKind::CompliantNetwork => "compliantNetwork",
        NetworkKind::TrustedNamedLocation => "trustedNamedLocation",
        NetworkKind::Other => "other",
    }
}

fn browser_word(b: BrowserFamily) -> &'static str {
    match b {
        BrowserFamily::Microsoft => "microsoft",
        BrowserFamily::ListedOther => "listedOther",
        BrowserFamily::Unlisted => "unlisted",
    }
}

/// Whether two cases have the same device, platform, client, application and browser.
fn same_dimensions(a: &CaseSpec, b: &CaseSpec) -> bool {
    a.device == b.device
        && a.platform == b.platform
        && a.client == b.client
        && a.application == b.application
        && a.browser == b.browser
}

/// One case with the dimensions of `d`, from `place` (`location=<id>` or
/// `outsideNamedLocations`).
fn placed(d: &CaseSpec, network: NetworkKind, place: &str) -> CaseSpec {
    let mut id = format!(
        "{}/{}/{}/{}/{}/{place}",
        device_word(d.device),
        d.platform,
        d.client,
        network_word(network),
        d.application
    );
    if let Some(b) = d.browser {
        id.push_str("/browser=");
        id.push_str(browser_word(b));
    }
    CaseSpec {
        id,
        device: d.device,
        platform: d.platform.clone(),
        client: d.client.clone(),
        network,
        application: d.application.clone(),
        location: None,
        browser: d.browser,
        countries: Vec::new(),
        outside_named_locations: false,
        user_risk: d.user_risk.clone(),
        sign_in_risk: d.sign_in_risk.clone(),
    }
}

/// The cases for a tenant: one case set per named location (naming its id, and for a country
/// location its countries) and one set from outside every named location, each with the device,
/// platform, client, application and browser dimensions of `base`. Base cases through the
/// compliant network, and base cases that already name a location, are kept as written.
///
/// A case from a named location comes from that location and no other: it is trusted when the
/// location is marked trusted (only IP named locations carry the flag). When the
/// named-locations read is not complete, the outside set stays kind-only, because the sign-in
/// might come from a named location that was not read.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | namedLocation ipNamedLocation isTrusted countryNamedLocation displayName id conditional access named locations | a named location is an IP range list or a set of countries and regions; isTrusted is a flag on IP named locations
// doc: /microsoftdocs/entra-docs | network location condition any network or location all trusted networks and locations all compliant network locations selected networks | selected locations match when the user connects from one of them; All trusted networks and locations covers locations marked trusted
pub fn tenant_cases(
    base: &[CaseSpec],
    locations: &[NamedLocation],
    locations_complete: bool,
    max: usize,
) -> Result<Vec<CaseSpec>, TooManyCases> {
    let mut dims: Vec<&CaseSpec> = Vec::new();
    let mut kept: Vec<CaseSpec> = Vec::new();
    for c in base {
        if c.location.is_some() || c.network == NetworkKind::CompliantNetwork {
            kept.push(c.clone());
        } else if !dims.iter().any(|d| same_dimensions(d, c)) {
            dims.push(c);
        }
    }
    let mut sorted: Vec<&NamedLocation> = locations.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    sorted.dedup_by(|a, b| a.id == b.id);
    let total = dims.len() * (sorted.len() + 1) + kept.len();
    if total > max {
        return Err(TooManyCases {
            cases: total,
            max,
            named_locations: sorted.len(),
            per_location: dims.len(),
            excluded_apps: 0,
            risk_classes: (0, 0),
        });
    }
    let mut out = Vec::with_capacity(total);
    for loc in &sorted {
        let network = if loc.is_trusted == Some(true) {
            NetworkKind::TrustedNamedLocation
        } else {
            NetworkKind::Other
        };
        for d in &dims {
            let mut c = placed(d, network, &format!("location={}", loc.id));
            c.location = Some(loc.id.clone());
            if loc.is_country() {
                c.countries = loc.countries_and_regions.clone().unwrap_or_default();
            }
            out.push(c);
        }
    }
    for d in &dims {
        let mut c = placed(d, NetworkKind::Other, "outsideNamedLocations");
        c.outside_named_locations = locations_complete;
        out.push(c);
    }
    out.extend(kept);
    Ok(out)
}

/// The application of a case that stands for "an application no policy names": it is in no policy's
/// include or exclude list and in no suite, so a policy for all applications applies to it whatever
/// it excludes. Built by [`split_all_applications`]; never a real application id.
pub const OTHER_APPLICATION: &str = "anyOtherApplication";

/// Every application id or suite named in an evaluated policy's excludeApplications (enabled,
/// report-only, or of unknown state; disabled policies are not evaluated), sorted and distinct.
pub fn excluded_applications(policies: &[Policy]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for p in policies
        .iter()
        .filter(|p| p.state_kind() != PolicyState::Disabled)
    {
        if let Some(a) = &p.conditions.applications {
            out.extend(a.exclude_applications.iter().flatten().cloned());
        }
    }
    out.into_iter().collect()
}

/// Each case for "All" applications becomes one case for an application no policy names
/// ([`OTHER_APPLICATION`]) and one case per excluded application (from the tenant's own policies,
/// see [`excluded_applications`]; nothing invented). "All" asks "is every application covered?",
/// which a policy that excludes one application answers no for every sign-in; the split asks
/// what a sign-in to each kind of application meets. Other cases are kept as written. Refused
/// past `max`, naming the counts.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | conditionalAccessApplications properties includeApplications excludeApplications includeUserActions includeAuthenticationContextClassReferences applicationFilter | includeApplications applies unless the appId is explicitly excluded in excludeApplications
pub fn split_all_applications(
    cases: Vec<CaseSpec>,
    excluded: &[String],
    max: usize,
) -> Result<Vec<CaseSpec>, TooManyCases> {
    let all = cases.iter().filter(|c| c.application == "All").count();
    let total = cases.len() + all * excluded.len();
    if total > max {
        return Err(TooManyCases {
            cases: total,
            max,
            named_locations: 0,
            per_location: all,
            excluded_apps: excluded.len(),
            risk_classes: (0, 0),
        });
    }
    let mut out = Vec::with_capacity(total);
    for c in cases {
        if c.application != "All" {
            out.push(c);
            continue;
        }
        for app in std::iter::once(OTHER_APPLICATION).chain(excluded.iter().map(String::as_str)) {
            let mut s = c.clone();
            s.id = with_application(&c.id, app);
            s.application = app.to_string();
            out.push(s);
        }
    }
    Ok(out)
}

/// The case id with its application segment ("All") replaced, or `/app=<app>` appended when the
/// id names no "All" segment.
fn with_application(id: &str, app: &str) -> String {
    let mut parts: Vec<&str> = id.split('/').collect();
    match parts.iter().position(|p| *p == "All") {
        Some(i) => {
            parts[i] = app;
            parts.join("/")
        }
        None => format!("{id}/app={app}"),
    }
}

/// The risk levels a case can carry (Graph riskLevel; "hidden" and unknownFutureValue are never a case).
// doc: /microsoftgraph/microsoft-graph-docs-contrib | riskLevel values none low medium high hidden unknownFutureValue | riskLevel members: none, low, medium, high, hidden, unknownFutureValue
pub const RISK_LEVELS: [&str; 4] = ["none", "low", "medium", "high"];

/// One risk class: levels that every evaluated policy treats the same (each policy names all of
/// them or none of them), so one case stands for all of them without losing an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskClass {
    pub levels: Vec<String>,
}

impl RiskClass {
    /// The level the case carries: the first of the class (all give the same answer).
    pub fn level(&self) -> &str {
        &self.levels[0]
    }
    /// The class in an id: its levels joined by "+".
    pub fn key(&self) -> String {
        self.levels.join("+")
    }
}

/// Which risk dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskDimension {
    User,
    SignIn,
}

/// The risk classes of one dimension from the tenant's own policies (enabled, report-only or of
/// unknown state; disabled policies are not evaluated): levels grouped by the set of policies that
/// name them, so two levels in one class get the same answer from every policy; the levels no policy
/// names form one class too ("below every named level"). Empty when no policy names a level: the
/// dimension is not split.
pub fn risk_classes(policies: &[Policy], dim: RiskDimension) -> Vec<RiskClass> {
    let named: Vec<Vec<String>> = policies
        .iter()
        .filter(|p| p.state_kind() != PolicyState::Disabled)
        .map(|p| match dim {
            RiskDimension::User => p.conditions.user_risk_levels.clone(),
            RiskDimension::SignIn => p.conditions.sign_in_risk_levels.clone(),
        })
        .map(|l| {
            l.unwrap_or_default()
                .iter()
                .map(|x| x.to_lowercase())
                .collect()
        })
        .collect();
    if named.iter().all(|l| l.is_empty()) {
        return Vec::new();
    }
    let mut classes: Vec<(Vec<usize>, RiskClass)> = Vec::new();
    for level in RISK_LEVELS {
        let signature: Vec<usize> = (0..named.len())
            .filter(|&i| named[i].iter().any(|x| x == level))
            .collect();
        match classes.iter_mut().find(|(s, _)| *s == signature) {
            Some((_, c)) => c.levels.push(level.to_string()),
            None => classes.push((
                signature,
                RiskClass {
                    levels: vec![level.to_string()],
                },
            )),
        }
    }
    classes.into_iter().map(|(_, c)| c).collect()
}

/// Every case crossed with the user-risk classes and the sign-in-risk classes (each from
/// [`risk_classes`]; an empty list leaves that dimension unset). A risk condition then decides on
/// every case: each case is a what-if at one risk level the policies tell apart. Refused past `max`.
pub fn split_risk(
    cases: Vec<CaseSpec>,
    user: &[RiskClass],
    sign_in: &[RiskClass],
    max: usize,
) -> Result<Vec<CaseSpec>, TooManyCases> {
    let total = cases.len() * user.len().max(1) * sign_in.len().max(1);
    if total > max {
        return Err(TooManyCases {
            cases: total,
            max,
            named_locations: 0,
            per_location: cases.len(),
            excluded_apps: 0,
            risk_classes: (user.len(), sign_in.len()),
        });
    }
    let opt = |v: &[RiskClass]| -> Vec<Option<RiskClass>> {
        if v.is_empty() {
            vec![None]
        } else {
            v.iter().cloned().map(Some).collect()
        }
    };
    let mut out = Vec::with_capacity(total);
    for c in cases {
        for u in opt(user) {
            for s in opt(sign_in) {
                let mut x = c.clone();
                if let Some(u) = &u {
                    x.id.push_str(&format!("/userRisk={}", u.key()));
                    x.user_risk = Some(u.level().to_string());
                }
                if let Some(s) = &s {
                    x.id.push_str(&format!("/signInRisk={}", s.key()));
                    x.sign_in_risk = Some(s.level().to_string());
                }
                out.push(x);
            }
        }
    }
    Ok(out)
}

impl CaseSpec {
    /// The sign-in case the matcher evaluates. The network kind decides the trusted and
    /// compliant-network flags; without a location id the case is kind-only, so a policy that
    /// names a specific named location stays undecided for it.
    // doc: /microsoftdocs/entra-docs | network location condition any network or location all trusted networks and locations all compliant network locations selected networks | All trusted networks and locations covers locations marked trusted; All Compliant Network locations covers the compliant network; selected networks match when the user connects from one of them
    pub fn sign_in_case(&self) -> SignInCase {
        let (trusted, compliant) = match self.network {
            NetworkKind::CompliantNetwork => (false, true),
            NetworkKind::TrustedNamedLocation => (true, false),
            NetworkKind::Other => (false, false),
        };
        SignInCase {
            application: self.application.clone(),
            client_app_type: self.client.clone(),
            platform: self.platform.clone(),
            device_state: self.device,
            location: self.location.clone(),
            trusted_location: Some(trusted),
            compliant_network: Some(compliant),
            sign_in_risk: self.sign_in_risk.clone(),
            user_risk: self.user_risk.clone(),
            device_attributes: None,
            join_type: None,
            browser: self.browser,
            location_kind_only: self.location.is_none() && !self.outside_named_locations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_file_gives_39_cases() {
        let cases = default_cases();
        assert_eq!(cases.len(), 39);
        assert_eq!(cases[0].id, "compliant/windows/browser/other/All");
        assert!(cases.iter().all(|c| c.location.is_none()));
    }

    #[test]
    fn lists_expand_to_every_combination() {
        let cases = parse_cases(
            "[[case]]\ndevice = [\"compliant\", \"unmanaged\"] # two\nplatform = \"iOS\"\n\
             client = [\"browser\", \"other\"]\nnetwork = \"other\"\napplication = \"All\"\n",
        )
        .unwrap();
        let ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "compliant/iOS/browser/other/All",
                "compliant/iOS/other/other/All",
                "unmanaged/iOS/browser/other/All",
                "unmanaged/iOS/other/other/All",
            ]
        );
    }

    #[test]
    fn errors_name_the_line() {
        let base = "[[case]]\ndevice = \"compliant\"\nplatform = \"windows\"\nclient = \"browser\"\nnetwork = \"other\"\napplication = \"All\"\n";
        assert!(parse_cases(base).is_ok());
        let bad_value = base.replace("\"windows\"", "\"plan9\"");
        assert_eq!(parse_cases(&bad_value).unwrap_err().line, 3);
        let unknown_key = format!("{base}colour = \"red\"\n");
        assert_eq!(parse_cases(&unknown_key).unwrap_err().line, 7);
        let missing = base.replace("network = \"other\"\n", "");
        assert_eq!(parse_cases(&missing).unwrap_err().line, 1);
        let twice = format!("{base}{base}");
        assert!(parse_cases(&twice).is_err());
    }

    #[test]
    fn network_kind_sets_the_flags_and_a_location_id_decides() {
        let mut c = default_cases()
            .into_iter()
            .find(|c| c.network == NetworkKind::TrustedNamedLocation)
            .unwrap();
        let s = c.sign_in_case();
        assert_eq!(s.trusted_location, Some(true));
        assert_eq!(s.compliant_network, Some(false));
        assert!(s.location_kind_only);
        c.location = Some("00000000-0000-0000-0000-000000000070".into());
        assert!(!c.sign_in_case().location_kind_only);
    }

    fn location(id: &str, trusted: Option<bool>, countries: Option<&[&str]>) -> NamedLocation {
        NamedLocation {
            id: id.into(),
            display_name: format!("Location {id}"),
            is_trusted: trusted,
            odata_type: Some(
                if countries.is_some() {
                    "#microsoft.graph.countryNamedLocation"
                } else {
                    "#microsoft.graph.ipNamedLocation"
                }
                .into(),
            ),
            countries_and_regions: countries.map(|c| c.iter().map(|x| x.to_string()).collect()),
        }
    }

    #[test]
    fn tenant_cases_name_each_location_and_the_outside_set() {
        let ip = "00000000-0000-4000-8000-000000000a01";
        let country = "00000000-0000-4000-8000-000000000a02";
        let locs = [
            location(country, None, Some(&["ZZ"])),
            location(ip, Some(true), None),
        ];
        let cases = tenant_cases(&default_cases(), &locs, true, 10_000).unwrap();
        // 35 distinct device, platform and client combinations per place, three places, plus
        // the two compliant network cases kept as written.
        assert_eq!(cases.len(), 35 * 3 + 2);
        let at_ip: Vec<_> = cases
            .iter()
            .filter(|c| c.location.as_deref() == Some(ip))
            .collect();
        assert_eq!(at_ip.len(), 35);
        assert!(at_ip
            .iter()
            .all(|c| c.network == NetworkKind::TrustedNamedLocation));
        let at_country: Vec<_> = cases
            .iter()
            .filter(|c| c.location.as_deref() == Some(country))
            .collect();
        assert_eq!(at_country.len(), 35);
        assert!(at_country
            .iter()
            .all(|c| c.countries == ["ZZ"] && c.network == NetworkKind::Other));
        let outside: Vec<_> = cases.iter().filter(|c| c.outside_named_locations).collect();
        assert_eq!(outside.len(), 35);
        assert!(outside.iter().all(|c| {
            let s = c.sign_in_case();
            s.location.is_none() && !s.location_kind_only && s.trusted_location == Some(false)
        }));
        let mut ids = BTreeSet::new();
        assert!(cases.iter().all(|c| ids.insert(c.id.clone())));
    }

    #[test]
    fn tenant_cases_stay_kind_only_outside_when_locations_were_not_all_read() {
        let cases = tenant_cases(&default_cases(), &[], false, 10_000).unwrap();
        assert_eq!(cases.len(), 37);
        assert!(cases.iter().all(|c| c.sign_in_case().location_kind_only));
    }

    #[test]
    fn all_application_cases_split_into_any_other_app_and_each_excluded_app() {
        let x = "00000000-0000-4000-8000-0000000000e1".to_string();
        let base = tenant_cases(&default_cases(), &[], true, 10_000).unwrap();
        let all = base.iter().filter(|c| c.application == "All").count();
        assert!(all > 0);
        let split =
            split_all_applications(base.clone(), &[x.clone(), "Office365".into()], 10_000).unwrap();
        assert_eq!(split.len(), base.len() + all * 2);
        assert!(split.iter().all(|c| c.application != "All"));
        assert_eq!(
            split
                .iter()
                .filter(|c| c.application == OTHER_APPLICATION)
                .count(),
            all
        );
        assert_eq!(split.iter().filter(|c| c.application == x).count(), all);
        let ids: BTreeSet<_> = split.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids.len(), split.len(), "ids stay distinct");
        // No exclusion anywhere: one "any other application" case per All case, nothing added.
        assert_eq!(
            split_all_applications(base.clone(), &[], 10_000)
                .unwrap()
                .len(),
            base.len()
        );
        // The cap counts the split.
        let err = split_all_applications(base.clone(), &[x], base.len() + all - 1).unwrap_err();
        assert_eq!((err.cases, err.excluded_apps), (base.len() + all, 1));
        assert!(err.to_string().contains("split into 2"));
    }

    #[test]
    fn excluded_applications_come_from_evaluated_policies_only() {
        let p = |state: &str, ex: &[&str]| -> Policy {
            serde_json::from_value(serde_json::json!({"id": "p", "state": state,
                "conditions": {"applications": {"includeApplications": ["All"], "excludeApplications": ex}}}))
            .unwrap()
        };
        let got = excluded_applications(&[
            p("enabled", &["b", "a"]),
            p("enabledForReportingButNotEnforced", &["c", "a"]),
            p("disabled", &["z"]),
        ]);
        assert_eq!(got, vec!["a", "b", "c"]);
    }

    fn risk_policy(user: &[&str], sign_in: &[&str], state: &str) -> Policy {
        serde_json::from_value(serde_json::json!({"id": "p", "state": state,
            "conditions": {"userRiskLevels": user, "signInRiskLevels": sign_in}}))
        .unwrap()
    }

    fn keys(c: &[RiskClass]) -> Vec<String> {
        c.iter().map(RiskClass::key).collect()
    }

    // Risk-split design R1: classes group levels by the set of policies that name them (lossless),
    // plus the levels no policy names.
    #[test]
    fn risk_classes_group_levels_by_which_policies_name_them() {
        let two = [
            risk_policy(&["high"], &[], "enabled"),
            risk_policy(&["medium", "high"], &[], "enabled"),
        ];
        assert_eq!(
            keys(&risk_classes(&two, RiskDimension::User)),
            ["none+low", "medium", "high"]
        );
        let one = [risk_policy(&["low", "medium", "high"], &[], "enabled")];
        assert_eq!(
            keys(&risk_classes(&one, RiskDimension::User)),
            ["none", "low+medium+high"]
        );
        let all = [risk_policy(
            &["none", "low", "medium", "HIGH"],
            &[],
            "enabled",
        )];
        assert_eq!(
            keys(&risk_classes(&all, RiskDimension::User)),
            ["none+low+medium+high"]
        );
        // Sign-in risk is its own dimension; a disabled policy is not evaluated; no level named: no split.
        let mixed = [
            risk_policy(&["high"], &["medium"], "enabled"),
            risk_policy(&["low"], &["low"], "disabled"),
        ];
        assert_eq!(
            keys(&risk_classes(&mixed, RiskDimension::SignIn)),
            ["none+low+high", "medium"]
        );
        assert!(risk_classes(&[risk_policy(&[], &[], "enabled")], RiskDimension::User).is_empty());
    }

    #[test]
    fn split_risk_crosses_every_case_with_both_dimensions_and_counts_the_cap() {
        let base = tenant_cases(&default_cases(), &[], true, 10_000).unwrap();
        let p = [risk_policy(&["high"], &["high"], "enabled")];
        let (u, s) = (
            risk_classes(&p, RiskDimension::User),
            risk_classes(&p, RiskDimension::SignIn),
        );
        let split = split_risk(base.clone(), &u, &s, 10_000).unwrap();
        assert_eq!(split.len(), base.len() * 4);
        let ids: BTreeSet<_> = split.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids.len(), split.len());
        assert!(split
            .iter()
            .all(|c| c.user_risk.is_some() && c.sign_in_risk.is_some()));
        let high = split
            .iter()
            .find(|c| c.id.ends_with("/userRisk=high/signInRisk=none+low+medium"))
            .unwrap();
        assert_eq!(high.sign_in_case().user_risk.as_deref(), Some("high"));
        // No dimension named: unchanged.
        assert_eq!(split_risk(base.clone(), &[], &[], 10_000).unwrap(), base);
        let err = split_risk(base.clone(), &u, &s, base.len() * 4 - 1).unwrap_err();
        assert_eq!((err.cases, err.risk_classes), (base.len() * 4, (2, 2)));
        assert!(err
            .to_string()
            .contains("2 user-risk and 2 sign-in-risk classes"));
    }

    #[test]
    fn tenant_cases_refuse_past_the_cap() {
        let locs = [location("00000000-0000-4000-8000-000000000a01", None, None)];
        let err = tenant_cases(&default_cases(), &locs, true, 71).unwrap_err();
        assert_eq!(err.cases, 72);
        assert_eq!(err.max, 71);
        assert!(err.to_string().contains("more than the cap of 71"));
        assert!(tenant_cases(&default_cases(), &locs, true, 72).is_ok());
    }
}
