//! The sign-in cases of the coverage view, read from `data/cases.toml` (or from text in the same
//! form that the caller passes).
//!
//! The reader accepts the small part of TOML the file uses: comments, `[[case]]` tables, and
//! `key = "text"` or `key = ["text", ...]` on one line. Anything else is an error that names the
//! line, so a file is never half read.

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
fn strip_comment(line: &str) -> &str {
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

fn parse_string(s: &str) -> Result<String, String> {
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

fn parse_value(s: &str) -> Result<Vec<String>, String> {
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
        .map(|key| {
            match table.values.iter().find(|(k, _, _)| k == key) {
                Some((_, values, _)) => values.iter().cloned().map(Some).collect(),
                None => vec![None],
            }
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
    }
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
            sign_in_risk: None,
            user_risk: None,
            device_attributes: None,
            join_type: None,
            browser: self.browser,
            location_kind_only: self.location.is_none(),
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
}
