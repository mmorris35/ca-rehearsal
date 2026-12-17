//! The command line.

use crate::auth;
use crate::clouds;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

pub const USAGE: &str = "\
ca-rehearsal: read-only Conditional Access rehearsal and coverage report

Usage:
  ca-rehearsal coverage --out <folder> [--tenant <tenant>] [--cloud <cloud>] [--device-code]
                        [--client-id <id>] [--exceptions <file>] [--force]
  ca-rehearsal replay <snapshot-folder> --out <folder> [--exceptions <file>] [--force]
                      [--max-page-bytes <n>]
  ca-rehearsal --help

coverage   signs you in with your own account (a browser on this computer, or --device-code),
           reads the tenant and its recent sign-ins from Microsoft Graph with read-only
           delegated permissions, and writes the reports to <folder>: the rehearsal view
           (what each report-only policy would have blocked, grouped by cause, and whether it
           is ready to enforce) and the coverage view. No app registration is needed.
replay     re-runs the analysis from the snapshot.json in <snapshot-folder>, with no network.

--tenant       your tenant id or domain name (default: organizations).
--cloud        worldwide (default), usGovernmentL4, usGovernmentL5 or china (data/clouds.json).
--device-code  sign in with the device code flow instead of a browser on this computer.
--browser      no effect: the browser is the default (kept for older scripts).
--client-id    sign in with your own public client app registration instead of Microsoft's
               Microsoft Graph Command Line Tools (for organizations that block it).
--exceptions   a file of object ids you mark as intended exceptions, one per line (# comments).
--force        write into an existing folder that is not empty.
--max-page-bytes  (replay) the largest HTML page, instead of maxPageBytes in data/cli_limits.json;
               a bigger report is split into report.html and details/class-*.html pages.
--expand-outcomes  write outcomes.csv and traces.json one row per account, as before schema 4
               (by default, accounts with identical rows share one class: account-classes.csv).

The output folder holds every user's sign-in name and group memberships: treat it as sensitive
directory data.";

/// The usage text with the permissions the tool asks for (from `data/sign_in.json`).
pub fn usage() -> String {
    let mut s = String::from(USAGE);
    s.push_str("\n\nPermissions asked for (delegated, read-only):");
    for p in auth::permissions() {
        s.push_str(&format!("\n  {}: {}", p.permission, p.why));
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveArgs {
    pub out: PathBuf,
    /// `None`: Microsoft's default client.
    pub client_id: Option<String>,
    pub tenant: String,
    pub cloud: String,
    /// Sign in with the device code flow (only with `--device-code`).
    pub device_code: bool,
    pub exceptions: Option<PathBuf>,
    pub force: bool,
    /// Write outcomes.csv and traces.json one row per account (schema 3's shape) instead of per class.
    pub expand_outcomes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayArgs {
    pub snapshot: PathBuf,
    pub out: PathBuf,
    pub exceptions: Option<PathBuf>,
    pub force: bool,
    /// Overrides maxPageBytes of data/cli_limits.json for this replay.
    pub max_page_bytes: Option<usize>,
    /// Write outcomes.csv and traces.json one row per account (schema 3's shape) instead of per class.
    pub expand_outcomes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Live(LiveArgs),
    Replay(ReplayArgs),
}

struct Parsed {
    values: BTreeMap<String, String>,
    flags: BTreeSet<String>,
    positional: Vec<String>,
}

fn options(args: &[String], with_value: &[&str], flags: &[&str]) -> Result<Parsed, String> {
    let mut p = Parsed {
        values: BTreeMap::new(),
        flags: BTreeSet::new(),
        positional: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !a.starts_with("--") {
            p.positional.push(a.clone());
            continue;
        }
        let name = a.as_str();
        if flags.contains(&name) {
            if !p.flags.insert(name.to_string()) {
                return Err(format!("{name} given twice"));
            }
        } else if with_value.contains(&name) {
            let value = it
                .next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| format!("{name} needs a value"))?;
            if p.values.insert(name.to_string(), value.clone()).is_some() {
                return Err(format!("{name} given twice"));
            }
        } else {
            return Err(format!("unknown option {name}"));
        }
    }
    Ok(p)
}

/// A GUID: 36 characters, hex digits and four dashes in their places.
pub fn is_guid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// A tenant id or domain name, or `organizations`. `common` and `consumers` are refused: the
/// reads need a work or school account, and the device code flow is not supported there.
// doc: /websites/learn_microsoft_en-us_entra_identity-platform | OAuth 2.0 device authorization grant flow devicecode endpoint request parameters client_id scope response user_code device_code verification_uri interval message | tenant can be /common, /consumers, /organizations, or the directory tenant in GUID or friendly name format; the device code sample notes the flow is not supported under /common or /consumers
fn check_tenant(t: &str) -> Result<(), String> {
    if t.eq_ignore_ascii_case("common") || t.eq_ignore_ascii_case("consumers") {
        return Err(format!(
            "--tenant {t} is not accepted: use your tenant id, a domain name, or organizations"
        ));
    }
    let ok = !t.is_empty()
        && t.len() <= 253
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if ok {
        Ok(())
    } else {
        Err("--tenant must be a tenant id or a domain name".into())
    }
}

fn live(args: &[String]) -> Result<Command, String> {
    let mut p = options(
        args,
        &[
            "--out",
            "--client-id",
            "--tenant",
            "--cloud",
            "--exceptions",
        ],
        &["--browser", "--device-code", "--force", "--expand-outcomes"],
    )?;
    if let Some(extra) = p.positional.first() {
        return Err(format!("unexpected argument {extra}"));
    }
    let out = p.values.remove("--out").ok_or("--out is required")?;
    let client_id = p.values.remove("--client-id");
    if client_id.as_deref().is_some_and(|id| !is_guid(id)) {
        return Err("--client-id must be an application (client) id (a GUID)".into());
    }
    let tenant = p
        .values
        .remove("--tenant")
        .unwrap_or_else(|| "organizations".into());
    check_tenant(&tenant)?;
    let cloud = p
        .values
        .remove("--cloud")
        .unwrap_or_else(clouds::default_name);
    if clouds::find(&cloud).is_none() {
        let names: Vec<String> = clouds::all().into_iter().map(|c| c.name).collect();
        return Err(format!(
            "unknown cloud {cloud}; data/clouds.json lists {}",
            names.join(", ")
        ));
    }
    Ok(Command::Live(LiveArgs {
        out: PathBuf::from(out),
        client_id,
        tenant,
        cloud,
        // `--browser` is accepted and has no effect: the browser is the default.
        device_code: p.flags.contains("--device-code"),
        exceptions: p.values.remove("--exceptions").map(PathBuf::from),
        force: p.flags.contains("--force"),
        expand_outcomes: p.flags.contains("--expand-outcomes"),
    }))
}

fn replay(args: &[String]) -> Result<Command, String> {
    let mut p = options(
        args,
        &["--out", "--exceptions", "--max-page-bytes"],
        &["--force", "--expand-outcomes"],
    )?;
    let [snapshot] = p.positional.as_slice() else {
        return Err("replay takes one snapshot folder".into());
    };
    let snapshot = PathBuf::from(snapshot);
    let out = p.values.remove("--out").ok_or("--out is required")?;
    let max_page_bytes = match p.values.remove("--max-page-bytes") {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                return Err(format!(
                    "--max-page-bytes must be a positive number of bytes, not {v:?}"
                ))
            }
        },
    };
    Ok(Command::Replay(ReplayArgs {
        snapshot,
        out: PathBuf::from(out),
        exceptions: p.values.remove("--exceptions").map(PathBuf::from),
        force: p.flags.contains("--force"),
        max_page_bytes,
        expand_outcomes: p.flags.contains("--expand-outcomes"),
    }))
}

/// Parses the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help);
    };
    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "coverage" => live(&args[1..]),
        "replay" => replay(&args[1..]),
        other => Err(format!("unknown command {other}")),
    }
}
