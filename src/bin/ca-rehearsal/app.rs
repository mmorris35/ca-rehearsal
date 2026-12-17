//! The two commands: `coverage` (sign in, read, analyse, write) and `replay` (read a snapshot,
//! analyse, write). Everything the commands touch comes in through [`Deps`], so the tests run
//! them with recorded responses, a recorded clock and captured output.

use crate::args::{self, Command, LiveArgs, ReplayArgs};
use crate::auth::{self, SignInError};
use crate::build;
use crate::clouds;
use crate::graph::{self, RawSnapshot, ReadStop, TokenGraph, Unauthorized, FORMAT, FORMAT_VERSION};
use crate::http::{Clock, Transport};
use crate::limits::Limits;
use crate::output::{self, OutputError};
use ca_rehearsal::classes::account_classes;
use ca_rehearsal::coverage::{CoverageReport, ReadStatus};
use ca_rehearsal::pages::{report_pages, section_sizes, DETAILS_DIR};
use ca_rehearsal::report::{
    account_classes_csv, classed_outcomes_csv, classed_traces_json, groups_csv, matrix_csv,
    outcomes_csv, rehearsal_json, traces_json,
};
use ca_rehearsal::{
    coverage, default_cases, default_causes, excluded_applications, rehearsal, risk_classes,
    split_all_applications, split_risk, tenant_cases, EvaluateOptions, FieldTable, RehearsalError,
    RehearsalReport, RiskDimension, Settings, TooManyCases,
};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

/// What a run uses from the outside world.
pub struct Deps<'a> {
    pub transport: &'a mut dyn Transport,
    pub clock: &'a mut dyn Clock,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
    pub limits: Limits,
}

/// Why a run stopped. Holds statuses and codes; never a token, never a server message.
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Output(OutputError),
    Exceptions(String),
    SignIn(SignInError),
    Unauthorized(Unauthorized),
    /// The policies read is not complete: every pair depends on it, so there is no report.
    PoliciesNotRead(ReadStatus),
    TooManyCases(TooManyCases),
    Snapshot(String),
    /// The sign-ins carry a hidden result: the rehearsal view refuses them by name.
    Rehearsal(RehearsalError),
    /// The report could not be paged (a summary over the cap, or one case over it).
    Pages(String),
    /// The account classes could not be built (an account id equals the class token).
    Classes(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(m) => write!(f, "{m}\n\n{}", args::usage()),
            CliError::Output(e) => write!(f, "{e}"),
            CliError::Exceptions(m) => write!(f, "exceptions file: {m}"),
            CliError::SignIn(e) => write!(f, "sign-in: {e}"),
            CliError::Unauthorized(Unauthorized { code }) => {
                write!(f, "Graph refused the token: HTTP 401")?;
                if let Some(c) = code {
                    write!(f, " ({c})")?;
                }
                f.write_str(". Nothing was written; sign in again.")
            }
            CliError::PoliciesNotRead(s) => write!(
                f,
                "the Conditional Access policies read is {}: every result depends on it, so no \
                 report was built (snapshot.json was written)",
                status_word(*s)
            ),
            CliError::TooManyCases(e) => write!(
                f,
                "{e}. Raise maxCases in data/cli_limits.json and rebuild, or trim data/cases.toml \
                 (snapshot.json was written; replay it after the change)"
            ),
            CliError::Snapshot(m) => write!(f, "snapshot: {m}"),
            CliError::Rehearsal(e) => write!(f, "rehearsal: {e}"),
            CliError::Classes(m) => write!(f, "account classes: {m}"),
            CliError::Pages(m) => write!(f, "report pages: {m}"),
        }
    }
}

impl CliError {
    fn exit_code(&self) -> i32 {
        match self {
            CliError::Usage(_) => 2,
            CliError::PoliciesNotRead(_) => 3,
            _ => 1,
        }
    }
}

impl From<OutputError> for CliError {
    fn from(e: OutputError) -> Self {
        CliError::Output(e)
    }
}

fn status_word(s: ReadStatus) -> &'static str {
    match s {
        ReadStatus::Complete => "complete",
        ReadStatus::Partial => "partial",
        ReadStatus::Unavailable => "unavailable",
    }
}

/// Runs the command line (the arguments after the program name) and gives the exit code.
pub fn run(argv: &[String], deps: &mut Deps) -> i32 {
    let result = match args::parse(argv) {
        Err(m) => Err(CliError::Usage(m)),
        Ok(Command::Help) => {
            let _ = writeln!(deps.out, "{}", args::usage());
            Ok(())
        }
        Ok(Command::Live(a)) => live(&a, deps),
        Ok(Command::Replay(a)) => replay(&a, deps),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(deps.err, "error: {e}");
            e.exit_code()
        }
    }
}

/// The exception list: one object id per line; `#` starts a comment.
pub fn parse_exceptions(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if !args::is_guid(line) {
            return Err(format!("line {}: expected an object id (a GUID)", i + 1));
        }
        out.push(line.to_ascii_lowercase());
    }
    Ok(out)
}

fn exceptions(path: Option<&Path>) -> Result<Vec<String>, CliError> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::Exceptions(format!("{}: {e}", path.display())))?;
    parse_exceptions(&text).map_err(CliError::Exceptions)
}

fn live(a: &LiveArgs, deps: &mut Deps) -> Result<(), CliError> {
    let cloud = clouds::find(&a.cloud)
        .ok_or_else(|| CliError::Usage(format!("unknown cloud {}", a.cloud)))?;
    let exceptions = exceptions(a.exceptions.as_deref())?;
    // Refuse the folder before anyone signs in.
    output::prepare(&a.out, a.force)?;
    let client = auth::Client::resolve(a.client_id.as_deref());
    // The browser is the default; the device code flow only with --device-code.
    let token = if a.device_code {
        auth::device_code(
            &mut *deps.transport,
            &mut *deps.clock,
            &mut *deps.out,
            &cloud,
            &a.tenant,
            &client,
        )
    } else {
        auth::browser(
            &mut *deps.transport,
            &mut *deps.clock,
            &mut *deps.out,
            &cloud,
            &a.tenant,
            &client,
            deps.limits.browser_sign_in_wait_seconds,
        )
    }
    .map_err(CliError::SignIn)?;
    let raw = {
        let mut api = TokenGraph {
            transport: &mut *deps.transport,
            token: &token,
            cloud: &cloud,
        };
        graph::collect(
            &mut api,
            &mut *deps.clock,
            &cloud,
            &deps.limits,
            Settings::from_data().window_days,
        )
        .map_err(CliError::Unauthorized)?
    };
    write_outputs(&raw, &exceptions, &a.out, a.expand_outcomes, a.force, deps)
}

fn replay(a: &ReplayArgs, deps: &mut Deps) -> Result<(), CliError> {
    let exceptions = exceptions(a.exceptions.as_deref())?;
    let path = a.snapshot.join("snapshot.json");
    let text = fs::read_to_string(&path)
        .map_err(|e| CliError::Snapshot(format!("{}: {e}", path.display())))?;
    let raw: RawSnapshot = serde_json::from_str(&text)
        .map_err(|e| CliError::Snapshot(format!("{}: {e}", path.display())))?;
    if raw.format != FORMAT || raw.format_version != FORMAT_VERSION {
        return Err(CliError::Snapshot(format!(
            "{}: not a {FORMAT} file of version {FORMAT_VERSION}",
            path.display()
        )));
    }
    output::prepare(&a.out, a.force)?;
    if let Some(n) = a.max_page_bytes {
        deps.limits.max_page_bytes = n;
    }
    write_outputs(&raw, &exceptions, &a.out, a.expand_outcomes, a.force, deps)
}

/// The snapshot file: every raw read with its status.
pub fn snapshot_json(raw: &RawSnapshot) -> String {
    let mut s = serde_json::to_string_pretty(raw).unwrap_or_default();
    s.push('\n');
    s
}

/// Both views from the raw reads.
#[derive(Debug)]
pub struct Analysis {
    pub coverage: CoverageReport,
    pub rehearsal: RehearsalReport,
}

/// The reports from the raw reads: the snapshot, the cases from the tenant's named locations
/// (capped by `maxCases`), the coverage view, and the rehearsal view from the sign-ins read
/// (a missing or incomplete sign-ins read gives "not decided", never an error).
pub fn analyse(
    raw: &RawSnapshot,
    exceptions: &[String],
    limits: &Limits,
) -> Result<Analysis, CliError> {
    let built = build::build(raw, exceptions);
    if built.policies_read != ReadStatus::Complete {
        return Err(CliError::PoliciesNotRead(built.policies_read));
    }
    let (sign_ins, sign_ins_read) = build::sign_ins(&raw.reads);
    let rehearsal = rehearsal(
        &sign_ins,
        sign_ins_read,
        &built.snapshot.policies,
        &default_causes(),
        &FieldTable::from_data(),
        Settings::from_data().minimum_days,
        &built.catalog,
    )
    .map_err(CliError::Rehearsal)?;
    let cases = tenant_cases(
        &default_cases(),
        &built.snapshot.named_locations,
        built.named_locations_read == ReadStatus::Complete,
        limits.max_cases,
    )
    .and_then(|cases| {
        split_all_applications(
            cases,
            &excluded_applications(&built.snapshot.policies),
            limits.max_cases,
        )
    })
    .and_then(|cases| {
        split_risk(
            cases,
            &risk_classes(&built.snapshot.policies, RiskDimension::User),
            &risk_classes(&built.snapshot.policies, RiskDimension::SignIn),
            limits.max_cases,
        )
    })
    .map_err(CliError::TooManyCases)?;
    Ok(Analysis {
        coverage: coverage(
            &built.snapshot,
            &cases,
            &built.catalog,
            &EvaluateOptions::new(),
        ),
        rehearsal,
    })
}

/// The one-line summary: users, policies, cases, not-evaluated cells and the at-rest bins.
pub fn summary(report: &CoverageReport) -> String {
    let h = &report.header;
    let b = &report.bins.at_rest;
    let mut s = String::new();
    if h.matrix_not_evaluated {
        s.push_str("matrix not evaluated (users read unavailable); ");
    }
    s.push_str(&format!(
        "users {} ({} enabled), policies {} ({} counted), cases {}, not-evaluated cells {}; \
         at rest: blocked {}, MFA plus device {}, MFA only {}, device only {}, nothing required \
         {}, not evaluated {}, partly can't tell {}, cannot be met {}; activated rows {}",
        h.users,
        h.enabled_users,
        h.policies,
        h.counted_policies,
        h.cases,
        h.not_evaluated_cells,
        b.blocked,
        b.mfa_plus_device,
        b.mfa_only,
        b.device_only,
        b.nothing_required,
        b.not_evaluated,
        b.partly_cant_tell,
        b.cannot_be_met,
        h.activated_rows,
    ));
    s
}

/// One line per read that is not complete.
fn read_lines(raw: &RawSnapshot) -> Vec<String> {
    raw.reads
        .iter()
        .filter(|r| r.status != ReadStatus::Complete)
        .map(|r| {
            let why = r.stop.as_ref().map(|s| s.text()).unwrap_or_default();
            let mut line = format!("read {}: {} ({why})", r.key, status_word(r.status));
            // A 403: name the permission the read needs (the signed-in user's role may also
            // not allow it).
            if let (Some(ReadStop::HttpStatus { status: 403, .. }), Some(p)) =
                (&r.stop, auth::permission_for(&r.key))
            {
                line.push_str(&format!("; the read needs {p} and a role that allows it"));
            }
            line
        })
        .collect()
}

fn write_outputs(
    raw: &RawSnapshot,
    exceptions: &[String],
    dir: &Path,
    expand_outcomes: bool,
    force: bool,
    deps: &mut Deps,
) -> Result<(), CliError> {
    output::write(dir, "snapshot.json", &snapshot_json(raw))?;
    for line in read_lines(raw) {
        let _ = writeln!(deps.err, "{line}");
    }
    let Analysis {
        coverage: report,
        rehearsal,
    } = analyse(raw, exceptions, &deps.limits)?;
    // Report paging design v4, C1: by default accounts with identical rows share one class (stored
    // once, with account-classes.csv naming the members); --expand-outcomes writes one row per account.
    let classed = account_classes(&report).map_err(|e| CliError::Classes(e.to_string()))?;
    let (outcomes, traces) = if expand_outcomes {
        (outcomes_csv(&report), traces_json(&report))
    } else {
        output::write(
            dir,
            "account-classes.csv",
            &account_classes_csv(&report, &classed),
        )?;
        (
            classed_outcomes_csv(&classed),
            classed_traces_json(&classed),
        )
    };
    for (name, text) in [
        ("matrix.csv", matrix_csv(&report)),
        ("outcomes.csv", outcomes),
        ("traces.json", traces),
        ("groups.csv", groups_csv(&rehearsal)),
        ("report.json", rehearsal_json(&rehearsal)),
    ] {
        output::write(dir, name, &text)?;
    }
    // Report paging design v4, C2: one report.html under maxPageBytes; else a summary and one page
    // per account class in details/ (an earlier run's class pages are removed first).
    let paged = report_pages(&report, Some(&rehearsal), deps.limits.max_page_bytes)
        .map_err(|e| CliError::Pages(e.to_string()))?;
    // details/ is prepared (and refused) before report.html is written, so a refused folder never
    // leaves a summary whose links point at pages that were not written (review note N6).
    if !paged.pages.is_empty() || dir.join(DETAILS_DIR).exists() {
        output::prepare_details(dir, DETAILS_DIR, force)?;
    }
    output::write(dir, "report.html", &paged.report_html)?;
    for p in &paged.pages {
        output::write(dir, &p.path, &p.html)?;
    }
    let _ = writeln!(deps.out, "{}", dir.display());
    // The headline is printed every time, with its counts.
    let _ = writeln!(deps.out, "{}", rehearsal.readiness.headline());
    let _ = writeln!(deps.out, "{}", summary(&report));
    // The page sizes, and the summary's bytes per section (review note N2).
    let _ = writeln!(
        deps.out,
        "page cap {} bytes ({}); report.html {} bytes; {} class pages{}",
        deps.limits.max_page_bytes,
        if deps.limits.max_page_bytes != Limits::from_data().max_page_bytes {
            "--max-page-bytes"
        } else {
            "maxPageBytes, data/cli_limits.json"
        },
        paged.report_html.len(),
        paged.pages.len(),
        paged
            .pages
            .iter()
            .map(|p| p.html.len())
            .max()
            .map(|m| format!(", the largest {m} bytes"))
            .unwrap_or_default()
    );
    for (id, bytes) in section_sizes(&paged.report_html) {
        let _ = writeln!(deps.out, "  report.html section {id}: {bytes} bytes");
    }
    for p in &paged.pages {
        let _ = writeln!(deps.out, "  {} {} bytes", p.path, p.html.len());
    }
    Ok(())
}
