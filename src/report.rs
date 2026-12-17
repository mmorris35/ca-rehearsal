//! Report builders for the coverage and rehearsal views. They return strings; a later command-line phase writes
//! the files. The CSV files hold the complete data; the HTML report only filters it.
//!
//! Every CSV cell gets the formula guard (a cell that starts with `=`, `+`, `-`, `@`, a tab or a
//! carriage return is prefixed with a single quote). The HTML report escapes every tenant string,
//! the JSON it embeds in non-executable `<script type="application/json">` elements escapes `<`,
//! `>`, `&` and the two line separators, and a Content-Security-Policy pins its one inline script
//! and one inline style by hash. The script only filters, sorts and expands what this library
//! computed.

use crate::coverage::{
    Activation, Bins, Cell, CellState, CoverageReport, Missing, PairOutcome, PolicyEntry,
    ScopePath, Trace, TraceEntry, TraceResult, UserEntry,
};
use crate::overview::{self, Board, Overview, Swatch};
use crate::rehearsal::{CauseMatch, Explanation, Group, RehearsalReport};
use crate::signin::{Alternative, CanBeMet};
use crate::SCHEMA_VERSION;
use serde_json::json;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------------------------
// Text forms.

/// The path text, for example `group Finance readers (nested)`.
pub fn path_text(path: &ScopePath) -> String {
    match path {
        ScopePath::AllUsers => "all users".into(),
        ScopePath::User => "user".into(),
        ScopePath::Group { name, nested, .. } => {
            let how = match nested {
                Some(false) => "direct",
                Some(true) => "nested",
                None => "direct or nested: partial read",
            };
            format!("group {name} ({how})")
        }
        ScopePath::Role { name, .. } => format!("role {name} (active)"),
        ScopePath::GuestType { guest_type } => format!("guest type {guest_type}"),
    }
}

/// The read (or member) a "not evaluated" names.
pub fn missing_text(m: &Missing) -> String {
    match m {
        Missing::Users => "users".into(),
        Missing::GroupMembers { group_name, .. } => format!("members of group {group_name}"),
        Missing::ActiveRoles => "active roles".into(),
        Missing::EligibleRoles => "eligible roles".into(),
        Missing::RoleThroughGroup { role_name, .. } => {
            format!("role {role_name} through a group (not confirmed to count as active)")
        }
        Missing::Member { member } => format!("member {member}"),
    }
}

/// The state label and the path text of a cell state.
pub fn state_parts(state: &CellState) -> (String, String) {
    match state {
        CellState::InScope { via } => ("in scope".into(), path_text(via)),
        CellState::Excluded {
            via,
            listed_exception,
            ..
        } => {
            let label = if *listed_exception {
                "excluded (listed exception)"
            } else {
                "excluded"
            };
            (label.into(), path_text(via))
        }
        CellState::NotInScope => ("not in scope".into(), String::new()),
        CellState::InScopeWhenActivated { role_name, .. } => (
            "in scope only when activated".into(),
            format!("role {role_name}"),
        ),
        CellState::NotEvaluated { because } => ("not evaluated".into(), missing_text(because)),
    }
}

/// The full text of a cell state, for example `excluded via user (listed exception)`.
pub fn describe(state: &CellState) -> String {
    match state {
        CellState::InScope { via } => format!("in scope via {}", path_text(via)),
        CellState::Excluded {
            via,
            listed_exception,
            ..
        } => {
            let mut s = format!("excluded via {}", path_text(via));
            if *listed_exception {
                s.push_str(" (listed exception)");
            }
            s
        }
        CellState::NotInScope => "not in scope".into(),
        CellState::InScopeWhenActivated { role_name, .. } => {
            format!("in scope only when role {role_name} is activated")
        }
        CellState::NotEvaluated { because } => format!("not evaluated: {}", missing_text(because)),
    }
}

fn activation_text(a: &Activation) -> String {
    match a {
        Activation::NoEligibleRole => "no eligible-only role".into(),
        Activation::Computed { state } => describe(state),
        Activation::NotComputed => crate::coverage::ELIGIBLE_NOT_READ.into(),
    }
}

/// The outcome label.
pub fn outcome_text(o: &PairOutcome) -> &'static str {
    match o {
        PairOutcome::Blocked => "blocked",
        PairOutcome::MfaPlusDevice => "MFA plus device",
        PairOutcome::MfaOnly => "MFA only",
        PairOutcome::DeviceOnly => "device only",
        PairOutcome::NothingRequired => "nothing required",
        PairOutcome::NotEvaluated { .. } | PairOutcome::NotEvaluatedRead { .. } => "not evaluated",
        PairOutcome::Partly { .. } => "partly can't tell",
    }
}

/// A partly decided outcome in words: the decided part, then each policy that may also apply.
pub fn partly_text(o: &PairOutcome) -> String {
    let PairOutcome::Partly { decided, also_if } = o else {
        return String::new();
    };
    let mut s = format!("partly can't tell: {}", outcome_text(decided));
    for a in also_if {
        s.push_str(&format!(
            "; also {} if policy {} applies (can't tell: {})",
            a.would, a.policy_id, a.condition
        ));
    }
    s
}

fn not_evaluated_text(o: &PairOutcome) -> String {
    match o {
        PairOutcome::NotEvaluated {
            policy_id,
            condition,
        } => format!("policy {policy_id}: {condition}"),
        PairOutcome::NotEvaluatedRead { policy_id, because } => {
            format!("policy {policy_id}: read {}", missing_text(because))
        }
        PairOutcome::Partly { .. } => partly_text(o),
        _ => String::new(),
    }
}

/// The can-be-met word for a control this case cannot meet (the HTML filter keys on it too).
const MET_NO: &str = "no";

fn can_be_met_parts(c: &Option<CanBeMet>) -> (&'static str, String) {
    let detail = |v: &CanBeMet| serde_json::to_string(v).unwrap_or_default();
    match c {
        None => ("", String::new()),
        Some(CanBeMet::Yes) => ("yes", String::new()),
        Some(v @ CanBeMet::No { .. }) => (MET_NO, detail(v)),
        Some(CanBeMet::Unknown { path }) => ("unknown", path.clone()),
    }
}

fn alternative_text(a: &Option<Alternative>) -> String {
    match a {
        None => String::new(),
        Some(Alternative::NoneAvailable) => "no other accepted control is available".into(),
        Some(Alternative::Unknown { path }) => format!("undecided: {path}"),
        Some(v @ Alternative::Available { .. }) => serde_json::to_string(v).unwrap_or_default(),
    }
}

// ---------------------------------------------------------------------------------------------
// CSV.

/// One CSV cell: the formula guard, then RFC 4180 quoting where needed.
pub fn csv_cell(value: &str) -> String {
    let guarded = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn csv_line(cells: &[String]) -> String {
    let mut line = cells
        .iter()
        .map(|c| csv_cell(c.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

fn path_object(state: &CellState, user_id: &str) -> (String, String) {
    let path = match state {
        CellState::InScope { via } | CellState::Excluded { via, .. } => via,
        CellState::InScopeWhenActivated { role_id, role_name } => {
            return (role_id.clone(), role_name.clone())
        }
        CellState::NotEvaluated {
            because:
                Missing::GroupMembers {
                    group_id,
                    group_name,
                },
        } => return (group_id.clone(), group_name.clone()),
        _ => return (String::new(), String::new()),
    };
    match path {
        ScopePath::AllUsers => (String::new(), String::new()),
        ScopePath::User => (user_id.to_string(), String::new()),
        ScopePath::Group { id, name, .. } | ScopePath::Role { id, name } => {
            (id.clone(), name.clone())
        }
        ScopePath::GuestType { guest_type } => (String::new(), guest_type.clone()),
    }
}

/// The users x policies matrix: one line per user and policy, one state per cell, the path in
/// its own column.
pub fn matrix_csv(report: &CoverageReport) -> String {
    let mut out = csv_line(
        &[
            "user_id",
            "user_display_name",
            "user_principal_name",
            "account_enabled",
            "policy_id",
            "policy_name",
            "policy_state",
            "counted",
            "state",
            "path",
            "path_object_id",
            "path_object_name",
            "included_via",
            "at_rest",
            "activated",
        ]
        .map(String::from),
    );
    let policies: BTreeMap<&str, _> = report.policies.iter().map(|p| (p.id.as_str(), p)).collect();
    for (user, row) in report.users.iter().zip(&report.matrix) {
        for cell in &row.cells {
            let Some(policy) = policies.get(cell.policy_id.as_str()) else {
                continue;
            };
            out.push_str(&csv_line(&matrix_fields(user, policy, cell)));
        }
    }
    out
}

fn matrix_fields(user: &UserEntry, policy: &PolicyEntry, cell: &Cell) -> Vec<String> {
    let (state, path) = state_parts(&cell.state);
    let (object_id, object_name) = path_object(&cell.state, &user.id);
    let included = match &cell.state {
        CellState::Excluded {
            included_via: Some(via),
            ..
        } => path_text(via),
        _ => String::new(),
    };
    vec![
        user.id.clone(),
        user.display_name.clone(),
        user.user_principal_name.clone(),
        user.account_enabled.to_string(),
        policy.id.clone(),
        policy.name.clone(),
        json!(policy.state).as_str().unwrap_or_default().to_string(),
        policy.counted.to_string(),
        state,
        path,
        object_id,
        object_name,
        included,
        describe(&cell.at_rest),
        activation_text(&cell.activated),
    ]
}

/// The users x cases outcome map: one line per row (at rest, and activated where there is one).
pub fn outcomes_csv(report: &CoverageReport) -> String {
    let mut out = csv_line(
        &[
            "user_id",
            "user_display_name",
            "user_principal_name",
            "account_enabled",
            "case_id",
            "row",
            "outcome",
            "not_evaluated",
            "can_be_met",
            "can_be_met_detail",
            "alternative",
            "listed_exception",
            "trace",
        ]
        .map(String::from),
    );
    let users: BTreeMap<&str, _> = report.users.iter().map(|u| (u.id.as_str(), u)).collect();
    for row in &report.outcomes {
        let Some(user) = users.get(row.user_id.as_str()) else {
            continue;
        };
        let (met, detail) = can_be_met_parts(&row.can_be_met);
        let alternative = report
            .traces
            .get(&row.trace)
            .map(|t| alternative_text(&t.alternative))
            .unwrap_or_default();
        out.push_str(&csv_line(&[
            user.id.clone(),
            user.display_name.clone(),
            user.user_principal_name.clone(),
            user.account_enabled.to_string(),
            row.case_id.clone(),
            if row.activated {
                "activated"
            } else {
                "at rest"
            }
            .into(),
            outcome_text(&row.outcome).into(),
            not_evaluated_text(&row.outcome),
            met.into(),
            detail,
            alternative,
            row.listed_exception.to_string(),
            row.trace.clone(),
        ]));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// JSON.

/// Each trace once, by key, with the schema version.
pub fn traces_json(report: &CoverageReport) -> String {
    let traces: &BTreeMap<String, Trace> = &report.traces;
    serde_json::to_string_pretty(&json!({
        "schemaVersion": SCHEMA_VERSION,
        "traces": traces,
    }))
    .unwrap_or_default()
}

/// The class rows of [`crate::classes::account_classes`]: one line per (class, case, row), the
/// columns of [`outcomes_csv`] with the class id in place of the account. account-classes.csv names
/// each class's members; joining the two gives outcomes_csv's rows (the trace keys name the
/// normalised traces of [`classed_traces_json`]).
pub fn classed_outcomes_csv(c: &crate::classes::ClassedOutcomes) -> String {
    let mut out = csv_line(
        &[
            "class_id",
            "case_id",
            "row",
            "outcome",
            "not_evaluated",
            "can_be_met",
            "can_be_met_detail",
            "alternative",
            "listed_exception",
            "trace",
        ]
        .map(String::from),
    );
    for class in &c.classes {
        for row in &class.rows {
            let (met, detail) = can_be_met_parts(&row.can_be_met);
            let alternative = c
                .traces
                .get(&row.trace)
                .map(|t| alternative_text(&t.alternative))
                .unwrap_or_default();
            out.push_str(&csv_line(&[
                class.id.clone(),
                row.case_id.clone(),
                if row.activated {
                    "activated"
                } else {
                    "at rest"
                }
                .into(),
                outcome_text(&row.outcome).into(),
                not_evaluated_text(&row.outcome),
                met.into(),
                detail,
                alternative,
                row.listed_exception.to_string(),
                row.trace.clone(),
            ]));
        }
    }
    out
}

/// One line per account: its class (see [`classed_outcomes_csv`]).
pub fn account_classes_csv(report: &CoverageReport, c: &crate::classes::ClassedOutcomes) -> String {
    let mut out = csv_line(
        &[
            "user_id",
            "user_display_name",
            "user_principal_name",
            "account_enabled",
            "class_id",
        ]
        .map(String::from),
    );
    let users: BTreeMap<&str, _> = report.users.iter().map(|u| (u.id.as_str(), u)).collect();
    for class in &c.classes {
        for m in &class.members {
            let Some(user) = users.get(m.as_str()) else {
                continue;
            };
            out.push_str(&csv_line(&[
                user.id.clone(),
                user.display_name.clone(),
                user.user_principal_name.clone(),
                user.account_enabled.to_string(),
                class.id.clone(),
            ]));
        }
    }
    out
}

/// The normalised traces the class rows name; the account's own id is [`crate::classes::THIS_ACCOUNT`].
pub fn classed_traces_json(c: &crate::classes::ClassedOutcomes) -> String {
    serde_json::to_string_pretty(&json!({
        "schemaVersion": SCHEMA_VERSION,
        "accountToken": crate::classes::THIS_ACCOUNT,
        "traces": c.traces,
    }))
    .unwrap_or_default()
}

/// The whole report as JSON (it carries `schemaVersion`).
pub fn report_json(report: &CoverageReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// HTML.

/// Escapes text for HTML element content and attribute values.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// JSON that is safe inside a `<script>` element: `<`, `>` and `&` (which only occur inside
/// strings) become `\u003c`, `\u003e` and `\u0026`; the two line separators are escaped too.
pub fn script_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = "body{font-family:sans-serif;margin:1.5em;color:#1b1b1b}\
table{border-collapse:collapse;margin:0.5em 0}\
th,td{border:1px solid #c8c8c8;padding:0.2em 0.5em;text-align:left;vertical-align:top}\
th{background:#f0f0f0}.warn{background:#fff4ce;padding:0.5em;border:1px solid #e0c060}\
.filters label{margin-right:1em}\
tr.pick{cursor:pointer}tr.pick:hover{background:#eef4ff}\
th.sort{cursor:pointer;text-decoration:underline dotted}th[aria-sort]{background:#dde8f8}\
tr.detail td{background:#fafafa;white-space:pre-wrap}\
tr.detail dl{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:0.1em 1em}\
tr.detail dt{font-weight:bold}tr.detail dd{margin:0}.hide{display:none}\
body{background:#ffffff}\
.ov{border:1px solid #c8c8c8;border-radius:6px;padding:0.8em 1em;margin:0.8em 0}\
.ov h2{margin-top:0}.ov p.lead{margin:0.2em 0 0.6em;color:#444}\
.big{font-size:2em;font-weight:bold;padding:0.3em 0.6em;border-radius:6px;display:inline-block}\
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(22em,1fr));gap:0.8em}\
.card{border:1px solid #c8c8c8;border-radius:6px;padding:0.6em 0.8em}\
.card h3{margin:0 0 0.2em;font-size:1.1em;word-break:break-all}.card .sum{color:#444;margin:0 0 0.4em}\
.card ul{margin:0;padding-left:1.1em}.card li{margin-bottom:0.5em}\
.card .fix{display:block;background:#f4f8ff;border-left:3px solid #1f5fa8;padding:0.2em 0.5em;margin-top:0.2em}\
.word{font-size:0.85em;border:1px solid #888;border-radius:3px;padding:0 0.3em;margin-left:0.3em}\
.heat td.oc{text-align:center;font-weight:bold;cursor:pointer;min-width:4.5em}\
.heat td.oc:focus{outline:3px solid #1b1b1b;outline-offset:-3px}\
.heat th.rot{font-weight:normal;font-size:0.9em;max-width:8em}\
.legend{list-style:none;padding:0;margin:0.4em 0;display:flex;flex-wrap:wrap;gap:0.4em 1em}\
.legend span.sw{display:inline-block;min-width:1.6em;text-align:center;padding:0 0.3em;border-radius:3px;font-weight:bold;margin-right:0.3em}\
.board{margin-top:0.6em}.board svg{max-width:100%;height:auto;font-family:sans-serif;font-size:13px}\
.board .rail{stroke:#898781;stroke-width:3}.board .ball{fill:#1b1b1b}\
.board .peg{stroke-width:2}.board .peg-applies{fill:#1f5fa8;stroke:#1f5fa8}\
.board .peg-passes{fill:#ffffff;stroke:#5b5b5b}.board .peg-undecided{fill:#5b5b5b;stroke:#5b5b5b;stroke-dasharray:3 2}\
.board .pegsym{font-weight:bold;fill:#ffffff}.board .pegsym-passes{fill:#1b1b1b}\
.board .pname{font-weight:bold;fill:#1b1b1b}.board .preason{fill:#444;font-size:12px}\
.board .ehead{font-size:12px;fill:#444}.board .etext{font-weight:bold;fill:#ffffff}.board .esub{font-weight:normal;font-size:12px}\
.board .differs{font-weight:bold;fill:#9b1c1c}.pick-row label{margin-right:1em}\
#p-caption{font-weight:bold;margin:0.4em 0 0}\
.tabs{display:flex;flex-wrap:wrap;gap:0.3em;border-bottom:2px solid #c8c8c8;margin:0.5em 0 1em}\
.tabs.hide{display:none}\
.tabs [role=tab]{font:inherit;font-size:1.05em;padding:0.5em 1.1em;border:1px solid #c8c8c8;border-bottom:none;border-radius:6px 6px 0 0;background:#f0f0f0;color:#1b1b1b;cursor:pointer;margin-bottom:-2px}\
.tabs [role=tab][aria-selected=true]{background:#ffffff;font-weight:bold;border-bottom:2px solid #ffffff}\
.tabs [role=tab]:focus-visible{outline:3px solid #1b1b1b;outline-offset:-3px}\
.panel-title{margin:0.2em 0 0.4em}\
ol.fixes{padding-left:1.4em}.fixitem{border-left:6px solid #b3001b;padding:0.5em 1em;margin:0.8em 0;background:#fafafa;border-radius:0 6px 6px 0}\
.fixitem.intended{border-left-color:#1b6e3a}.fixitem.needs-a-look{border-left-color:#6b6b6b}\
.fixitem.prompt-only{border-left-color:#b36b00}\
.fixitem h4{margin:0 0 0.3em;font-size:1.1em}.fixitem p.why{margin:0.2em 0;color:#444}\
.fixitem ul.who{margin:0.4em 0 0;padding-left:1.2em}\
.badge{display:inline-block;font-size:0.8em;font-weight:600;padding:0 0.5em;border-radius:999px;border:1px solid currentColor;margin-left:0.5em;vertical-align:middle}\
tr.else td{color:#444}\
.big-line{font-size:1.3em;font-weight:bold;margin:0.2em 0 0.4em}\
td.end .sw,.tile .sw{display:inline-block;min-width:1.6em;text-align:center;padding:0 0.3em;border-radius:3px;font-weight:bold}\
tr.path.same td{color:#444}\
.tiles{list-style:none;padding:0;margin:0.4em 0;display:grid;grid-template-columns:repeat(auto-fill,minmax(22em,1fr));gap:0.8em}\
.tile{border:1px solid #c8c8c8;border-radius:6px;padding:0.6em 0.8em;border-left-width:8px}\
.tile h4{margin:0 0 0.2em;font-size:1.05em}.tile .sum{margin:0 0 0.3em;color:#444}\
.tile .today,.tile .withon{margin:0.3em 0}.tile .lbl{color:#444}\
.tile .fix{background:#f4f8ff;border-left:3px solid #1f5fa8;padding:0.2em 0.5em;margin:0.3em 0 0}\
.tile.st-red,.tile.none.st-grey{border-left-color:#b3001b}.tile.none.st-grey{border-left-color:#6b6b6b}\
.person h3{margin:0.8em 0 0.2em}\
.pp-js .tile .withon{display:none}.pp-js.on .tile .withon{display:block}.pp-js.on .tile .today{display:none}";

/// The one inline style: the fixed rules, then one class per outcome and verdict swatch
/// (`.oc-<key>`: the fill and the text colour on it), written from the library's palette.
pub fn style_text() -> String {
    let mut s = String::from(STYLE);
    for sw in overview::SWATCHES
        .iter()
        .chain(overview::VERDICT_SWATCHES.iter())
    {
        s.push_str(&format!(
            ".oc-{k}{{background:{f};color:{t}}}.board .oc-{k}{{fill:{f}}}",
            k = sw.key,
            f = sw.fill,
            t = sw.text
        ));
    }
    s
}

/// The client-side layer: it reads the embedded data and only filters, sorts and expands what the
/// library computed. Every value reaches the page through textContent. No eval, no HTML strings.
const SCRIPT: &str = r##"(function () {
  "use strict";
  function byId(id) { return document.getElementById(id); }
  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    if (cls) { e.className = cls; }
    return e;
  }
  function row(cells, cls) {
    var tr = el("tr", undefined, cls);
    cells.forEach(function (c) { tr.appendChild(el("td", c)); });
    return tr;
  }
  function parseData(id) {
    var e = byId(id);
    return e ? JSON.parse(e.textContent) : null;
  }
  function cmp(a, b) {
    var x = Number(a), y = Number(b);
    if (a !== "" && b !== "" && !isNaN(x) && !isNaN(y)) { return x - y; }
    a = String(a).toLowerCase(); b = String(b).toLowerCase();
    return a < b ? -1 : a > b ? 1 : 0;
  }
  function distinct(values) {
    var seen = {}, out = [];
    values.forEach(function (v) { if (v !== "" && !seen[v]) { seen[v] = true; out.push(v); } });
    return out.sort(cmp);
  }
  function fillSelect(select, values) {
    if (!select) { return; }
    values.forEach(function (v) {
      var o = el("option", v);
      o.value = v;
      select.appendChild(o);
    });
  }
  function matches(text, fields) {
    if (!text) { return true; }
    return fields.some(function (s) { return String(s).toLowerCase().indexOf(text) >= 0; });
  }
  // A header click sorts: first ascending, again descending, a third time back to the given order.
  function sortable(table, state, rerender) {
    var ths = Array.prototype.slice.call(table.querySelectorAll("thead th"));
    ths.forEach(function (th, i) {
      th.className = "sort";
      th.addEventListener("click", function () {
        var dir = state.column === i ? (state.dir === "ascending" ? "descending" : state.dir === "descending" ? null : "ascending") : "ascending";
        state.column = dir ? i : null;
        state.dir = dir;
        ths.forEach(function (t) { t.removeAttribute("aria-sort"); });
        if (dir) { th.setAttribute("aria-sort", dir); }
        rerender();
      });
    });
  }
  function sorted(items, state, cellText) {
    if (state.column === null) { return items; }
    var sign = state.dir === "descending" ? -1 : 1, i = state.column;
    return items.slice().sort(function (a, b) { return sign * cmp(cellText(a, i), cellText(b, i)); });
  }
  // An expandable detail row under a row: a name/value list, or a table.
  function toggleDetail(tr, build, span) {
    var next = tr.nextSibling;
    if (next && next.className === "detail") { next.parentNode.removeChild(next); return; }
    var d = el("tr", undefined, "detail"), td = el("td");
    td.colSpan = span;
    td.appendChild(build());
    d.appendChild(td);
    tr.parentNode.insertBefore(d, tr.nextSibling);
  }
  function pairs(names, values) {
    var dl = el("dl");
    names.forEach(function (n, i) {
      dl.appendChild(el("dt", n));
      dl.appendChild(el("dd", values[i]));
    });
    return dl;
  }

  // ---- The tabs: one panel shown, the rest hidden. Which panels exist and what they hold was
  // written by the library; this only toggles the hidden attribute and moves the selection.
  var selectPanel = function () {};
  var tablist = document.querySelector("[role=tablist]");
  if (tablist) {
    var tabs = Array.prototype.slice.call(tablist.querySelectorAll("[role=tab]"));
    var selectTab = function (tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab, p = byId(t.getAttribute("aria-controls"));
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;
        if (p) { p.hidden = !on; }
      });
      if (focus) { tab.focus(); }
    };
    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { selectTab(t, false); });
      t.addEventListener("keydown", function (e) {
        var n = tabs.length, j;
        if (e.key === "ArrowRight") { j = (i + 1) % n; }
        else if (e.key === "ArrowLeft") { j = (i + n - 1) % n; }
        else if (e.key === "Home") { j = 0; }
        else if (e.key === "End") { j = n - 1; }
        else { return; }
        e.preventDefault();
        selectTab(tabs[j], true);
      });
    });
    selectPanel = function (panelId) {
      tabs.forEach(function (t) { if (t.getAttribute("aria-controls") === panelId) { selectTab(t, false); } });
    };
    var initial = tabs.filter(function (t) { return t.getAttribute("aria-selected") === "true"; })[0] || tabs[0];
    tablist.classList.remove("hide");
    selectTab(initial, false);
  }

  // ---- Before / After: every row was written by the library with its person id and whether it
  // changes; this only hides rows. Nothing here reads or writes an ending or a count.
  var baBody = byId("ba-body"), baPerson = byId("ba-person"), baAll = byId("ba-all");
  if (baBody && baPerson && baAll) {
    var baRows = Array.prototype.slice.call(baBody.querySelectorAll("tr.path"));
    var baRender = function () {
      var who = baPerson.value, all = baAll.checked;
      baRows.forEach(function (tr) {
        var ok = (!who || tr.getAttribute("data-user") === who) && (all || tr.classList.contains("changed"));
        tr.classList.toggle("hide", !ok);
      });
    };
    baPerson.addEventListener("change", baRender);
    baAll.addEventListener("change", baRender);
    baRender();
  }

  // ---- People: one person's section shown at a time, and one of the two endings the library
  // wrote into every tile. This only toggles classes and the hidden attribute.
  var ppPanel = byId("panel-people"), ppPerson = byId("pp-person"), ppOn = byId("pp-on");
  if (ppPanel && ppPerson && ppOn) {
    var ppSections = Array.prototype.slice.call(ppPanel.querySelectorAll("section.person"));
    ppPanel.classList.add("pp-js");
    var ppRender = function () {
      var who = ppPerson.value;
      ppSections.forEach(function (sec) { sec.hidden = sec.getAttribute("data-user") !== who; });
      ppPanel.classList.toggle("on", ppOn.checked);
    };
    ppPerson.addEventListener("change", ppRender);
    ppOn.addEventListener("change", ppRender);
    ppRender();
  }

  // ---- The groups: the static rows the library wrote, filtered, sorted and expanded in place.
  var rep = parseData("report-data");
  var gtable = byId("groups-table");
  if (rep && gtable) {
    var gbody = byId("groups-body");
    var gnames = Array.prototype.map.call(gtable.querySelectorAll("thead th"), function (th) { return th.textContent; });
    var grows = Array.prototype.slice.call(gbody.querySelectorAll("tr"));
    var gcells = function (tr) { return Array.prototype.map.call(tr.children, function (td) { return td.textContent; }); };
    var gtext = grows.map(gcells);
    var col = function (name) { return gnames.indexOf(name); };
    var gPolicy = byId("g-policy"), gUser = byId("g-user"), gWord = byId("g-explanation");
    fillSelect(gPolicy, distinct(gtext.map(function (c) { return c[col("policyName")]; })));
    fillSelect(gWord, distinct(gtext.map(function (c) { return c[col("explanation")]; })));
    var gstate = { column: null, dir: null };
    grows.forEach(function (tr, i) {
      tr.className = "pick";
      tr.addEventListener("click", function () {
        toggleDetail(tr, function () { return pairs(gnames, gtext[i]); }, gnames.length);
      });
    });
    var grender = function () {
      var text = gUser.value.trim().toLowerCase(), policy = gPolicy.value, word = gWord.value;
      Array.prototype.slice.call(gbody.querySelectorAll("tr.detail")).forEach(function (d) { d.parentNode.removeChild(d); });
      var order = sorted(grows.map(function (_, i) { return i; }), gstate, function (i, c) { return gtext[i][c]; });
      var shown = 0;
      order.forEach(function (i) {
        var c = gtext[i];
        var ok = matches(text, [c[col("userName")], c[col("userId")]]) &&
          (!policy || c[col("policyName")] === policy) && (!word || c[col("explanation")] === word);
        grows[i].classList.toggle("hide", !ok);
        if (ok) { shown += 1; }
        gbody.appendChild(grows[i]);
      });
      byId("groups-count").textContent = shown + " of " + rep.groups.length + " groups shown";
    };
    sortable(gtable, gstate, grender);
    [gPolicy, gWord].forEach(function (f) { f.addEventListener("change", grender); });
    gUser.addEventListener("input", grender);
    grender();
  }

  // ---- The coverage view: rows the library rendered to text, filtered and sorted here.
  var cov = parseData("coverage-data");
  if (!cov) { return; }
  // Accounts with identical rows are one class: each row is written once, for the account that
  // stands for its class, and is shown here for every member (the CSV files hold the same).
  if (cov.classes) {
    var byRep = {};
    cov.classes.forEach(function (c) { byRep[c.rep] = c.members; });
    var all = [];
    cov.outcomes.forEach(function (r) {
      (byRep[r.userId] || []).forEach(function (m) {
        var x = {};
        Object.keys(r).forEach(function (k) { x[k] = r[k]; });
        x.userId = m.userId; x.user = m.user; x.name = m.name; x.account = m.account;
        all.push(x);
      });
    });
    cov.outcomes = all;
  }
  // The Details tables (absent on a paged report's summary, whose rows are on the class pages).
  if (byId("outcomes-body")) {
    var LIMIT = 2000;
    var fOutcome = byId("f-outcome"), fPolicy = byId("f-policy"), fUser = byId("f-user"), fState = byId("f-state");
    cov.policies.forEach(function (p) {
      var o = el("option", p.label);
      o.value = p.id;
      fPolicy.appendChild(o);
    });
    // A select value is "field=value" (or "field=a|b"): the row's field must equal one value. The
    // fields and values come from the page the library wrote, never from this script.
    function fieldFilter(value) {
      if (!value) { return function () { return true; }; }
      var at = value.indexOf("="), f = value.slice(0, at), vs = value.slice(at + 1).split("|");
      return function (r) { return vs.indexOf(String(r[f])) >= 0; };
    }
    var OUT_COLS = ["user", "name", "account", "caseId", "row", "outcome", "canBeMet", "listedException", "traceShort"];
    var MAT_COLS = ["user", "name", "account", "policy", "column", "state", "atRest", "activated"];
    var ostate = { column: null, dir: null }, mstate = { column: null, dir: null };
    var otable = byId("outcomes-body").parentNode, mtable = byId("matrix-body").parentNode;
    function traceTable(key) {
      var t = cov.traces[key], box = el("div");
      if (!t) { return el("div", "trace " + key + " is not in this report"); }
      box.appendChild(el("div", "trace " + key));
      box.appendChild(el("div", t.combination));
      var table = el("table");
      table.appendChild(row(["policy", "id", "state", "counted", "user scope", "result"]));
      t.policies.forEach(function (p) {
        table.appendChild(row([p.policy, p.id, p.state, p.counted, p.scope, p.result]));
      });
      box.appendChild(table);
      box.appendChild(pairs(["combined", "can be met", "alternative"], [t.outcome, t.canBeMet, t.alternative]));
      return box;
    }
    function render() {
      var text = fUser.value.trim().toLowerCase();
      var outcomeOk = fieldFilter(fOutcome.value), stateOk = fieldFilter(fState.value), policy = fPolicy.value;
      var body = byId("outcomes-body");
      body.textContent = "";
      var shown = 0, matched = 0;
      sorted(cov.outcomes, ostate, function (r, i) { return r[OUT_COLS[i]]; }).forEach(function (r) {
        if (!matches(text, [r.user, r.name, r.userId])) { return; }
        if (!outcomeOk(r)) { return; }
        if (policy && r.applies.indexOf(policy) < 0) { return; }
        matched += 1;
        if (shown >= LIMIT) { return; }
        shown += 1;
        var tr = row(OUT_COLS.map(function (c) { return r[c]; }), "pick");
        tr.addEventListener("click", function () {
          toggleDetail(tr, function () { return traceTable(r.trace); }, OUT_COLS.length);
        });
        body.appendChild(tr);
      });
      byId("outcomes-count").textContent = matched + " rows match; " + shown + " shown (the CSV holds every row)";
      var mbody = byId("matrix-body");
      mbody.textContent = "";
      var mshown = 0, mmatched = 0;
      sorted(cov.matrix, mstate, function (r, i) { return r[MAT_COLS[i]]; }).forEach(function (m) {
        if (!matches(text, [m.user, m.name, m.userId])) { return; }
        if (policy && m.policyId !== policy) { return; }
        if (!stateOk(m)) { return; }
        mmatched += 1;
        if (mshown >= LIMIT) { return; }
        mshown += 1;
        mbody.appendChild(row(MAT_COLS.map(function (c) { return m[c]; })));
      });
      byId("matrix-count").textContent = mmatched + " cells match; " + mshown + " shown (the CSV holds every cell)";
    }
    sortable(otable, ostate, render);
    sortable(mtable, mstate, render);
    [fOutcome, fPolicy, fState].forEach(function (f) { f.addEventListener("change", render); });
    fUser.addEventListener("input", render);
    render();
  }
  // ---- The overview: the boards are all pre-rendered by the library; this only picks which
  // one is visible for the selected account and case, and refills the case list for an account.
  var ov = cov.overview;
  var pUser = byId("p-user"), pCase = byId("p-case");
  if (ov && pUser && pCase) {
    var boards = Array.prototype.slice.call(document.querySelectorAll("#boards .board"));
    var optionText = function (select) {
      var o = select.options[select.selectedIndex];
      return o ? o.textContent : "";
    };
    var fillCases = function (keep) {
      pCase.textContent = "";
      cov.outcomes.forEach(function (r) {
        if (r.userId !== pUser.value) { return; }
        var o = el("option", r.caseId + " (" + r.row + ")");
        o.value = r.caseId + "|" + r.row;
        pCase.appendChild(o);
      });
      if (keep) { pCase.value = keep; }
      if (pCase.selectedIndex < 0 && pCase.options.length) { pCase.selectedIndex = 0; }
    };
    var showBoard = function () {
      var picked = null;
      cov.outcomes.forEach(function (r) {
        if (r.userId === pUser.value && r.caseId + "|" + r.row === pCase.value) { picked = r; }
      });
      var id = picked && picked.board !== "" ? "board-" + picked.board : null;
      boards.forEach(function (b) { b.hidden = b.id !== id; });
      byId("p-missing").classList.toggle("hide", !(picked && !id));
      byId("p-caption").textContent = optionText(pUser) + " · " + optionText(pCase);
    };
    pUser.addEventListener("change", function () { fillCases(null); showBoard(); });
    pCase.addEventListener("change", showBoard);
    var pickCell = function (td) {
      pUser.value = td.getAttribute("data-user");
      fillCases(td.getAttribute("data-case") + "|at rest");
      showBoard();
      var panel = byId("ov-pachinko").parentNode;
      if (panel && panel.id) { selectPanel(panel.id); }
      byId("ov-pachinko").scrollIntoView();
    };
    Array.prototype.slice.call(document.querySelectorAll("#heatmap td.oc")).forEach(function (td) {
      td.addEventListener("click", function () { pickCell(td); });
      td.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pickCell(td); } });
    });
    showBoard();
    // A link from the summary page names a board (#board-N): open it.
    var hashBoard = /^#board-(\d+)$/.exec(window.location.hash);
    if (hashBoard) {
      var hit = null;
      cov.outcomes.forEach(function (r) { if (!hit && r.board === hashBoard[1]) { hit = r; } });
      if (hit) {
        pUser.value = hit.userId;
        fillCases(hit.caseId + "|" + hit.row);
        showBoard();
        var hp = byId("ov-pachinko").parentNode;
        if (hp && hp.id) { selectPanel(hp.id); }
      }
    }
  }
})();"##;

fn table_row(cells: &[String], header: bool) -> String {
    let tag = if header { "th" } else { "td" };
    let mut s = String::from("<tr>");
    for c in cells {
        s.push_str(&format!("<{tag}>{}</{tag}>", html_escape(c)));
    }
    s.push_str("</tr>\n");
    s
}

fn bins_rows(name: &str, b: &Bins) -> String {
    table_row(
        &[
            name.to_string(),
            b.rows.to_string(),
            b.blocked.to_string(),
            b.mfa_plus_device.to_string(),
            b.mfa_only.to_string(),
            b.device_only.to_string(),
            b.nothing_required.to_string(),
            b.not_evaluated.to_string(),
            b.partly_cant_tell.to_string(),
            b.cannot_be_met.to_string(),
        ],
        false,
    )
}

/// Standard base64 (RFC 4648) of `bytes`, for the Content-Security-Policy hashes.
fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The `sha256-...` source a Content-Security-Policy pins an inline element with: the base64 of
/// the SHA-256 of the element's exact text.
pub fn csp_hash(inline: &str) -> String {
    format!(
        "sha256-{}",
        base64(&crate::sha256::digest(inline.as_bytes()))
    )
}

/// The Content-Security-Policy meta element: nothing may load, and only the one inline script
/// and the one inline style the page carries may run, each pinned by its hash.
pub fn csp_meta(script: &str, style: &str) -> String {
    format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         script-src '{}'; style-src '{}'; img-src 'none'; connect-src 'none'; \
         form-action 'none'; base-uri 'none'\">\n",
        csp_hash(script),
        csp_hash(style)
    )
}

/// The serde variant name of an enum value: the string itself, or the single key of an
/// externally tagged object.
fn variant_key<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(serde_json::Value::Object(m)) => m.keys().next().cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

/// The internally tagged `state` of a cell state (`inScope`, `excluded`, ...).
fn state_key(state: &CellState) -> String {
    json!(state)["state"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn result_text(r: &TraceResult) -> String {
    let j = |v: &dyn erased::Ser| v.json();
    match r {
        TraceResult::Applies { via, grant } => {
            format!("applies via {}; grant {}", j(via), j(grant))
        }
        TraceResult::DoesNotApply(n) => format!("does not apply: {}", j(n)),
        TraceResult::NotEvaluated { condition, .. } => format!("not evaluated: {condition}"),
        TraceResult::NotEvaluatedRead { because } => {
            format!("not evaluated: read {}", missing_text(because))
        }
        TraceResult::Disabled => "disabled".into(),
    }
}

/// Object-safe "to compact JSON", so `result_text` can print values of different types.
mod erased {
    pub trait Ser {
        fn json(&self) -> String;
    }
    impl<T: serde::Serialize> Ser for T {
        fn json(&self) -> String {
            serde_json::to_string(self).unwrap_or_default()
        }
    }
}

fn can_be_met_text(c: &Option<CanBeMet>) -> String {
    match can_be_met_parts(c) {
        (word, detail) if detail.is_empty() => word.to_string(),
        (word, detail) => format!("{word}: {detail}"),
    }
}

/// What the page shows for the coverage view, every cell already rendered to text by this
/// library. The script filters, sorts and expands these rows; it never derives a value.
pub fn coverage_view(report: &CoverageReport) -> serde_json::Value {
    coverage_view_with_boards(report, &BTreeMap::new())
}

/// [`coverage_view`] with each outcome row's Pachinko board index (`board`, empty when the
/// board is not embedded), from the overview's `trace|caseId` index.
pub fn coverage_view_with_boards(
    report: &CoverageReport,
    boards: &BTreeMap<String, usize>,
) -> serde_json::Value {
    let users: BTreeMap<&str, &UserEntry> =
        report.users.iter().map(|u| (u.id.as_str(), u)).collect();
    let policies: BTreeMap<&str, &PolicyEntry> =
        report.policies.iter().map(|p| (p.id.as_str(), p)).collect();
    let account = |u: &UserEntry| if u.account_enabled { "" } else { "disabled" };
    let policy_list: Vec<_> = report
        .policies
        .iter()
        .map(|p| {
            let state = json!(p.state).as_str().unwrap_or_default().to_string();
            let label = if p.counted {
                format!("{} ({})", p.name, p.id)
            } else {
                format!("{} ({}) [{state}, not counted]", p.name, p.id)
            };
            json!({"id": p.id, "label": label})
        })
        .collect();
    let outcomes: Vec<_> = report
        .outcomes
        .iter()
        .filter_map(|r| {
            let u = users.get(r.user_id.as_str())?;
            let trace = report.traces.get(&r.trace);
            let applies: Vec<&str> = trace
                .map(|t| {
                    t.policies
                        .iter()
                        .filter(|p| matches!(p.result, TraceResult::Applies { .. }))
                        .map(|p| p.id.as_str())
                        .collect()
                })
                .unwrap_or_default();
            let detail = not_evaluated_text(&r.outcome);
            let outcome = if detail.is_empty() {
                outcome_text(&r.outcome).to_string()
            } else {
                format!("{}: {detail}", outcome_text(&r.outcome))
            };
            let (met, _) = can_be_met_parts(&r.can_be_met);
            Some(json!({
                "userId": u.id,
                "user": u.display_name,
                "name": u.user_principal_name,
                "account": account(u),
                "caseId": r.case_id,
                "row": if r.activated { "activated" } else { "at rest" },
                "outcome": outcome,
                "outcomeKey": variant_key(&r.outcome),
                "canBeMet": met,
                "canBeMetDetail": can_be_met_text(&r.can_be_met),
                "listedException": if r.listed_exception { "yes" } else { "" },
                "trace": r.trace,
                "traceShort": r.trace.chars().take(12).collect::<String>(),
                "board": boards
                    .get(&format!("{}|{}", r.trace, r.case_id))
                    .map(|i| i.to_string())
                    .unwrap_or_default(),
                "applies": applies,
            }))
        })
        .collect();
    let policies = &policies;
    let matrix: Vec<_> = report
        .users
        .iter()
        .zip(&report.matrix)
        .flat_map(|(u, row)| {
            row.cells.iter().filter_map(move |c| {
                let p = policies.get(c.policy_id.as_str())?;
                let state = json!(p.state).as_str().unwrap_or_default().to_string();
                Some(json!({
                    "userId": u.id,
                    "user": u.display_name,
                    "name": u.user_principal_name,
                    "account": account(u),
                    "policyId": p.id,
                    "policy": p.name,
                    "column": if p.counted { String::new() } else { format!("{state}, not counted") },
                    "stateKey": state_key(&c.state),
                    "state": describe(&c.state),
                    "atRest": describe(&c.at_rest),
                    "activated": activation_text(&c.activated),
                }))
            })
        })
        .collect();
    let traces: serde_json::Map<String, serde_json::Value> = report
        .traces
        .iter()
        .map(|(key, t)| {
            let mut list: Vec<&TraceEntry> = t.policies.iter().collect();
            list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
            let policies: Vec<_> = list
                .iter()
                .map(|p| {
                    json!({
                        "policy": p.name,
                        "id": p.id,
                        "state": json!(p.state).as_str().unwrap_or_default(),
                        "counted": if p.counted { "yes" } else { "no" },
                        "scope": p.scope.as_ref().map(describe).unwrap_or_default(),
                        "result": result_text(&p.result),
                    })
                })
                .collect();
            let detail = not_evaluated_text(&t.outcome);
            let outcome = if detail.is_empty() {
                outcome_text(&t.outcome).to_string()
            } else {
                format!("{}: {detail}", outcome_text(&t.outcome))
            };
            (
                key.clone(),
                json!({
                    "combination": t.combination,
                    "policies": policies,
                    "outcome": outcome,
                    "canBeMet": can_be_met_text(&t.can_be_met),
                    "alternative": alternative_text(&t.alternative),
                }),
            )
        })
        .collect();
    json!({
        "policies": policy_list,
        "outcomes": outcomes,
        "matrix": matrix,
        "traces": traces,
    })
}

/// The self-contained HTML report: header counts, bins, a client-side filter and the traces.
pub fn report_html(report: &CoverageReport) -> String {
    report_page(report, None)
}

/// The coverage HTML report with the rehearsal section first, right after `<body>`.
pub fn report_html_with_rehearsal(
    coverage: &CoverageReport,
    rehearsal: &RehearsalReport,
) -> String {
    report_page(coverage, Some(rehearsal))
}

fn report_page(report: &CoverageReport, rehearsal: Option<&RehearsalReport>) -> String {
    report_page_mode(report, rehearsal, &PageMode::Full).0
}

/// What one HTML page of the report holds (report paging design v4, C2 delta keyed b0cab5b2).
pub enum PageMode<'a> {
    /// Everything on one page (a report under the page cap).
    Full,
    /// report.html when the report is paged: every tab but the rows, the traces and the boards;
    /// the heatmap cells link to the class pages and the Details tab ends with the index.
    Summary {
        index: &'a str,
        links: &'a BTreeMap<(String, String), String>,
    },
    /// One class's page: its rows, traces and boards; the first tab says what the page is.
    Class { note: &'a str },
}

/// One page and its board index (`trace|caseId` to the board number on that page).
pub fn report_page_mode(
    report: &CoverageReport,
    rehearsal: Option<&RehearsalReport>,
    mode: &PageMode,
) -> (String, BTreeMap<String, usize>) {
    let h = &report.header;
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    let style = style_text();
    s.push_str(&csp_meta(SCRIPT, &style));
    s.push_str("<title>Pachinko \u{2014} CA Rehearsal</title>\n");
    s.push_str(&format!("<style>{style}</style>\n</head>\n<body>\n"));
    // Report paging design v4, C1 and C3: accounts with identical rows are one class. The heatmap
    // and the boards are drawn from one account per class, and the page's data carries each class's
    // rows once; the script expands them for the Details tables.
    let classed = crate::classes::account_classes(report).ok();
    let rep = classed
        .as_ref()
        .map(|c| crate::classes::representative(report, c));
    let mut ov = overview::overview(report, rehearsal);
    if let Some(rep) = &rep {
        let per_class = overview::overview(rep, rehearsal);
        ov.heatmap = per_class.heatmap;
        ov.pachinko = per_class.pachinko;
    }
    let board_index = ov.pachinko.index.clone();
    let mut parts = match mode {
        PageMode::Summary { links, .. } => {
            overview_parts_linked(&ov, rep.as_ref().unwrap_or(report), Some(links))
        }
        _ => overview_parts(&ov, rep.as_ref().unwrap_or(report)),
    };
    if let PageMode::Summary { .. } = mode {
        parts.pachinko =
            "<section class=\"ov\" id=\"ov-pachinko\"><h2>Pachinko: one sign-in through \
             every policy</h2>\n<p class=\"lead\">This report is split into pages: each class of \
             accounts has its own page with its boards. Open one from the index at the end of the \
             Details tab, or click a heatmap cell.</p>\n</section>\n"
                .to_string();
        ov.pachinko.boards.clear();
        ov.pachinko.index.clear();
    }
    s.push_str("<h1>Pachinko \u{2014} CA Rehearsal</h1>\n");
    s.push_str(&tab_bar());
    // (1) to (4): Fixes, Before / After, People, Policies. A class page names itself in the first
    // and points to report.html for the others, which are the whole tenant's.
    let elsewhere = "<p class=\"lead\">This tab is the whole tenant's: see \
         <a href=\"../report.html\">report.html</a>.</p>\n";
    if let PageMode::Class { note } = mode {
        s.push_str(&panel_open(TABS[0]));
        s.push_str(note);
        s.push_str("</section>\n");
        for tab in &TABS[1..4] {
            s.push_str(&panel_open(*tab));
            s.push_str(elsewhere);
            s.push_str("</section>\n");
        }
    } else {
        // (1) Fixes, the default tab.
        s.push_str(&panel_open(TABS[0]));
        s.push_str(&fixes_html(&ov.fixes));
        s.push_str("</section>\n");
        // (2) Before / After: one row per observed sign-in path, both endings.
        s.push_str(&panel_open(TABS[1]));
        s.push_str(&before_after_html(&ov.before_after));
        s.push_str("</section>\n");
        // (3) People: one person at a time, one tile per observed path.
        s.push_str(&panel_open(TABS[2]));
        s.push_str(&people_html(&ov.people));
        s.push_str("</section>\n");
        // (4) Policies.
        s.push_str(&panel_open(TABS[3]));
        s.push_str(&policies_html(rehearsal.map(|_| ov.policies.as_slice())));
        s.push_str("</section>\n");
    }
    // (5) Pachinko: today's boards and pickers, unchanged.
    s.push_str(&panel_open(TABS[4]));
    s.push_str(&parts.pachinko);
    s.push_str("</section>\n");
    // (6) Details: today's headline card, person cards, heatmap and every table, unchanged.
    s.push_str(&panel_open(TABS[5]));
    s.push_str(&parts.headline);
    s.push_str(&parts.users);
    s.push_str(&parts.heatmap);
    if let Some(r) = rehearsal {
        s.push_str(&rehearsal_html_section(r));
    }
    s.push_str("<h1>Conditional Access coverage</h1>\n");
    s.push_str(&format!(
        "<p>Schema version {}.</p>\n",
        html_escape(&report.schema_version.to_string())
    ));
    s.push_str(
        "<p class=\"warn\">This report holds every user's sign-in name and group memberships: \
         treat it as sensitive directory data.</p>\n",
    );
    s.push_str(&format!(
        "<p>{}</p>\n",
        html_escape(crate::coverage::COMBINATION)
    ));
    s.push_str("<h2>Header</h2>\n<table>\n");
    for (k, v) in [
        ("users", h.users),
        ("enabled users", h.enabled_users),
        ("disabled accounts listed (in no bin)", h.disabled_accounts),
        ("policies mapped", h.policies),
        ("policies counted", h.counted_policies),
        (
            "report-only policies (never counted)",
            h.report_only_policies,
        ),
        ("disabled policies (not mapped)", h.disabled_policies),
        ("cases", h.cases),
        ("not-evaluated cells", h.not_evaluated_cells),
        (
            "pairs with a listed exception",
            h.pairs_with_listed_exception,
        ),
        (
            "activated pairs with a listed exception",
            h.activated_pairs_with_listed_exception,
        ),
        ("at-rest rows", h.at_rest_rows),
        ("activated rows", h.activated_rows),
    ] {
        s.push_str(&table_row(&[k.to_string(), v.to_string()], false));
    }
    s.push_str("</table>\n");
    if h.matrix_not_evaluated {
        s.push_str(
            "<p class=\"warn\">The users read is unavailable: the whole matrix is not \
             evaluated.</p>\n",
        );
    }
    if !report.notes.is_empty() {
        s.push_str("<h2>Not read</h2>\n<ul>\n");
        for n in &report.notes {
            s.push_str(&format!("<li>{}</li>\n", html_escape(n)));
        }
        s.push_str("</ul>\n");
    }
    s.push_str("<h2>Bins (enabled accounts only)</h2>\n<table>\n");
    s.push_str(&table_row(
        &[
            "rows",
            "count",
            "blocked",
            "MFA plus device",
            "MFA only",
            "device only",
            "nothing required",
            "not evaluated",
            "partly can't tell",
            "required, but this case cannot meet it",
        ]
        .map(String::from),
        true,
    ));
    s.push_str(&bins_rows("at rest", &report.bins.at_rest));
    s.push_str(&bins_rows("activated", &report.bins.activated));
    s.push_str("</table>\n");
    s.push_str("<h2>Policies</h2>\n<table>\n");
    s.push_str(&table_row(
        &["name", "id", "state", "counted"].map(String::from),
        true,
    ));
    for p in &report.policies {
        s.push_str(&table_row(
            &[
                p.name.clone(),
                p.id.clone(),
                serde_json::to_value(p.state)
                    .ok()
                    .and_then(|v| v.as_str().map(String::from))
                    .unwrap_or_default(),
                if p.counted { "yes" } else { "no" }.to_string(),
            ],
            false,
        ));
    }
    s.push_str("</table>\n");
    if !report.named_locations.is_empty() {
        s.push_str("<h2>Named locations</h2>\n<table>\n");
        for l in &report.named_locations {
            s.push_str(&table_row(&[l.display_name.clone(), l.id.clone()], false));
        }
        s.push_str("</table>\n");
    }
    // The outcome and state option values carry this library's serde names, so the script
    // compares them to the view rows' keys as opaque strings.
    let outcome_options: Vec<(String, &str)> = [
        PairOutcome::Blocked,
        PairOutcome::MfaPlusDevice,
        PairOutcome::MfaOnly,
        PairOutcome::DeviceOnly,
        PairOutcome::NothingRequired,
    ]
    .iter()
    .map(|o| (format!("outcomeKey={}", variant_key(o)), outcome_text(o)))
    .chain(std::iter::once((
        format!(
            "outcomeKey={}|{}",
            variant_key(&PairOutcome::NotEvaluated {
                policy_id: String::new(),
                condition: String::new(),
            }),
            variant_key(&PairOutcome::NotEvaluatedRead {
                policy_id: String::new(),
                because: Missing::Users,
            })
        ),
        "not evaluated",
    )))
    .chain(std::iter::once((
        format!(
            "outcomeKey={}",
            variant_key(&PairOutcome::Partly {
                decided: Box::new(PairOutcome::NothingRequired),
                also_if: Vec::new(),
            })
        ),
        "partly can't tell",
    )))
    .collect();
    let state_options: Vec<(String, &str)> = [
        (
            CellState::InScope {
                via: ScopePath::AllUsers,
            },
            "in scope",
        ),
        (
            CellState::Excluded {
                via: ScopePath::AllUsers,
                listed_exception: false,
                included_via: None,
            },
            "excluded",
        ),
        (CellState::NotInScope, "not in scope"),
        (
            CellState::InScopeWhenActivated {
                role_id: String::new(),
                role_name: String::new(),
            },
            "in scope only when activated",
        ),
        (
            CellState::NotEvaluated {
                because: Missing::Users,
            },
            "not evaluated",
        ),
    ]
    .iter()
    .map(|(st, text)| (format!("stateKey={}", state_key(st)), *text))
    .collect();
    let tables_start = s.len();
    s.push_str("<h2>Filter</h2>\n<div class=\"filters\">");
    s.push_str(&select("f-outcome", "outcome", &outcome_options, true));
    s.push_str(
        "<label>policy <select id=\"f-policy\"><option value=\"\">any</option></select></label>\
         <label>user <input id=\"f-user\" type=\"search\"></label>",
    );
    s.push_str(&select("f-state", "state", &state_options, false));
    s.push_str("</div>\n");
    s.push_str(
        "<noscript><p>The two tables below are drawn by the page's script; with scripts off, \
         outcomes.csv and matrix.csv hold every row.</p></noscript>\n",
    );
    s.push_str(
        "<h2>Users x cases</h2>\n<p id=\"outcomes-count\"></p>\n<p>Click a column to sort, a \
         row to open its trace.</p>\n<table id=\"outcomes-table\">\n<thead><tr>\
         <th>user</th><th>sign-in name</th><th>account</th><th>case</th><th>row</th>\
         <th>outcome</th><th>can be met</th><th>listed exception</th><th>trace</th>\
         </tr></thead>\n<tbody id=\"outcomes-body\"></tbody>\n</table>\n",
    );
    s.push_str(
        "<h2>Users x policies</h2>\n<p id=\"matrix-count\"></p>\n<table id=\"matrix-table\">\n\
         <thead><tr>\
         <th>user</th><th>sign-in name</th><th>account</th><th>policy</th><th>column</th>\
         <th>state</th><th>at rest</th><th>activated</th>\
         </tr></thead>\n<tbody id=\"matrix-body\"></tbody>\n</table>\n",
    );
    if let PageMode::Summary { index, .. } = mode {
        // The rows live on the class pages; the summary ends with their index.
        s.truncate(tables_start);
        s.push_str(index);
    }
    s.push_str("</section>\n");
    // The data: report.json as the command line writes it, and the coverage view, each in a
    // non-executable JSON script element, escaped so no value can close the element.
    if let Some(r) = rehearsal {
        let data = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
        s.push_str("<script type=\"application/json\" id=\"report-data\">");
        s.push_str(&script_json(&data));
        s.push_str("</script>\n");
    }
    let mut view = coverage_view_with_boards(rep.as_ref().unwrap_or(report), &ov.pachinko.index);
    if let Some(c) = &classed {
        // The matrix stays per account (accounts x policies is small); the rows are per class.
        let mut no_rows = report.clone();
        no_rows.outcomes.clear();
        no_rows.traces.clear();
        view["matrix"] = coverage_view(&no_rows)["matrix"].take();
        view["classes"] = class_members_view(report, c);
    }
    if let PageMode::Summary { .. } = mode {
        view["outcomes"] = json!([]);
        view["matrix"] = json!([]);
        view["traces"] = json!({});
        view["classes"] = json!([]);
    }
    view["overview"] = serde_json::to_value(&ov).unwrap_or_default();
    let view = view.to_string();
    s.push_str("<script type=\"application/json\" id=\"coverage-data\">");
    s.push_str(&script_json(&view));
    s.push_str("</script>\n<script>");
    s.push_str(SCRIPT);
    s.push_str("</script>\n</body>\n</html>\n");
    (s, board_index)
}

/// Each class's members, keyed by the account that stands for the class in the rows ("rep").
fn class_members_view(
    report: &CoverageReport,
    c: &crate::classes::ClassedOutcomes,
) -> serde_json::Value {
    let users: BTreeMap<&str, &UserEntry> =
        report.users.iter().map(|u| (u.id.as_str(), u)).collect();
    json!(c
        .classes
        .iter()
        .map(|class| {
            let members: Vec<_> = class
                .members
                .iter()
                .filter_map(|m| users.get(m.as_str()))
                .map(|u| {
                    json!({
                        "userId": u.id,
                        "user": u.display_name,
                        "name": u.user_principal_name,
                        "account": if u.account_enabled { "" } else { "disabled" },
                    })
                })
                .collect();
            json!({"id": class.id, "rep": class.members[0], "members": members})
        })
        .collect::<Vec<_>>())
}

/// The tabs, in order: (id, label). The first is selected on load.
pub const TABS: [(&str, &str); 6] = [
    ("fixes", "Fixes"),
    ("before-after", "Before / After"),
    ("people", "People"),
    ("policies", "Policies"),
    ("pachinko", "Pachinko"),
    ("details", "Details"),
];

/// The tab bar. It starts hidden (`hide`): with scripts off every panel is on the page in order
/// under its own heading, so there is nothing to switch. The script shows the bar.
fn tab_bar() -> String {
    let mut s =
        String::from("<div class=\"tabs hide\" role=\"tablist\" aria-label=\"Report tabs\">");
    for (i, (id, label)) in TABS.iter().enumerate() {
        s.push_str(&format!(
            "<button type=\"button\" role=\"tab\" id=\"tab-{id}\" aria-controls=\"panel-{id}\" \
             aria-selected=\"{}\" tabindex=\"{}\">{label}</button>",
            if i == 0 { "true" } else { "false" },
            if i == 0 { "0" } else { "-1" }
        ));
    }
    s.push_str("</div>\n");
    s
}

/// A panel's opening: the section and its plain heading. The caller closes it.
fn panel_open((id, label): (&str, &str)) -> String {
    format!(
        "<section class=\"panel\" id=\"panel-{id}\" role=\"tabpanel\" aria-labelledby=\"tab-{id}\" \
         tabindex=\"0\">\n<h2 class=\"panel-title\">{label}</h2>\n"
    )
}

/// The Fixes tab: the verdict, the fix list, who is affected, and what could not be read.
/// Static HTML from the library's view; every tenant string is escaped.
pub fn fixes_html(v: &overview::FixesView) -> String {
    let mut s = format!(
        "<section class=\"ov\" id=\"fx-verdict\"><p><span class=\"big oc-{}\">{} {}</span></p>\n",
        v.verdict_key,
        html_escape(v.symbol),
        html_escape(&v.verdict)
    );
    if !v.prompt.is_empty() {
        s.push_str(&format!(
            "<p class=\"lead\" id=\"fx-prompt\">{}</p>\n",
            html_escape(&v.prompt)
        ));
    }
    if !v.cant_tell.is_empty() {
        s.push_str(&format!(
            "<p class=\"lead\" id=\"fx-cant-tell\">{}</p>\n",
            html_escape(&v.cant_tell)
        ));
    }
    for n in &v.notes {
        s.push_str(&format!("<p>{}</p>\n", html_escape(n)));
    }
    if !v.not_read.is_empty() {
        s.push_str(&format!(
            "<p class=\"lead\" id=\"fx-notread\">{}</p>\n",
            html_escape(&v.not_read)
        ));
    }
    s.push_str("</section>\n");
    if !v.items.is_empty() {
        s.push_str(
            "<section class=\"ov\" id=\"fx-list\"><h3>To do before you turn these on</h3>\n\
             <p class=\"lead\">Each fix once, with everyone it unblocks. Fixes that unblock \
             someone first, then fixes that only remove a new sign-in prompt, then what needs a \
             look, then the blocks you intended.</p>\n<ol class=\"fixes\">\n",
        );
        for it in &v.items {
            s.push_str(&format!(
                "<li class=\"fixitem {}{}\"><h4>{}<span class=\"badge\">{}</span></h4>\n\
                 <p class=\"why\">Why: {}</p>\n<p class=\"why\">Policy: {}</p>\n<ul class=\"who\">\n",
                it.kind,
                if it.kind == "fix-first" && !it.unblocks {
                    " prompt-only"
                } else {
                    ""
                },
                html_escape(&it.title),
                html_escape(&it.badge),
                html_escape(&it.why),
                html_escape(&it.policy_name)
            ));
            for p in &it.people {
                s.push_str(&format!(
                    "<li><strong>{}</strong>: {}</li>\n",
                    html_escape(&p.user_name),
                    html_escape(&p.text)
                ));
            }
            s.push_str("</ul></li>\n");
        }
        s.push_str("</ol></section>\n");
    }
    if !v.who.is_empty() || !v.everyone_else.is_empty() {
        s.push_str(
            "<section class=\"ov\" id=\"fx-who\"><h3>Who is affected</h3>\n<table>\n<thead>",
        );
        s.push_str(&table_row(
            &[
                "Person".into(),
                "Sign-ins counted".into(),
                "Would be blocked".into(),
                "Would be asked for MFA".into(),
                "Can't tell".into(),
                "Items above".into(),
            ],
            true,
        ));
        s.push_str("</thead>\n<tbody>\n");
        for w in &v.who {
            s.push_str(&table_row(
                &[
                    w.user_name.clone(),
                    w.sign_ins.to_string(),
                    w.blocked.to_string(),
                    w.prompted.to_string(),
                    w.cant_tell.to_string(),
                    w.items_text.clone(),
                ],
                false,
            ));
        }
        if !v.everyone_else.is_empty() {
            s.push_str(&format!(
                "<tr class=\"else\"><td colspan=\"5\">{}</td></tr>\n",
                html_escape(&v.everyone_else)
            ));
        }
        s.push_str("</tbody></table>\n</section>\n");
    }
    s
}

/// The Policies tab: one row per report-only policy, what turning it on alone would hit. No
/// toggles, no combinations, no total row.
pub fn policies_html(rows: Option<&[overview::PolicyRow]>) -> String {
    let Some(rows) = rows else {
        return "<p>This report was built without sign-ins, so there is nothing to show here.</p>\n"
            .to_string();
    };
    let mut s = format!(
        "<p class=\"lead\">{} in report-only mode. Each row is that one policy turned on \
         by itself; a person hit by two policies appears in both rows, and the rows are never \
         added up.</p>\n<table id=\"pol-table\">\n<thead>",
        html_escape(&overview::plural(rows.len(), "policy is", "policies are"))
    );
    s.push_str(&table_row(
        &[
            "Policy".into(),
            "Turning it on alone would hit".into(),
            "Of which intended".into(),
            "Of which need a fix first".into(),
            "Of which need a look".into(),
        ],
        true,
    ));
    s.push_str("</thead>\n<tbody>\n");
    for row in rows {
        s.push_str(&table_row(
            &[
                row.policy_name.clone(),
                row.hit_text.clone(),
                row.intended.to_string(),
                row.fix_first.to_string(),
                row.needs_a_look.to_string(),
            ],
            false,
        ));
    }
    s.push_str("</tbody></table>\n");
    s
}

fn ending_cell(e: &overview::PathEnding) -> String {
    format!(
        "<td class=\"end st-{}\"><span class=\"sw oc-{}\">{}</span> {}</td>",
        e.state,
        e.key,
        html_escape(e.symbol),
        html_escape(&e.text)
    )
}

/// The Before / After tab: the summary line, the person filter and the no-change toggle (both
/// act on rows the library wrote), one row per observed path with Today and With-on, changed
/// rows first. Static HTML; the script only hides rows.
pub fn before_after_html(v: &overview::BeforeAfter) -> String {
    let mut s = format!(
        "<section class=\"ov\" id=\"ba-summary\"><p class=\"big-line\">{}</p>\n\
         <p class=\"lead\">A sign-in path is one person on one kind of device in one app through \
         one client, as actually seen in the sign-ins. Today is what the policies that are on \
         require now; the next column is what every report-only policy, turned on, would \
         require. \"Mixed\" means the sign-ins on that path end differently, and the row says \
         which field decides.</p>\n",
        html_escape(&v.summary)
    );
    if !v.rows.is_empty() {
        s.push_str(&format!(
            "<p id=\"ba-nochange\">{}</p>\n<p>{}</p>\n",
            html_escape(&v.no_change_text),
            html_escape(&v.not_seen_text)
        ));
        s.push_str(
            "<div class=\"filters\"><label>Person <select id=\"ba-person\">\
             <option value=\"\">everyone</option>",
        );
        for (id, name) in &v.people {
            s.push_str(&format!(
                "<option value=\"{}\">{}</option>",
                html_escape(id),
                html_escape(name)
            ));
        }
        s.push_str(&format!(
            "</select></label> <label><input type=\"checkbox\" id=\"ba-all\"> Show the {} \
             that do not change</label></div>\n",
            html_escape(&overview::plural(v.no_change_rows, "path", "paths"))
        ));
    } else if !v.not_seen_text.is_empty() {
        s.push_str(&format!("<p>{}</p>\n", html_escape(&v.not_seen_text)));
    }
    s.push_str("</section>\n");
    if v.rows.is_empty() {
        return s;
    }
    s.push_str("<table id=\"ba-table\">\n<thead>");
    s.push_str(&table_row(
        &[
            "Person".into(),
            "App".into(),
            "Device and client".into(),
            "Sign-ins".into(),
            "Today".into(),
            "With the report-only policies on".into(),
            "Fix".into(),
        ],
        true,
    ));
    s.push_str("</thead>\n<tbody id=\"ba-body\">\n");
    for r in &v.rows {
        s.push_str(&format!(
            "<tr class=\"path {}\" data-user=\"{}\"><td>{}</td><td>{}</td><td>{}</td><td>{}</td>{}{}<td>{}</td></tr>\n",
            if r.changed { "changed" } else { "same" },
            html_escape(&r.user_id),
            html_escape(&r.user_name),
            html_escape(&r.app_name),
            html_escape(&r.device_text),
            r.sign_ins,
            ending_cell(&r.today),
            ending_cell(&r.with_on),
            html_escape(if r.changed || !r.fix.is_empty() {
                &r.fix
            } else {
                ""
            })
        ));
    }
    s.push_str("</tbody></table>\n");
    s
}

/// The People tab: a person picker and the with-report-only toggle (both act on content the
/// library wrote), then one section per person with one tile per observed path, each tile
/// carrying both endings. Static HTML; the script only shows one person and one ending.
pub fn people_html(v: &overview::People) -> String {
    let mut s = String::from(
        "<section class=\"ov\" id=\"pp-pick\"><p class=\"lead\">Pick a person to see every way \
         they sign in. Green: signs in fine. Yellow: asked for MFA or a device check. Red: \
         blocked, with the fix. Grey: the tool can't tell, and says why. \"Sometimes\" means the \
         sign-ins on that path end differently.</p>\n<div class=\"filters\">\
         <label>Person <select id=\"pp-person\">",
    );
    for p in &v.persons {
        s.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            html_escape(&p.user_id),
            html_escape(&p.user_name)
        ));
    }
    s.push_str(
        "</select></label> <label><input type=\"checkbox\" id=\"pp-on\"> With the report-only \
         policies on</label></div>\n</section>\n",
    );
    if v.persons.is_empty() {
        s.push_str("<p>No enabled account and no sign-in: nobody to show.</p>\n");
    }
    for p in &v.persons {
        s.push_str(&format!(
            "<section class=\"person\" data-user=\"{}\"><h3>{}</h3>\n",
            html_escape(&p.user_id),
            html_escape(&p.user_name)
        ));
        if p.tiles.is_empty() {
            s.push_str(&format!(
                "<p class=\"tile st-grey none\">{}</p>\n",
                html_escape(&p.none_text)
            ));
        } else {
            s.push_str("<ul class=\"tiles\">\n");
            for t in &p.tiles {
                let side = |label: &str, cls: &str, e: &overview::PathEnding| {
                    format!(
                        "<div class=\"{cls} st-{}\"><span class=\"sw oc-{}\">{}</span> \
                         <span class=\"lbl\">{label}:</span> {}{}</div>",
                        e.state,
                        e.key,
                        html_escape(e.symbol),
                        html_escape(&e.text),
                        if e.mixed { " (sometimes)" } else { "" }
                    )
                };
                s.push_str(&format!(
                    "<li class=\"tile\"><h4>{}</h4><p class=\"sum\">{}</p>{}{}{}</li>\n",
                    html_escape(&t.title),
                    html_escape(&overview::plural(t.sign_ins, "sign-in", "sign-ins")),
                    side("Today", "today", &t.today),
                    side("With the report-only policies on", "withon", &t.with_on),
                    if t.fix.is_empty() {
                        String::new()
                    } else {
                        format!("<p class=\"fix\">Fix: {}</p>", html_escape(&t.fix))
                    }
                ));
            }
            s.push_str("</ul>\n");
        }
        s.push_str("</section>\n");
    }
    s
}

/// A filter select whose option values are already `field=value`; `cannot` adds the
/// "required, but this case cannot meet it" option, keyed on the can-be-met word.
fn select(id: &str, label: &str, options: &[(String, &str)], cannot: bool) -> String {
    let mut s = format!("<label>{label} <select id=\"{id}\"><option value=\"\">any</option>");
    for (value, text) in options {
        s.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            html_escape(value),
            html_escape(text)
        ));
    }
    if cannot {
        s.push_str(&format!(
            "<option value=\"{}\">required, but this case cannot meet it</option>",
            html_escape(&format!("canBeMet={MET_NO}"))
        ));
    }
    s.push_str("</select></label>");
    s
}

// ---------------------------------------------------------------------------------------------
// The rehearsal view.

/// The cause and fix columns of a group: the explanation's word, the row ids, the cause text and
/// the fix text (an ambiguous group lists every matching row, separated by ` | `).
fn explanation_cells(e: &Explanation) -> [String; 4] {
    match e {
        Explanation::Unexplained => [
            "unexplained".into(),
            String::new(),
            "no cause row matches this group".into(),
            "add a row to data/causes.toml, or investigate the group".into(),
        ],
        Explanation::Cause(c) => [
            e.word().into(),
            c.id.clone(),
            c.cause.clone(),
            c.fix.clone(),
        ],
        Explanation::Ambiguous { matches } => {
            let join = |f: fn(&CauseMatch) -> String| {
                matches.iter().map(f).collect::<Vec<_>>().join(" | ")
            };
            [
                "ambiguous".into(),
                join(|m| m.id.clone()),
                join(|m| m.cause.clone()),
                join(|m| m.fix.clone()),
            ]
        }
    }
}

fn opt_text(o: &Option<String>) -> String {
    o.clone().unwrap_or_else(|| "unknown".into())
}

fn tri(b: Option<bool>) -> String {
    match b {
        Some(true) => "true".into(),
        Some(false) => "false".into(),
        None => "unknown".into(),
    }
}

/// The columns of groups.csv, in order.
pub const GROUPS_CSV_HEADER: [&str; 24] = [
    "policyId",
    "policyName",
    "userId",
    "userName",
    "appId",
    "appName",
    "clientAppUsed",
    "interactive",
    "deviceCompliant",
    "deviceManaged",
    "trustType",
    "operatingSystem",
    "compliantNetwork",
    "signInRisk",
    "userRisk",
    "namedLocation",
    "signIns",
    "wouldBlock",
    "wouldChallenge",
    "firstSeen",
    "lastSeen",
    "explanation",
    "causeId",
    "cause",
];

fn group_fields(g: &Group) -> Vec<String> {
    let k = &g.key;
    let [word, ids, cause, fix] = explanation_cells(&g.explanation);
    vec![
        k.policy_id.clone(),
        k.policy_name.clone(),
        k.user_id.clone(),
        k.user_name.clone(),
        k.app_id.clone(),
        k.app_name.clone(),
        opt_text(&k.client_app_used),
        tri(k.interactive),
        tri(k.device.compliant),
        tri(k.device.managed),
        opt_text(&k.device.trust_type),
        opt_text(&k.device.operating_system),
        k.compliant_network.text().to_string(),
        k.sign_in_risk.text().to_string(),
        k.user_risk.text().to_string(),
        k.named_location.text().to_string(),
        g.sign_ins.to_string(),
        g.would_block.to_string(),
        g.would_challenge.to_string(),
        g.first_seen.clone(),
        g.last_seen.clone(),
        word,
        ids,
        cause,
        fix,
    ]
}

/// groups.csv: one line per group, in key order (so the same groups always give the same bytes),
/// every cell through the formula guard.
pub fn groups_csv(report: &RehearsalReport) -> String {
    let mut header: Vec<String> = GROUPS_CSV_HEADER.iter().map(|s| s.to_string()).collect();
    header.push("fix".into());
    let mut out = csv_line(&header);
    for g in &report.groups {
        out.push_str(&csv_line(&group_fields(g)));
    }
    out
}

/// report.json: the rehearsal report (it carries `schemaVersion`).
pub fn rehearsal_json(report: &RehearsalReport) -> String {
    let mut s = serde_json::to_string_pretty(report).unwrap_or_default();
    s.push('\n');
    s
}

/// The rehearsal section of the HTML report: the headline, the counts, the columns not read,
/// the report-only policies and the groups. Every tenant string is escaped.
pub fn rehearsal_html_section(report: &RehearsalReport) -> String {
    let r = &report.readiness;
    let mut s = String::new();
    s.push_str("<h1>Conditional Access rehearsal</h1>\n");
    s.push_str(&format!(
        "<p class=\"headline\"><strong>{}</strong></p>\n",
        html_escape(&r.headline())
    ));
    s.push_str(&format!(
        "<p>Sign-ins in the window: {}; with a report-only result that counts: {}; the read is \
         {}. Coverage: {}.</p>\n",
        report.sign_ins,
        report.counted_sign_ins,
        html_escape(&format!("{:?}", r.sign_ins_read).to_lowercase()),
        html_escape(&report.coverage)
    ));
    s.push_str("<h2>Counts</h2>\n<table>\n");
    for (k, v) in [
        ("days of data", r.days_of_data as usize),
        ("minimum days", r.minimum_days as usize),
        (
            "groups unexplained or ambiguous",
            r.unexplained_or_ambiguous,
        ),
        ("groups fix-first", r.fix_first),
        ("groups intended", r.intended),
    ] {
        s.push_str(&table_row(&[k.to_string(), v.to_string()], false));
    }
    s.push_str("</table>\n");
    if !report.not_read.is_empty() {
        s.push_str("<h2>Columns not read</h2>\n<table>\n");
        s.push_str(&table_row(&["column".into(), "why".into()], true));
        for n in &report.not_read {
            s.push_str(&table_row(&[n.column.clone(), n.why.clone()], false));
        }
        s.push_str("</table>\n");
    }
    s.push_str("<h2>Report-only policies</h2>\n<table>\n");
    s.push_str(&table_row(
        &[
            "policy".into(),
            "id".into(),
            "listed as report-only now".into(),
            "groups".into(),
            "would block".into(),
            "would challenge".into(),
        ],
        true,
    ));
    for p in &report.policies {
        s.push_str(&table_row(
            &[
                p.name.clone(),
                p.id.clone(),
                if p.listed { "yes" } else { "no" }.into(),
                p.groups.to_string(),
                p.would_block.to_string(),
                p.would_challenge.to_string(),
            ],
            false,
        ));
    }
    s.push_str("</table>\n");
    s.push_str(
        "<h2>Groups</h2>\n<div class=\"filters\">\
         <label>policy <select id=\"g-policy\"><option value=\"\">any</option></select></label>\
         <label>user <input id=\"g-user\" type=\"search\"></label>\
         <label>explanation <select id=\"g-explanation\"><option value=\"\">any</option>\
         </select></label></div>\n<p id=\"groups-count\"></p>\n\
         <p>Click a column to sort, a row to open it.</p>\n\
         <table id=\"groups-table\">\n<thead>",
    );
    let mut header: Vec<String> = GROUPS_CSV_HEADER.iter().map(|s| s.to_string()).collect();
    header.push("fix".into());
    s.push_str(&table_row(&header, true));
    s.push_str("</thead>\n<tbody id=\"groups-body\">\n");
    for g in &report.groups {
        s.push_str(&table_row(&group_fields(g), false));
    }
    s.push_str("</tbody>\n</table>\n");
    s
}

// ---------------------------------------------------------------------------------------------
// The overview layer (src/overview.rs computes it; this only writes it out).

fn swatch_span(sw: &Swatch) -> String {
    format!(
        "<span class=\"sw oc-{}\">{}</span>{}",
        sw.key,
        html_escape(sw.symbol),
        html_escape(sw.label)
    )
}

fn legend_html(swatches: &[Swatch]) -> String {
    let mut s = String::from("<ul class=\"legend\" aria-label=\"legend\">");
    for sw in swatches {
        s.push_str(&format!("<li>{}</li>", swatch_span(sw)));
    }
    s.push_str("</ul>\n");
    s
}

/// Text cut to `n` characters with an ellipsis (the full text goes in the element's title).
fn cut(text: &str, n: usize) -> String {
    if text.chars().count() <= n {
        text.to_string()
    } else {
        let mut t: String = text.chars().take(n.saturating_sub(1)).collect();
        t.push('\u{2026}');
        t
    }
}

const BOARD_W: usize = 760;
const PEG_STEP: usize = 46;
const PEG_TOP: usize = 64;

/// One Pachinko board as static SVG: the sign-in drops down the rail through one peg per policy
/// and lands in two endings. Every tenant string is escaped; nothing loads.
pub fn board_svg(b: &Board) -> String {
    let n = b.pegs.len();
    let endings_y = PEG_TOP + n * PEG_STEP + 6;
    let h = endings_y + 108;
    let mut s = format!(
        "<svg viewBox=\"0 0 {BOARD_W} {h}\" width=\"{BOARD_W}\" \
         height=\"{h}\" role=\"img\" aria-label=\"{}\">\n",
        html_escape(&format!(
            "Pachinko board: the sign-in through {} policies; as enforced today {}; with \
             report-only policies turned on {}",
            n, b.enforced.text, b.with_report_only.text
        ))
    );
    s.push_str(&format!(
        "<line class=\"rail\" x1=\"70\" y1=\"18\" x2=\"70\" y2=\"{}\"/>\n\
         <circle class=\"ball\" cx=\"70\" cy=\"18\" r=\"9\"/>\n\
         <text x=\"90\" y=\"23\" class=\"pname\">the sign-in</text>\n",
        endings_y
    ));
    for (i, p) in b.pegs.iter().enumerate() {
        let y = PEG_TOP + i * PEG_STEP;
        let sym = match p.verdict_key {
            "applies" => "\u{2714}",
            "undecided" => "?",
            _ => "\u{00b7}",
        };
        let full = format!("{} [{}]: {}; {}", p.policy, p.mode, p.verdict, p.reason);
        s.push_str(&format!(
            "<g><title>{}</title>\
             <circle class=\"peg peg-{k}\" cx=\"70\" cy=\"{y}\" r=\"12\"/>\
             <text class=\"pegsym pegsym-{k}\" x=\"70\" y=\"{}\" text-anchor=\"middle\">{sym}</text>\
             <text class=\"pname\" x=\"100\" y=\"{}\">{} [{}]</text>\
             <text class=\"preason\" x=\"100\" y=\"{}\">{}</text></g>\n",
            html_escape(&full),
            y + 5,
            y - 3,
            html_escape(&cut(&p.policy, 70)),
            html_escape(p.mode),
            y + 15,
            html_escape(&cut(&format!("{}: {}", p.verdict, p.reason), 105)),
            k = p.verdict_key,
        ));
    }
    if n == 0 {
        s.push_str(&format!(
            "<text class=\"preason\" x=\"100\" y=\"{}\">no enabled or report-only policy</text>\n",
            PEG_TOP
        ));
    }
    let boxes = [
        (40, "As enforced today", &b.enforced),
        (
            390,
            "With report-only policies turned on",
            &b.with_report_only,
        ),
    ];
    for (x, head, e) in boxes {
        // Line one: the symbol and the outcome; line two: the rest (the cannot-be-met phrase or
        // the not-evaluated detail), so nothing is cut short.
        let (first, second) = e.text.split_once(": ").unwrap_or((&e.text, ""));
        s.push_str(&format!(
            "<g><title>{}</title><text class=\"ehead\" x=\"{x}\" y=\"{}\">{}</text>\
             <rect class=\"oc-{}\" x=\"{x}\" y=\"{}\" width=\"330\" height=\"52\" rx=\"6\"/>\
             <text class=\"etext\" x=\"{}\" y=\"{}\">{} {}</text>\
             <text class=\"etext esub\" x=\"{}\" y=\"{}\">{}</text></g>\n",
            html_escape(&e.text),
            endings_y + 14,
            html_escape(head),
            e.key,
            endings_y + 22,
            x + 12,
            endings_y + 42,
            html_escape(e.symbol),
            html_escape(&cut(first, 42)),
            x + 12,
            endings_y + 62,
            html_escape(&cut(second, 54)),
        ));
    }
    if b.differs {
        s.push_str(&format!(
            "<text class=\"differs\" x=\"40\" y=\"{}\">Turning the report-only policies on \
             changes the outcome.</text>\n",
            endings_y + 96
        ));
    } else {
        s.push_str(&format!(
            "<text class=\"preason\" x=\"40\" y=\"{}\">The report-only policies would not change \
             the outcome.</text>\n",
            endings_y + 96
        ));
    }
    if b.disabled > 0 {
        s.push_str(&format!(
            "<text class=\"preason\" x=\"400\" y=\"{}\">{} disabled, not shown</text>\n",
            endings_y + 96,
            html_escape(&format!(
                "{} {}",
                b.disabled,
                if b.disabled == 1 {
                    "policy"
                } else {
                    "policies"
                }
            ))
        ));
    }
    s.push_str("</svg>\n");
    s
}

/// The overview: the headline card, the user cards, the heatmap and the Pachinko boards, every
/// value as the library wrote it. The boards are all pre-rendered; the first (worst) is shown
/// and the script only swaps which one is visible.
pub fn overview_html(ov: &Overview, report: &CoverageReport) -> String {
    let p = overview_parts(ov, report);
    format!(
        "<h1>Overview</h1>\n{}{}{}{}",
        p.headline, p.users, p.heatmap, p.pachinko
    )
}

/// The four overview sections, each a complete `<section class="ov">` element, so the page can
/// place them on different tabs.
pub struct OverviewParts {
    pub headline: String,
    pub users: String,
    pub heatmap: String,
    pub pachinko: String,
}

pub fn overview_parts(ov: &Overview, report: &CoverageReport) -> OverviewParts {
    overview_parts_linked(ov, report, None)
}

/// [`overview_parts`], with each heatmap cell that has a link (by account id and case id) drawn as a
/// plain link to it (the summary page's cells open their class page's board).
pub fn overview_parts_linked(
    ov: &Overview,
    report: &CoverageReport,
    links: Option<&BTreeMap<(String, String), String>>,
) -> OverviewParts {
    let mut s = String::new();
    // (1) The headline card.
    let h = &ov.headline;
    s.push_str(&format!(
        "<section class=\"ov\" id=\"ov-headline\"><h2>Ready to enforce?</h2>\
         <p><span class=\"big oc-{}\">{} {}</span></p>\n",
        h.verdict_key,
        html_escape(h.symbol),
        html_escape(&h.big)
    ));
    for line in &h.sentences {
        s.push_str(&format!("<p>{}</p>\n", html_escape(line)));
    }
    s.push_str("</section>\n");
    let headline = std::mem::take(&mut s);
    // (2) Who would be blocked, and how to fix it.
    s.push_str(
        "<section class=\"ov\" id=\"ov-users\"><h2>Who would be blocked, and how to fix it</h2>\n",
    );
    if ov.users.is_empty() {
        s.push_str(
            "<p class=\"lead\">Nobody: no sign-in in the window would have been blocked or \
             challenged by a report-only policy.</p>\n",
        );
    } else {
        s.push_str(&format!(
            "<p class=\"lead\">{} would be blocked or challenged when the report-only policies \
             are enforced; the most affected first. Each line is one app on one kind of device, \
             with the cause and the fix from the causes table.</p>\n<div class=\"cards\">\n",
            html_escape(&match ov.users.len() {
                1 => "1 account".to_string(),
                n => format!("{n} accounts"),
            })
        ));
        for c in &ov.users {
            s.push_str(&format!(
                "<article class=\"card\"><h3>{}</h3><p class=\"sum\">{}</p><ul>\n",
                html_escape(&c.user_name),
                html_escape(&c.summary)
            ));
            for it in &c.items {
                s.push_str(&format!(
                    "<li><strong>{}</strong> on {}<span class=\"word\">{}</span><br>\
                     policy {}: {} would block, {} would challenge, {} sign-ins<br>\
                     {}<span class=\"fix\">Fix: {}</span></li>\n",
                    html_escape(&it.app),
                    html_escape(&it.device),
                    html_escape(&it.word),
                    html_escape(&it.policy),
                    it.would_block,
                    it.would_challenge,
                    it.sign_ins,
                    html_escape(&it.cause),
                    html_escape(&it.fix)
                ));
            }
            s.push_str("</ul></article>\n");
        }
        s.push_str("</div>\n");
    }
    s.push_str("</section>\n");
    let users = std::mem::take(&mut s);
    // (3) The heatmap.
    let hm = &ov.heatmap;
    s.push_str(
        "<section class=\"ov\" id=\"ov-heatmap\"><h2>Coverage by account and kind of sign-in</h2>\
         <p class=\"lead\">Enabled accounts (rows) against kinds of sign-in (columns): each cell is \
         the weakest at-rest outcome over that column's cases. The weakest rows come first. \
         Click or press Enter on a cell to open its Pachinko board below.</p>\n",
    );
    s.push_str(&legend_html(&hm.legend));
    s.push_str("<table class=\"heat\" id=\"heatmap\"><thead><tr><th>account</th>");
    for g in &hm.groups {
        s.push_str(&format!(
            "<th class=\"rot\" title=\"{}\">{}</th>",
            html_escape(&g.case_ids.join("\n")),
            html_escape(&g.label)
        ));
    }
    s.push_str("</tr></thead><tbody>\n");
    for r in &hm.rows {
        s.push_str(&format!(
            "<tr><th title=\"{}\">{}</th>",
            html_escape(&r.name),
            html_escape(&r.user)
        ));
        for c in &r.cells {
            let inner = format!(
                "<span aria-hidden=\"true\">{}</span> {}",
                html_escape(c.symbol),
                html_escape(c.short)
            );
            let inner = match links.and_then(|l| l.get(&(r.user_id.clone(), c.case_id.clone()))) {
                Some(href) => format!("<a href=\"{}\">{inner}</a>", html_escape(href)),
                None => inner,
            };
            s.push_str(&format!(
                "<td class=\"oc oc-{}\" tabindex=\"0\" data-user=\"{}\" data-case=\"{}\" \
                 title=\"{}\">{inner}</td>",
                c.key,
                html_escape(&r.user_id),
                html_escape(&c.case_id),
                html_escape(&format!("{}\n{}", c.label, c.detail)),
            ));
        }
        s.push_str("</tr>\n");
    }
    s.push_str("</tbody></table>\n</section>\n");
    let heatmap = std::mem::take(&mut s);
    // (4) The Pachinko boards.
    let p = &ov.pachinko;
    s.push_str(
        "<section class=\"ov\" id=\"ov-pachinko\"><h2>Pachinko: one sign-in through every policy</h2>\
         <p class=\"lead\">Pick an account and a case. The sign-in drops down the rail; each peg is \
         one policy, on or report-only, with whether it applies and why. It lands in two endings: \
         the outcome as enforced today, and the outcome if the report-only policies were turned \
         on.</p>\n",
    );
    s.push_str(&format!(
        "<p id=\"p-count\">{}</p>\n",
        html_escape(&format!(
            "{} of {} boards embedded (the weakest first; the page embeds at most {}).",
            p.boards_embedded, p.boards_total, p.cap
        ))
    ));
    // The initial selection: the first outcome row that lands on the worst board.
    let first = report.outcomes.iter().find(|r| {
        p.index
            .get(&format!("{}|{}", r.trace, r.case_id))
            .is_some_and(|i| *i == 0)
    });
    let (init_user, init_case) = first
        .map(|r| {
            (
                r.user_id.as_str(),
                format!(
                    "{}|{}",
                    r.case_id,
                    if r.activated { "activated" } else { "at rest" }
                ),
            )
        })
        .unwrap_or_default();
    s.push_str("<div class=\"pick-row\"><label>account <select id=\"p-user\">");
    for u in report.users.iter().filter(|u| u.account_enabled) {
        s.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            html_escape(&u.id),
            if u.id == init_user { " selected" } else { "" },
            html_escape(&u.display_name)
        ));
    }
    s.push_str("</select></label><label>case <select id=\"p-case\">");
    for r in report.outcomes.iter().filter(|r| r.user_id == init_user) {
        let row = if r.activated { "activated" } else { "at rest" };
        let value = format!("{}|{row}", r.case_id);
        s.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            html_escape(&value),
            if value == init_case { " selected" } else { "" },
            html_escape(&format!("{} ({row})", r.case_id))
        ));
    }
    s.push_str("</select></label></div>\n");
    s.push_str(&format!(
        "<p id=\"p-caption\"></p>\n<p id=\"p-missing\" class=\"hide\">{}</p>\n",
        html_escape(&format!(
            "This board is not embedded: the page holds the {} weakest of {} boards. The trace \
             is in the Users x cases table below.",
            p.boards_embedded, p.boards_total
        ))
    ));
    s.push_str(&legend_html(&hm.legend));
    s.push_str("<div id=\"boards\">\n");
    for b in &p.boards {
        s.push_str(&format!(
            "<div class=\"board\" id=\"board-{}\"{}>{}</div>\n",
            b.index,
            if b.index == 0 { "" } else { " hidden" },
            board_svg(b)
        ));
    }
    s.push_str("</div>\n</section>\n");
    OverviewParts {
        headline,
        users,
        heatmap,
        pachinko: s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_guard_twins() {
        for bad in ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"] {
            assert!(
                csv_cell(bad).trim_start_matches('"').starts_with('\''),
                "{bad:?}"
            );
        }
        for ok in ["1", "a=b", "group x", ""] {
            assert_eq!(csv_cell(ok), ok);
        }
        assert_eq!(csv_cell("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("=a,\"b\""), "\"'=a,\"\"b\"\"\"");
    }

    #[test]
    fn html_and_script_escape_twins() {
        assert_eq!(
            html_escape("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
        assert_eq!(html_escape("plain"), "plain");
        let j = script_json("{\"n\":\"</script><img src=x onerror=alert(1)>&\"}");
        assert!(!j.contains('<') && !j.contains('>') && !j.contains('&'));
        assert!(j.contains("\\u003c/script\\u003e"));
        let back: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(back["n"], "</script><img src=x onerror=alert(1)>&");
    }
}
