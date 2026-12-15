//! Report builders for the coverage and rehearsal views. They return strings; a later command-line phase writes
//! the files. The CSV files hold the complete data; the HTML report only filters it.
//!
//! Every CSV cell gets the formula guard (a cell that starts with `=`, `+`, `-`, `@`, a tab or a
//! carriage return is prefixed with a single quote). The HTML report escapes every tenant string,
//! and the JSON it embeds in a `<script>` element escapes `<`, `>` and `&`.

use crate::coverage::{
    Activation, Bins, Cell, CellState, CoverageReport, Missing, PairOutcome, PolicyEntry,
    ScopePath, Trace, UserEntry,
};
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
    }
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
        _ => String::new(),
    }
}

fn can_be_met_parts(c: &Option<CanBeMet>) -> (&'static str, String) {
    let detail = |v: &CanBeMet| serde_json::to_string(v).unwrap_or_default();
    match c {
        None => ("", String::new()),
        Some(CanBeMet::Yes) => ("yes", String::new()),
        Some(v @ CanBeMet::No { .. }) => ("no", detail(v)),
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
.filters label{margin-right:1em}#trace{white-space:pre-wrap;border:1px solid #c8c8c8;padding:0.5em}\
tr.pick{cursor:pointer}tr.pick:hover{background:#eef4ff}";

/// The client-side filter. It reads the embedded data and renders with textContent only.
const SCRIPT: &str = r#"(function () {
  "use strict";
  var data = JSON.parse(document.getElementById("report-data").textContent);
  var users = {}, policies = {}, cases = {};
  data.users.forEach(function (u) { users[u.id] = u; });
  data.policies.forEach(function (p) { policies[p.id] = p; });
  data.cases.forEach(function (c) { cases[c.id] = c; });
  var LIMIT = 2000;
  function el(tag, text) {
    var e = document.createElement(tag);
    if (text !== undefined) { e.textContent = String(text); }
    return e;
  }
  function row(cells) {
    var tr = el("tr");
    cells.forEach(function (c) { tr.appendChild(el("td", c)); });
    return tr;
  }
  function pathText(p) {
    if (!p) { return ""; }
    switch (p.kind) {
      case "allUsers": return "all users";
      case "user": return "user";
      case "group": return "group " + p.name + (p.nested === false ? " (direct)" : p.nested === true ? " (nested)" : " (direct or nested: partial read)");
      case "role": return "role " + p.name + " (active)";
      case "guestType": return "guest type " + p.guestType;
    }
    return "";
  }
  function missingText(m) {
    switch (m.missing) {
      case "users": return "users";
      case "groupMembers": return "members of group " + m.groupName;
      case "activeRoles": return "active roles";
      case "eligibleRoles": return "eligible roles";
      case "member": return "member " + m.member;
    }
    return "";
  }
  function stateText(s) {
    if (!s) { return ""; }
    switch (s.state) {
      case "inScope": return "in scope via " + pathText(s.via);
      case "excluded": return "excluded via " + pathText(s.via) + (s.listedException ? " (listed exception)" : "") + (s.includedVia ? "; also included via " + pathText(s.includedVia) : "");
      case "notInScope": return "not in scope";
      case "inScopeWhenActivated": return "in scope only when role " + s.roleName + " is activated";
      case "notEvaluated": return "not evaluated: " + missingText(s.because);
    }
    return "";
  }
  var OUTCOME = { blocked: "blocked", mfaPlusDevice: "MFA plus device", mfaOnly: "MFA only", deviceOnly: "device only", nothingRequired: "nothing required" };
  function outcomeKey(o) {
    if (typeof o === "string") { return o; }
    return "notEvaluated";
  }
  function outcomeText(o) {
    if (typeof o === "string") { return OUTCOME[o] || o; }
    if (o.notEvaluated) { return "not evaluated: policy " + o.notEvaluated.policyId + ", " + o.notEvaluated.condition; }
    if (o.notEvaluatedRead) { return "not evaluated: policy " + o.notEvaluatedRead.policyId + ", read " + missingText(o.notEvaluatedRead.because); }
    return JSON.stringify(o);
  }
  function metText(m) {
    if (m === null || m === undefined) { return ""; }
    if (m === "yes") { return "yes"; }
    if (m.no) { return "no: policy " + m.no.policyId + ", " + JSON.stringify(m.no.control) + ", " + JSON.stringify(m.no.reason); }
    if (m.unknown) { return "unknown: " + m.unknown.path; }
    return JSON.stringify(m);
  }
  function resultText(r) {
    if (r === "disabled") { return "disabled"; }
    if (r.applies) { return "applies via " + JSON.stringify(r.applies.via) + "; grant " + JSON.stringify(r.applies.grant); }
    if (r.doesNotApply) {
      var d = r.doesNotApply;
      if (d.by === "exclusion") { return "does not apply: excluded (" + d.kind + ") " + d.id; }
      return "does not apply: " + d.condition + " is " + JSON.stringify(d.policyValue) + ", the case has " + JSON.stringify(d.caseValue);
    }
    if (r.notEvaluated) { return "not evaluated: " + r.notEvaluated.condition; }
    if (r.notEvaluatedRead) { return "not evaluated: read " + missingText(r.notEvaluatedRead.because); }
    return JSON.stringify(r);
  }
  function applies(trace, policyId) {
    return trace.policies.some(function (p) { return p.id === policyId && p.result.applies; });
  }
  var fOutcome = document.getElementById("f-outcome");
  var fPolicy = document.getElementById("f-policy");
  var fUser = document.getElementById("f-user");
  var fState = document.getElementById("f-state");
  data.policies.forEach(function (p) {
    var o = el("option", p.name + " (" + p.id + ")" + (p.counted ? "" : " [" + p.state + ", not counted]"));
    o.value = p.id;
    fPolicy.appendChild(o);
  });
  function userMatches(u, text) {
    if (!text) { return true; }
    return [u.id, u.displayName, u.userPrincipalName].some(function (s) { return String(s).toLowerCase().indexOf(text) >= 0; });
  }
  function showTrace(key) {
    var box = document.getElementById("trace");
    var t = data.traces[key];
    box.textContent = "";
    if (!t) { return; }
    box.appendChild(el("div", "trace " + key));
    box.appendChild(el("div", t.combination));
    var list = t.policies.slice().sort(function (a, b) {
      return a.name < b.name ? -1 : a.name > b.name ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    var table = el("table");
    table.appendChild(row(["policy", "id", "state", "counted", "user scope", "result"]));
    list.forEach(function (p) {
      table.appendChild(row([p.name, p.id, p.state, p.counted ? "yes" : "no", stateText(p.scope), resultText(p.result)]));
    });
    box.appendChild(table);
    box.appendChild(el("div", "combined: " + outcomeText(t.outcome)));
    box.appendChild(el("div", "can be met: " + metText(t.canBeMet)));
    if (t.alternative) { box.appendChild(el("div", "alternative: " + JSON.stringify(t.alternative))); }
  }
  function render() {
    var text = fUser.value.trim().toLowerCase();
    var outcome = fOutcome.value, policy = fPolicy.value, state = fState.value;
    var body = document.getElementById("outcomes-body");
    body.textContent = "";
    var shown = 0, matched = 0;
    data.outcomes.forEach(function (r) {
      var u = users[r.userId], t = data.traces[r.trace];
      if (!userMatches(u, text)) { return; }
      if (outcome) {
        var cannot = r.canBeMet && r.canBeMet.no;
        if (outcome === "cannotBeMet" ? !cannot : outcomeKey(r.outcome) !== outcome) { return; }
      }
      if (policy && !applies(t, policy)) { return; }
      matched += 1;
      if (shown >= LIMIT) { return; }
      shown += 1;
      var tr = row([u.displayName, u.userPrincipalName, u.accountEnabled ? "" : "disabled", r.caseId, r.activated ? "activated" : "at rest", outcomeText(r.outcome), metText(r.canBeMet), r.listedException ? "yes" : "", r.trace.slice(0, 12)]);
      tr.className = "pick";
      tr.addEventListener("click", function () { showTrace(r.trace); });
      body.appendChild(tr);
    });
    document.getElementById("outcomes-count").textContent = matched + " rows match; " + shown + " shown (the CSV holds every row)";
    var mbody = document.getElementById("matrix-body");
    mbody.textContent = "";
    var mshown = 0, mmatched = 0;
    data.matrix.forEach(function (m) {
      var u = users[m.userId];
      if (!userMatches(u, text)) { return; }
      m.cells.forEach(function (c) {
        if (policy && c.policyId !== policy) { return; }
        if (state && c.state.state !== state) { return; }
        mmatched += 1;
        if (mshown >= LIMIT) { return; }
        mshown += 1;
        var p = policies[c.policyId];
        mbody.appendChild(row([u.displayName, u.userPrincipalName, u.accountEnabled ? "" : "disabled", p.name, p.counted ? "" : p.state + ", not counted", stateText(c.state), stateText(c.atRest), c.activated.activated === "computed" ? stateText(c.activated.state) : c.activated.activated]));
      });
    });
    document.getElementById("matrix-count").textContent = mmatched + " cells match; " + mshown + " shown (the CSV holds every cell)";
  }
  [fOutcome, fPolicy, fState].forEach(function (f) { f.addEventListener("change", render); });
  fUser.addEventListener("input", render);
  render();
})();"#;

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
            b.cannot_be_met.to_string(),
        ],
        false,
    )
}

/// The self-contained HTML report: header counts, bins, a client-side filter and the traces.
pub fn report_html(report: &CoverageReport) -> String {
    let h = &report.header;
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    s.push_str("<title>Conditional Access coverage</title>\n");
    s.push_str(&format!("<style>{STYLE}</style>\n</head>\n<body>\n"));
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
    s.push_str(
        "<h2>Filter</h2>\n<div class=\"filters\">\
         <label>outcome <select id=\"f-outcome\"><option value=\"\">any</option>\
         <option value=\"blocked\">blocked</option>\
         <option value=\"mfaPlusDevice\">MFA plus device</option>\
         <option value=\"mfaOnly\">MFA only</option>\
         <option value=\"deviceOnly\">device only</option>\
         <option value=\"nothingRequired\">nothing required</option>\
         <option value=\"notEvaluated\">not evaluated</option>\
         <option value=\"cannotBeMet\">required, but this case cannot meet it</option>\
         </select></label>\
         <label>policy <select id=\"f-policy\"><option value=\"\">any</option></select></label>\
         <label>user <input id=\"f-user\" type=\"search\"></label>\
         <label>state <select id=\"f-state\"><option value=\"\">any</option>\
         <option value=\"inScope\">in scope</option>\
         <option value=\"excluded\">excluded</option>\
         <option value=\"notInScope\">not in scope</option>\
         <option value=\"inScopeWhenActivated\">in scope only when activated</option>\
         <option value=\"notEvaluated\">not evaluated</option>\
         </select></label></div>\n",
    );
    s.push_str(
        "<h2>Users x cases</h2>\n<p id=\"outcomes-count\"></p>\n<table>\n<thead><tr>\
         <th>user</th><th>sign-in name</th><th>account</th><th>case</th><th>row</th>\
         <th>outcome</th><th>can be met</th><th>listed exception</th><th>trace</th>\
         </tr></thead>\n<tbody id=\"outcomes-body\"></tbody>\n</table>\n\
         <h2>Trace</h2>\n<div id=\"trace\">Select a row to see its trace.</div>\n",
    );
    s.push_str(
        "<h2>Users x policies</h2>\n<p id=\"matrix-count\"></p>\n<table>\n<thead><tr>\
         <th>user</th><th>sign-in name</th><th>account</th><th>policy</th><th>column</th>\
         <th>state</th><th>at rest</th><th>activated</th>\
         </tr></thead>\n<tbody id=\"matrix-body\"></tbody>\n</table>\n",
    );
    let data = serde_json::to_string(report).unwrap_or_else(|_| "{}".into());
    s.push_str("<script type=\"application/json\" id=\"report-data\">");
    s.push_str(&script_json(&data));
    s.push_str("</script>\n<script>\n");
    s.push_str(SCRIPT);
    s.push_str("\n</script>\n</body>\n</html>\n");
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
    s.push_str("<h2>Groups</h2>\n<table>\n");
    let mut header: Vec<String> = GROUPS_CSV_HEADER.iter().map(|s| s.to_string()).collect();
    header.push("fix".into());
    s.push_str(&table_row(&header, true));
    for g in &report.groups {
        s.push_str(&table_row(&group_fields(g), false));
    }
    s.push_str("</table>\n");
    s
}

/// The coverage HTML report with the rehearsal section first, right after `<body>`.
pub fn report_html_with_rehearsal(
    coverage: &CoverageReport,
    rehearsal: &RehearsalReport,
) -> String {
    let html = report_html(coverage);
    let section = rehearsal_html_section(rehearsal);
    match html.find("<body>\n") {
        Some(i) => {
            let at = i + "<body>\n".len();
            format!("{}{}{}", &html[..at], section, &html[at..])
        }
        None => html,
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
