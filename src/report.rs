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
tr.detail dt{font-weight:bold}tr.detail dd{margin:0}.hide{display:none}";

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
        TraceResult::NotEvaluated { condition } => format!("not evaluated: {condition}"),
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
    let h = &report.header;
    let mut s = String::new();
    s.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    s.push_str(&csp_meta(SCRIPT, STYLE));
    s.push_str("<title>Pachinko \u{2014} CA Rehearsal</title>\n");
    s.push_str(&format!("<style>{STYLE}</style>\n</head>\n<body>\n"));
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
    // The data: report.json as the command line writes it, and the coverage view, each in a
    // non-executable JSON script element, escaped so no value can close the element.
    if let Some(r) = rehearsal {
        let data = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
        s.push_str("<script type=\"application/json\" id=\"report-data\">");
        s.push_str(&script_json(&data));
        s.push_str("</script>\n");
    }
    let view = coverage_view(report).to_string();
    s.push_str("<script type=\"application/json\" id=\"coverage-data\">");
    s.push_str(&script_json(&view));
    s.push_str("</script>\n<script>");
    s.push_str(SCRIPT);
    s.push_str("</script>\n</body>\n</html>\n");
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
