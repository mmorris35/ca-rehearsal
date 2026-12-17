//! The coverage view: twins for every cell state, the outcome map, the bins, the trace keys and
//! the report builders, plus a replay test against a pinned report. Synthetic tenants only.

use ca_rehearsal::coverage::{
    canonical_json, coverage, Activation, CellState, CoverageReport, Missing, PairOutcome,
    ScopePath, TenantSnapshot, TraceResult, COMBINATION, ELIGIBLE_NOT_READ,
};
use ca_rehearsal::report::{
    describe, matrix_csv, outcomes_csv, report_html, report_json, traces_json,
};
use ca_rehearsal::{
    parse_cases, Alternative, CanBeMet, CaseSpec, EvaluateOptions, NotApplying, StrengthCatalog,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const U1: &str = "00000000-0000-4000-8000-000000000501";
const U2: &str = "00000000-0000-4000-8000-000000000502";
const U3: &str = "00000000-0000-4000-8000-000000000503";
const G1: &str = "00000000-0000-4000-8000-000000000601";
const R1: &str = "00000000-0000-4000-8000-000000000701";
const P1: &str = "00000000-0000-4000-8000-000000000801";
const P2: &str = "00000000-0000-4000-8000-000000000802";
const L1: &str = "00000000-0000-4000-8000-000000000901";

const BROWSER_CASE: &str = "[[case]]\ndevice = \"unmanaged\"\nplatform = \"windows\"\n\
client = \"browser\"\nnetwork = \"other\"\napplication = \"All\"\n";

fn cases(text: &str) -> Vec<CaseSpec> {
    parse_cases(text).unwrap()
}

fn policy(id: &str, name: &str, users: Value, grant: &[&str]) -> Value {
    json!({
        "id": id,
        "displayName": name,
        "state": "enabled",
        "conditions": {
            "users": users,
            "applications": {"includeApplications": ["All"]},
            "clientAppTypes": ["all"]
        },
        "grantControls": {"operator": "OR", "builtInControls": grant}
    })
}

fn user(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "displayName": name,
        "userPrincipalName": format!("{}@example.test", name.to_lowercase().replace(' ', ".")),
        "userType": "Member",
        "externalUserState": null,
        "accountEnabled": true
    })
}

fn group(id: &str, name: &str, members: &[&str], direct: &[&str], read: &str) -> Value {
    json!({"id": id, "displayName": name, "members": members, "directMembers": direct, "read": read})
}

fn snapshot(policies: Vec<Value>, users: Vec<Value>, extra: Value) -> TenantSnapshot {
    let mut s = json!({
        "policies": policies,
        "users": users,
        "reads": {"users": "complete", "activeRoles": "complete", "eligibleRoles": "complete"}
    });
    if let (Some(map), Value::Object(e)) = (s.as_object_mut(), extra) {
        for (k, v) in e {
            map.insert(k, v);
        }
    }
    serde_json::from_value(s).unwrap()
}

fn run(s: &TenantSnapshot, c: &[CaseSpec]) -> CoverageReport {
    coverage(s, c, &StrengthCatalog::new(), &EvaluateOptions::new())
}

fn cell<'a>(r: &'a CoverageReport, user: &str, policy: &str) -> &'a ca_rehearsal::coverage::Cell {
    r.matrix
        .iter()
        .find(|m| m.user_id == user)
        .and_then(|m| m.cells.iter().find(|c| c.policy_id == policy))
        .unwrap()
}

fn rows<'a>(r: &'a CoverageReport, user: &str) -> Vec<&'a ca_rehearsal::coverage::OutcomeRow> {
    r.outcomes.iter().filter(|o| o.user_id == user).collect()
}

#[test]
fn direct_user_include_twin() {
    let s = snapshot(
        vec![policy(
            P1,
            "Direct",
            json!({"includeUsers": [U1]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One"), user(U2, "Blake Two")],
        json!({}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert_eq!(
        cell(&r, U1, P1).state,
        CellState::InScope {
            via: ScopePath::User
        }
    );
    assert_eq!(describe(&cell(&r, U1, P1).state), "in scope via user");
    assert_eq!(cell(&r, U2, P1).state, CellState::NotInScope);
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::MfaOnly);
    assert_eq!(rows(&r, U2)[0].outcome, PairOutcome::NothingRequired);
}

#[test]
fn nested_group_include_twin() {
    // U2 is in G1 through a group inside a group inside G1 (two levels); U1 is a direct member.
    let s = snapshot(
        vec![policy(
            P1,
            "Group",
            json!({"includeGroups": [G1]}),
            &["mfa"],
        )],
        vec![
            user(U1, "Avery One"),
            user(U2, "Blake Two"),
            user(U3, "Casey Three"),
        ],
        json!({"groups": [group(G1, "Readers", &[U1, U2], &[U1], "complete")]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert_eq!(
        describe(&cell(&r, U1, P1).state),
        "in scope via group Readers (direct)"
    );
    assert_eq!(
        describe(&cell(&r, U2, P1).state),
        "in scope via group Readers (nested)"
    );
    assert_eq!(cell(&r, U3, P1).state, CellState::NotInScope);
    assert_eq!(rows(&r, U2)[0].outcome, PairOutcome::MfaOnly);
}

#[test]
fn exclude_wins_over_include_and_keeps_the_include_path() {
    let users = json!({"includeUsers": [U1], "excludeGroups": [G1]});
    let s = snapshot(
        vec![policy(P1, "Both", users, &["mfa"])],
        vec![user(U1, "Avery One")],
        json!({"groups": [group(G1, "Out", &[U1], &[U1], "complete")]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    match &cell(&r, U1, P1).state {
        CellState::Excluded {
            via: ScopePath::Group { id, .. },
            listed_exception: false,
            included_via: Some(ScopePath::User),
        } => assert_eq!(id, G1),
        other => panic!("{other:?}"),
    }
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::NothingRequired);
    // Twin: without the exclusion the same user is in scope.
    let s = snapshot(
        vec![policy(P1, "Both", json!({"includeUsers": [U1]}), &["mfa"])],
        vec![user(U1, "Avery One")],
        json!({}),
    );
    assert!(matches!(
        cell(&run(&s, &cases(BROWSER_CASE)), U1, P1).state,
        CellState::InScope { .. }
    ));
}

#[test]
fn listed_exception_twin() {
    let users = json!({"includeUsers": ["All"], "excludeUsers": [U1]});
    let listed = snapshot(
        vec![policy(P1, "All", users.clone(), &["mfa"])],
        vec![user(U1, "Avery One")],
        json!({"exceptions": [U1]}),
    );
    let r = run(&listed, &cases(BROWSER_CASE));
    assert_eq!(
        describe(&cell(&r, U1, P1).state),
        "excluded via user (listed exception)"
    );
    assert!(rows(&r, U1)[0].listed_exception);
    assert_eq!(r.header.pairs_with_listed_exception, 1);
    // Listed exceptions are counted in the bins like any other pair.
    assert_eq!(r.bins.at_rest.nothing_required, 1);
    let unlisted = snapshot(
        vec![policy(P1, "All", users, &["mfa"])],
        vec![user(U1, "Avery One")],
        json!({}),
    );
    let r = run(&unlisted, &cases(BROWSER_CASE));
    assert_eq!(describe(&cell(&r, U1, P1).state), "excluded via user");
    assert!(!rows(&r, U1)[0].listed_exception);
    assert_eq!(r.header.pairs_with_listed_exception, 0);
}

fn role_snapshot(kind: &str, eligible_read: &str) -> TenantSnapshot {
    let mut s = snapshot(
        vec![policy(
            P1,
            "Admins",
            json!({"includeRoles": [R1]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One"), user(U2, "Blake Two")],
        json!({
            "roles": [{"templateId": R1, "displayName": "Directory Writer"}],
            "roleAssignments": [{"principalId": U1, "roleTemplateId": R1, "kind": kind}]
        }),
    );
    s.reads.eligible_roles = serde_json::from_value(json!(eligible_read)).unwrap();
    s
}

#[test]
fn eligible_only_role_twin() {
    let r = run(&role_snapshot("eligible", "complete"), &cases(BROWSER_CASE));
    let c = cell(&r, U1, P1);
    assert_eq!(c.at_rest, CellState::NotInScope);
    assert_eq!(
        describe(&c.state),
        "in scope only when role Directory Writer is activated"
    );
    assert!(matches!(
        &c.activated,
        Activation::Computed {
            state: CellState::InScope {
                via: ScopePath::Role { .. }
            }
        }
    ));
    let u1 = rows(&r, U1);
    assert_eq!(u1.len(), 2);
    assert!(!u1[0].activated && u1[1].activated);
    assert_eq!(u1[0].outcome, PairOutcome::NothingRequired);
    assert_eq!(u1[1].outcome, PairOutcome::MfaOnly);
    // U2 holds no eligible role: one row.
    assert_eq!(rows(&r, U2).len(), 1);
    assert_eq!(r.bins.at_rest.rows, 2);
    assert_eq!(r.bins.activated.rows, 1);
    // Twin: the same role held as active is in scope at rest, with no activated row.
    let r = run(&role_snapshot("active", "complete"), &cases(BROWSER_CASE));
    assert_eq!(
        describe(&cell(&r, U1, P1).state),
        "in scope via role Directory Writer (active)"
    );
    assert_eq!(rows(&r, U1).len(), 1);
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::MfaOnly);
}

#[test]
fn eligible_read_unavailable_leaves_at_rest_decided() {
    let r = run(
        &role_snapshot("eligible", "unavailable"),
        &cases(BROWSER_CASE),
    );
    let c = cell(&r, U1, P1);
    assert_eq!(c.state, CellState::NotInScope);
    assert_eq!(c.at_rest, CellState::NotInScope);
    assert_eq!(c.activated, Activation::NotComputed);
    assert!(r.notes.iter().any(|n| n == ELIGIBLE_NOT_READ));
    assert_eq!(r.header.activated_rows, 0);
    assert_eq!(r.bins.activated.rows, 0);
    // Every at-rest outcome is decided.
    assert!(r.outcomes.iter().all(|o| !o.outcome.is_not_evaluated()));
    assert_eq!(r.header.not_evaluated_cells, 0);
}

#[test]
fn partial_membership_read_gives_not_evaluated() {
    let users = json!({"includeUsers": ["All"], "excludeGroups": [G1]});
    let make = |read: &str| {
        snapshot(
            vec![policy(P1, "All but G1", users.clone(), &["mfa"])],
            vec![user(U1, "Avery One"), user(U2, "Blake Two")],
            json!({"groups": [group(G1, "Exempt", &[U2], &[U2], read)]}),
        )
    };
    let r = run(&make("partial"), &cases(BROWSER_CASE));
    // U1 is absent from a partially read excluded group: not evaluated, naming the read.
    let missing = Missing::GroupMembers {
        group_id: G1.into(),
        group_name: "Exempt".into(),
    };
    assert_eq!(
        cell(&r, U1, P1).state,
        CellState::NotEvaluated {
            because: missing.clone()
        }
    );
    assert_eq!(
        rows(&r, U1)[0].outcome,
        PairOutcome::NotEvaluatedRead {
            policy_id: P1.into(),
            because: missing
        }
    );
    assert_eq!(rows(&r, U1)[0].can_be_met, None);
    // U2 is in what was read: excluded, decided.
    assert!(matches!(cell(&r, U2, P1).state, CellState::Excluded { .. }));
    assert_eq!(rows(&r, U2)[0].outcome, PairOutcome::NothingRequired);
    assert_eq!(r.header.not_evaluated_cells, 1);
    assert_eq!(r.bins.at_rest.not_evaluated, 1);
    // Twin: the complete read decides U1.
    let r = run(&make("complete"), &cases(BROWSER_CASE));
    assert!(matches!(cell(&r, U1, P1).state, CellState::InScope { .. }));
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::MfaOnly);
}

#[test]
fn partial_read_does_not_matter_when_a_condition_fails() {
    // The policy targets legacy clients only; for a browser case membership can't change it.
    let mut p = policy(
        P1,
        "Legacy",
        json!({"includeUsers": ["All"], "excludeGroups": [G1]}),
        &["block"],
    );
    p["conditions"]["clientAppTypes"] = json!(["exchangeActiveSync", "other"]);
    let s = snapshot(
        vec![p],
        vec![user(U1, "Avery One")],
        json!({"groups": [group(G1, "Exempt", &[], &[], "partial")]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert!(matches!(
        cell(&r, U1, P1).state,
        CellState::NotEvaluated { .. }
    ));
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::NothingRequired);
}

#[test]
fn direct_exclude_plus_partial_group_read_stays_excluded_via_user() {
    let users = json!({"includeUsers": ["All"], "excludeUsers": [U1], "excludeGroups": [G1]});
    let s = snapshot(
        vec![policy(P1, "All", users, &["mfa"])],
        vec![user(U1, "Avery One")],
        json!({"groups": [group(G1, "Exempt", &[], &[], "partial")]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert_eq!(describe(&cell(&r, U1, P1).state), "excluded via user");
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::NothingRequired);
}

fn guest(id: &str, user_type: Option<&str>, state: Option<&str>) -> Value {
    json!({
        "id": id, "displayName": "Guest", "userPrincipalName": format!("{id}@example.test"),
        "userType": user_type, "externalUserState": state, "accountEnabled": true
    })
}

#[test]
fn guest_type_include_and_unresolvable_guest_kind() {
    let users = json!({
        "includeGuestsOrExternalUsers": {
            "guestOrExternalUserTypes": "b2bCollaborationGuest,b2bCollaborationMember",
            "externalTenants": {"@odata.type": "#microsoft.graph.conditionalAccessAllExternalTenants", "membershipKind": "all"}
        }
    });
    let s = snapshot(
        vec![policy(P1, "Guests", users, &["mfa"])],
        vec![
            guest(U1, Some("Guest"), Some("Accepted")),
            guest(U2, Some("Guest"), None),
            user(U3, "Casey Three"),
        ],
        json!({}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert_eq!(
        describe(&cell(&r, U1, P1).state),
        "in scope via guest type b2bCollaborationGuest"
    );
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::MfaOnly);
    // userType Guest, never invited: a local guest or a self-service sign-up; the users read
    // can't tell which.
    assert_eq!(describe(&cell(&r, U2, P1).state), "not evaluated: users");
    assert_eq!(
        rows(&r, U2)[0].outcome,
        PairOutcome::NotEvaluatedRead {
            policy_id: P1.into(),
            because: Missing::Users
        }
    );
    assert_eq!(cell(&r, U3, P1).state, CellState::NotInScope);
}

#[test]
fn nothing_required_trace_lists_every_policy_with_its_reason() {
    let mut legacy = policy(P2, "Legacy", json!({"includeUsers": ["All"]}), &["block"]);
    legacy["conditions"]["clientAppTypes"] = json!(["exchangeActiveSync", "other"]);
    let s = snapshot(
        vec![
            policy(
                P1,
                "Everyone else",
                json!({"includeUsers": ["All"], "excludeUsers": [U1]}),
                &["mfa"],
            ),
            legacy,
        ],
        vec![user(U1, "Avery One")],
        json!({}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    let row = rows(&r, U1)[0];
    assert_eq!(row.outcome, PairOutcome::NothingRequired);
    let trace = &r.traces[&row.trace];
    assert_eq!(trace.policies.len(), 2);
    let p1 = trace.policies.iter().find(|e| e.id == P1).unwrap();
    assert!(matches!(
        &p1.result,
        TraceResult::DoesNotApply(NotApplying::Exclusion { id, .. }) if id == U1
    ));
    let p2 = trace.policies.iter().find(|e| e.id == P2).unwrap();
    assert!(matches!(
        &p2.result,
        TraceResult::DoesNotApply(NotApplying::Condition { condition, .. })
            if condition == "conditions.clientAppTypes"
    ));
    // The trace is a set: it says the policies combine together, never an order.
    let text = serde_json::to_string(trace).unwrap().to_lowercase();
    for word in ["first", "then"] {
        assert!(
            !text
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w == word),
            "{word}"
        );
    }
    assert_eq!(trace.combination, COMBINATION);
}

#[test]
fn disabled_account_is_listed_and_not_counted() {
    let mut off = user(U2, "Blake Two");
    off["accountEnabled"] = json!(false);
    let s = snapshot(
        vec![policy(
            P1,
            "All",
            json!({"includeUsers": ["All"]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One"), off],
        json!({}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert_eq!(r.header.users, 2);
    assert_eq!(r.header.disabled_accounts, 1);
    assert!(r.users.iter().any(|u| u.id == U2 && !u.account_enabled));
    assert_eq!(rows(&r, U2).len(), 1);
    assert_eq!(r.bins.at_rest.rows, 1);
    assert!(outcomes_csv(&r).contains(U2));
    assert!(matrix_csv(&r).contains(U2));
}

#[test]
fn policy_order_does_not_change_the_trace_key() {
    let a = policy(P1, "A", json!({"includeUsers": ["All"]}), &["mfa"]);
    let b = policy(
        P2,
        "B",
        json!({"includeUsers": ["All"]}),
        &["compliantDevice"],
    );
    let users = vec![user(U1, "Avery One")];
    let one = run(
        &snapshot(vec![a.clone(), b.clone()], users.clone(), json!({})),
        &cases(BROWSER_CASE),
    );
    let two = run(
        &snapshot(vec![b, a], users, json!({})),
        &cases(BROWSER_CASE),
    );
    assert_eq!(one.outcomes, two.outcomes);
    assert_eq!(
        one.traces.keys().collect::<Vec<_>>(),
        two.traces.keys().collect::<Vec<_>>()
    );
    // The key is the sha256 of the canonical JSON.
    for (key, trace) in &one.traces {
        let canonical = canonical_json(&serde_json::to_value(trace).unwrap());
        assert_eq!(key, &ca_rehearsal::sha256::hex(canonical.as_bytes()));
    }
}

#[test]
fn bin_counts_equal_the_row_counts() {
    let mut legacy = policy(P2, "Legacy", json!({"includeUsers": ["All"]}), &["block"]);
    legacy["state"] = json!("enabledForReportingButNotEnforced");
    legacy["conditions"]["clientAppTypes"] = json!(["exchangeActiveSync", "other"]);
    let users = json!({
        "includeUsers": ["All"],
        "includeRoles": [R1],
        "excludeGuestsOrExternalUsers": {
            "guestOrExternalUserTypes": "internalGuest",
            "externalTenants": {"membershipKind": "all"}
        }
    });
    let s = snapshot(
        vec![
            policy(P1, "MFA or device", users, &["mfa", "compliantDevice"]),
            legacy,
        ],
        vec![
            user(U1, "Avery One"),
            user(U2, "Blake Two"),
            guest(U3, Some("Guest"), None),
        ],
        json!({
            "roles": [{"templateId": R1, "displayName": "Directory Writer"}],
            "roleAssignments": [{"principalId": U2, "roleTemplateId": R1, "kind": "eligible"}]
        }),
    );
    let all = ca_rehearsal::default_cases();
    assert_eq!(all.len(), 39);
    let r = run(&s, &all);
    for (bins, activated) in [(r.bins.at_rest, false), (r.bins.activated, true)] {
        let n = r
            .outcomes
            .iter()
            .filter(|o| o.activated == activated)
            .count();
        assert_eq!(bins.rows, n);
        assert_eq!(bins.total(), bins.rows);
    }
    assert_eq!(r.bins.at_rest.rows, 3 * 39);
    assert_eq!(r.bins.activated.rows, 39);
    // A legacy client facing "mfa OR compliantDevice" can't meet it, and no other accepted
    // control is available.
    let eas = r
        .outcomes
        .iter()
        .find(|o| o.user_id == U1 && o.case_id.contains("exchangeActiveSync"))
        .unwrap();
    assert_eq!(eas.outcome, PairOutcome::MfaOnly);
    assert!(matches!(eas.can_be_met, Some(CanBeMet::No { .. })));
    assert_eq!(
        r.traces[&eas.trace].alternative,
        Some(Alternative::NoneAvailable)
    );
    assert!(r.bins.at_rest.cannot_be_met >= 2);
    // U3's guest kind can't be resolved: every pair is not evaluated.
    assert!(rows(&r, U3).iter().all(|o| o.outcome.is_not_evaluated()));
    assert_eq!(r.bins.at_rest.not_evaluated, 39);
}

#[test]
fn named_location_needs_a_location_id() {
    let mut p = policy(
        P1,
        "Outside the office",
        json!({"includeUsers": ["All"]}),
        &["mfa"],
    );
    p["conditions"]["locations"] = json!({"includeLocations": ["All"], "excludeLocations": [L1]});
    let s = snapshot(
        vec![p],
        vec![user(U1, "Avery One")],
        json!({"namedLocations": [{"id": L1, "displayName": "Office", "isTrusted": true}]}),
    );
    let kind_only = BROWSER_CASE.replace("\"other\"", "\"trustedNamedLocation\"");
    let r = run(&s, &cases(&kind_only));
    assert_eq!(
        rows(&r, U1)[0].outcome,
        PairOutcome::Partly {
            decided: Box::new(PairOutcome::NothingRequired),
            also_if: vec![ca_rehearsal::AlsoIf {
                policy_id: P1.into(),
                condition: "conditions.locations.excludeLocations".into(),
                would: ca_rehearsal::Would::Require {
                    requirement: Box::new(ca_rehearsal::Outcome::MfaOnly)
                },
            }],
        }
    );
    let named = format!("{kind_only}location = \"{L1}\"\n");
    let r = run(&s, &cases(&named));
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::NothingRequired);
    let other = format!("{kind_only}location = \"00000000-0000-4000-8000-000000000902\"\n");
    assert_eq!(
        rows(&run(&s, &cases(&other)), U1)[0].outcome,
        PairOutcome::MfaOnly
    );
}

#[test]
fn csv_formula_guard_twin() {
    let name = "=cmd|' /C calc'!A0";
    let s = snapshot(
        vec![policy(
            P1,
            "Group",
            json!({"includeGroups": [G1]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One")],
        json!({"groups": [group(G1, name, &[U1], &[U1], "complete")]}),
    );
    let csv = matrix_csv(&run(&s, &cases(BROWSER_CASE)));
    assert!(csv.contains(",'=cmd|' /C calc'!A0,"), "{csv}");
    assert!(!csv.contains(",=cmd"));
    assert!(csv
        .lines()
        .flat_map(|l| l.split(','))
        .all(|c| !c.starts_with(['=', '+', '-', '@'])));
}

#[test]
fn html_escape_twin() {
    let script_group = "<script>alert(1)</script>";
    let script_policy = "</script><img src=x onerror=alert(1)>";
    let s = snapshot(
        vec![
            policy(P1, script_policy, json!({"includeGroups": [G1]}), &["mfa"]),
            policy(P2, "Plain", json!({"includeUsers": ["All"]}), &["mfa"]),
        ],
        vec![user(U1, "<b>Avery</b>")],
        json!({"groups": [group(G1, script_group, &[U1], &[U1], "complete")]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    let html = report_html(&r);
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("<img"));
    assert!(!html.contains("<b>Avery"));
    // Exactly the two script elements the report writes.
    assert_eq!(html.matches("<script").count(), 2);
    assert_eq!(html.matches("</script>").count(), 2);
    assert!(html.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"));
    // The embedded data still holds the names as they are.
    let start = html.find("id=\"coverage-data\">").unwrap() + "id=\"coverage-data\">".len();
    let end = start + html[start..].find("</script>").unwrap();
    let data: Value = serde_json::from_str(&html[start..end]).unwrap();
    assert!(data["policies"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["label"].as_str().unwrap().starts_with(script_policy)));
    // No external assets.
    for needle in ["src=\"http", "href=\"http", "<link", "src=\"//"] {
        assert!(!html.contains(needle), "{needle}");
    }
}

#[test]
fn json_and_report_carry_the_schema_version() {
    let s = snapshot(
        vec![policy(
            P1,
            "All",
            json!({"includeUsers": ["All"]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One")],
        json!({}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    let traces: Value = serde_json::from_str(&traces_json(&r)).unwrap();
    assert_eq!(traces["schemaVersion"], ca_rehearsal::SCHEMA_VERSION);
    assert_eq!(traces["traces"].as_object().unwrap().len(), r.traces.len());
    let full: Value = serde_json::from_str(&report_json(&r)).unwrap();
    assert_eq!(full["schemaVersion"], ca_rehearsal::SCHEMA_VERSION);
    assert!(report_html(&r).contains(&format!("Schema version {}.", ca_rehearsal::SCHEMA_VERSION)));
}

#[test]
fn report_only_policy_is_listed_and_never_counted() {
    let mut ro = policy(
        P2,
        "Trial block",
        json!({"includeUsers": ["All"]}),
        &["block"],
    );
    ro["state"] = json!("enabledForReportingButNotEnforced");
    let s = snapshot(vec![ro], vec![user(U1, "Avery One")], json!({}));
    let r = run(&s, &cases(BROWSER_CASE));
    assert_eq!(r.header.counted_policies, 0);
    assert_eq!(r.header.report_only_policies, 1);
    assert!(matches!(cell(&r, U1, P2).state, CellState::InScope { .. }));
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::NothingRequired);
    let entry = &r.traces[&rows(&r, U1)[0].trace].policies[0];
    assert!(!entry.counted);
    assert!(matches!(entry.result, TraceResult::Applies { .. }));
}

/// The pinned report for a committed synthetic snapshot.
#[test]
fn replay_pinned_report() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap();
    let snapshot: TenantSnapshot = serde_json::from_str(&read("coverage-snapshot.json")).unwrap();
    let cases = parse_cases(&read("coverage-cases.toml")).unwrap();
    let report = run(&snapshot, &cases);
    let got: Value = serde_json::from_str(&report_json(&report)).unwrap();
    let want: Value = serde_json::from_str(&read("coverage-report.json")).unwrap();
    assert!(
        got == want,
        "the report differs from tests/fixtures/coverage-report.json; got:\n{}",
        serde_json::to_string_pretty(&got).unwrap()
    );
}

// ---------------------------------------------------------------------------------------------
// P5a: cases from the tenant's named locations, roles through groups, and an unavailable users
// read.

const L2: &str = "00000000-0000-4000-8000-000000000902";

#[test]
fn location_cases_decide_a_policy_that_names_a_location() {
    let mut p = policy(
        P1,
        "Office only",
        json!({"includeUsers": ["All"]}),
        &["mfa"],
    );
    p["conditions"]["locations"] = json!({"includeLocations": [L1]});
    let s = snapshot(
        vec![p],
        vec![user(U1, "Avery One")],
        json!({"namedLocations": [
            {"@odata.type": "#microsoft.graph.ipNamedLocation", "id": L1,
             "displayName": "Office range", "isTrusted": true},
            {"@odata.type": "#microsoft.graph.countryNamedLocation", "id": L2,
             "displayName": "Home country", "countriesAndRegions": ["ZZ"]}
        ]}),
    );
    let tenant =
        ca_rehearsal::tenant_cases(&cases(BROWSER_CASE), &s.named_locations, true, 100).unwrap();
    let ids: Vec<&str> = tenant.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            format!("unmanaged/windows/browser/trustedNamedLocation/All/location={L1}"),
            format!("unmanaged/windows/browser/other/All/location={L2}"),
            "unmanaged/windows/browser/other/All/outsideNamedLocations".to_string(),
        ]
    );
    assert_eq!(tenant[1].countries, ["ZZ"]);
    let r = run(&s, &tenant);
    assert_eq!(r.header.cases, 3);
    let outcome = |case: &str| {
        r.outcomes
            .iter()
            .find(|o| o.case_id == case)
            .unwrap()
            .outcome
            .clone()
    };
    // In the named location the policy applies; elsewhere it does not. Never not evaluated.
    assert_eq!(outcome(ids[0]), PairOutcome::MfaOnly);
    assert_eq!(outcome(ids[1]), PairOutcome::NothingRequired);
    assert_eq!(outcome(ids[2]), PairOutcome::NothingRequired);
    assert_eq!(r.bins.at_rest.not_evaluated, 0);
    // The same policy against the default kind-only cases: can't tell whether it applies, so
    // nothing required unless it does (design delta v1 D2), never plain "nothing required".
    let r = run(&s, &cases(BROWSER_CASE));
    assert!(matches!(
        rows(&r, U1)[0].outcome,
        PairOutcome::Partly { .. }
    ));
}

fn group_role_snapshot(group_read: &str) -> TenantSnapshot {
    snapshot(
        vec![policy(
            P1,
            "Admins",
            json!({"includeRoles": [R1]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One"), user(U2, "Blake Two")],
        json!({
            "roles": [{"templateId": R1, "displayName": "Directory Writer"}],
            "groups": [group(G1, "Role holders", &[U1], &[U1], group_read)],
            "groupRoleAssignments": [
                {"principalId": G1, "roleTemplateId": R1, "kind": "active", "groupId": G1}
            ]
        }),
    )
}

#[test]
fn role_through_a_group_is_not_evaluated_until_confirmed() {
    let r = run(&group_role_snapshot("complete"), &cases(BROWSER_CASE));
    // U1 is in the role-holding group: not evaluated, naming the role.
    assert!(matches!(
        &cell(&r, U1, P1).state,
        CellState::NotEvaluated {
            because: Missing::RoleThroughGroup { .. }
        }
    ));
    assert!(rows(&r, U1)[0].outcome.is_not_evaluated());
    // U2 is not in the group (complete read): decided, not in scope.
    assert_eq!(cell(&r, U2, P1).state, CellState::NotInScope);
    assert_eq!(rows(&r, U2)[0].outcome, PairOutcome::NothingRequired);
    assert!(r
        .notes
        .contains(&ca_rehearsal::coverage::ROLES_THROUGH_GROUPS.to_string()));
    // A partial read of the group leaves U2 undecided too.
    let r = run(&group_role_snapshot("partial"), &cases(BROWSER_CASE));
    assert!(matches!(
        &cell(&r, U2, P1).state,
        CellState::NotEvaluated { .. }
    ));
}

#[test]
fn unavailable_users_read_marks_the_whole_matrix_not_evaluated() {
    let mut s = snapshot(
        vec![policy(
            P1,
            "All",
            json!({"includeUsers": ["All"]}),
            &["mfa"],
        )],
        vec![],
        json!({}),
    );
    s.reads.users = ca_rehearsal::coverage::ReadStatus::Unavailable;
    let r = run(&s, &cases(BROWSER_CASE));
    assert!(r.header.matrix_not_evaluated);
    assert_eq!(r.header.users, 0);
    assert_eq!(r.bins.at_rest.rows, 0);
    assert!(r
        .notes
        .contains(&ca_rehearsal::coverage::USERS_NOT_READ.to_string()));
    assert!(report_html(&r).contains("the whole matrix is not"));
    // A complete read never sets the flag (and the pinned report has no such member).
    s.reads.users = ca_rehearsal::coverage::ReadStatus::Complete;
    assert!(!run(&s, &cases(BROWSER_CASE)).header.matrix_not_evaluated);
}

#[test]
fn non_user_members_are_counted_in_the_notes() {
    let mut g = group(G1, "Mixed", &[U1], &[U1], "complete");
    g["nonUserMembersDropped"] = json!(2);
    let s = snapshot(
        vec![policy(
            P1,
            "Group",
            json!({"includeGroups": [G1]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One")],
        json!({"groups": [g]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    assert!(r
        .notes
        .iter()
        .any(|n| n.starts_with("group Mixed: 2 members that are not users")));
    assert_eq!(rows(&r, U1)[0].outcome, PairOutcome::MfaOnly);
}

// Design delta v1 D1, the real-tenant shape: MFA for all users and all applications except one, plus a
// user-risk policy no generated case can decide. Before the split, the all-applications case made
// the MFA policy "not apply" and every cell read not evaluated. After it, a sign-in to an
// application no policy names is MFA (plus the risk policy, can't tell), and a sign-in to the
// excluded application is nothing required (plus the risk policy, can't tell). No cell is not
// evaluated.
#[test]
fn an_mfa_policy_that_excludes_one_app_still_covers_every_other_app() {
    const X: &str = "00000000-0000-4000-8000-0000000000e1";
    let mut mfa = policy(
        P1,
        "Require MFA",
        json!({"includeUsers": ["All"]}),
        &["mfa"],
    );
    mfa["conditions"]["applications"] =
        json!({"includeApplications": ["All"], "excludeApplications": [X]});
    let mut risk = policy(P2, "Risk", json!({"includeUsers": ["All"]}), &["mfa"]);
    risk["conditions"]["userRiskLevels"] = json!(["high"]);
    let s = snapshot(vec![mfa, risk], vec![user(U1, "Avery One")], json!({}));
    let split = ca_rehearsal::split_all_applications(
        cases(BROWSER_CASE),
        &ca_rehearsal::excluded_applications(&s.policies),
        10_000,
    )
    .unwrap();
    assert_eq!(split.len(), 2);
    let r = run(&s, &split);
    let by_app = |app: &str| {
        let case = split.iter().find(|c| c.application == app).unwrap();
        r.outcomes
            .iter()
            .find(|o| o.case_id == case.id)
            .unwrap()
            .outcome
            .clone()
    };
    let risk_mfa = || {
        vec![ca_rehearsal::AlsoIf {
            policy_id: P2.into(),
            condition: "conditions.userRiskLevels".into(),
            would: ca_rehearsal::Would::Require {
                requirement: Box::new(ca_rehearsal::Outcome::MfaOnly),
            },
        }]
    };
    // The risk policy would add nothing on top of MFA, so the other-app cell is plain MFA.
    assert_eq!(
        by_app(ca_rehearsal::OTHER_APPLICATION),
        PairOutcome::MfaOnly
    );
    assert_eq!(
        by_app(X),
        PairOutcome::Partly {
            decided: Box::new(PairOutcome::NothingRequired),
            also_if: risk_mfa(),
        }
    );
    assert_eq!(r.bins.at_rest.not_evaluated, 0);
    assert_eq!(
        (r.bins.at_rest.mfa_only, r.bins.at_rest.partly_cant_tell),
        (1, 1)
    );
    // Positive control: the unsplit all-applications case still asks "is every application
    // covered?", which this tenant answers no: the MFA policy does not cover it.
    let r = run(&s, &cases(BROWSER_CASE));
    assert!(matches!(
        rows(&r, U1)[0].outcome,
        PairOutcome::Partly { .. }
    ));
}

// Risk-split design R1, the real-tenant shape: MFA for all users, plus a Microsoft-managed policy
// for high user risk whose grant (risk remediation) the matcher does not model. Each case is a
// what-if at one user-risk class from the read: below "high" the risk policy does not apply and the
// cell is decided (MFA only); at "high" it applies and its grant is named as not modelled.
#[test]
fn risk_is_a_case_dimension_so_a_risk_policy_decides_on_every_case() {
    let mfa = policy(
        P1,
        "Require MFA",
        json!({"includeUsers": ["All"]}),
        &["mfa"],
    );
    let mut risk = policy(
        P2,
        "Risk",
        json!({"includeUsers": ["All"]}),
        &["riskRemediation"],
    );
    risk["conditions"]["userRiskLevels"] = json!(["high"]);
    let s = snapshot(vec![mfa, risk], vec![user(U1, "Avery One")], json!({}));
    let user = ca_rehearsal::risk_classes(&s.policies, ca_rehearsal::RiskDimension::User);
    let sign_in = ca_rehearsal::risk_classes(&s.policies, ca_rehearsal::RiskDimension::SignIn);
    let split = ca_rehearsal::split_risk(cases(BROWSER_CASE), &user, &sign_in, 10_000).unwrap();
    assert_eq!(split.len(), 2);
    let r = run(&s, &split);
    let at = |class: &str| {
        let case = split
            .iter()
            .find(|c| c.id.ends_with(&format!("/userRisk={class}")))
            .unwrap();
        r.outcomes
            .iter()
            .find(|o| o.case_id == case.id)
            .unwrap()
            .outcome
            .clone()
    };
    assert_eq!(at("none+low+medium"), PairOutcome::MfaOnly);
    assert_eq!(
        at("high"),
        PairOutcome::Partly {
            decided: Box::new(PairOutcome::MfaOnly),
            also_if: vec![ca_rehearsal::AlsoIf {
                policy_id: P2.into(),
                condition: "grantControls.builtInControls".into(),
                would: ca_rehearsal::Would::NotKnown,
            }],
        }
    );
    // Not one cell is partly because of the risk condition itself.
    assert!(r.traces.values().all(|t| match &t.outcome {
        PairOutcome::Partly { also_if, .. } =>
            also_if.iter().all(|a| !a.condition.contains("RiskLevels")),
        _ => true,
    }));
    // Positive control: without the split the risk condition is undecided on the case.
    let r = run(&s, &cases(BROWSER_CASE));
    assert!(matches!(&rows(&r, U1)[0].outcome,
        PairOutcome::Partly { also_if, .. } if also_if[0].condition == "conditions.userRiskLevels"));
}

// Report paging design v4, C1: account classes are lossless, and normalise only the account's own
// identity (Via::User and the users condition's caseValue), never a policy's own lists.
#[test]
fn account_classes_expand_back_to_every_accounts_rows_and_traces() {
    use ca_rehearsal::classes::{account_classes, expand, THIS_ACCOUNT};
    const U4: &str = "00000000-0000-4000-8000-000000000504";
    const U5: &str = "00000000-0000-4000-8000-000000000505";
    const G2: &str = "00000000-0000-4000-8000-000000000602";
    const P3: &str = "00000000-0000-4000-8000-000000000803";
    // P1: MFA for U1 and U2 by id (Via::User), and for G1's members. P2: block for all users except
    // U3 by name and G1 and G2 by group. P3: MFA for G1's members, except U3 by name (U3 is not in
    // G1, so its users condition fails while the policy's list names it).
    let mut p1 = policy(
        P1,
        "MFA",
        json!({"includeUsers": [U1, U2], "includeGroups": [G1]}),
        &["mfa"],
    );
    p1["conditions"]["clientAppTypes"] = json!(["all"]);
    let p2 = policy(
        P2,
        "Block",
        json!({"includeUsers": ["All"], "excludeUsers": [U3], "excludeGroups": [G1, G2]}),
        &["block"],
    );
    let p3 = policy(
        P3,
        "MFA G1",
        json!({"includeGroups": [G1], "excludeUsers": [U3]}),
        &["mfa"],
    );
    let s = snapshot(
        vec![p1, p2, p3],
        vec![
            user(U1, "Avery One"),
            user(U2, "Blake Two"),
            user(U3, "Casey Three"),
            user(U4, "Drew Four"),
            user(U5, "Emery Five"),
        ],
        json!({"groups": [
            group(G1, "Staff", &[U4], &[U4], "complete"),
            group(G2, "Contractors", &[U5], &[U5], "complete")
        ]}),
    );
    let r = run(&s, &cases(BROWSER_CASE));
    let c = account_classes(&r).unwrap();
    // U1 and U2 differ only by their own ids (both included by id, both blocked): one class.
    // U3 is excluded from the block by name, U4 through the group: each its own class.
    let class_of = |u: &str| {
        c.classes
            .iter()
            .find(|k| k.members.iter().any(|m| m == u))
            .unwrap()
            .id
            .clone()
    };
    assert_eq!(class_of(U1), class_of(U2));
    assert_ne!(class_of(U3), class_of(U4));
    assert_ne!(class_of(U1), class_of(U3));
    // U3 (excluded by name) and U5 (excluded through G2) end the same way, for different reasons:
    // different classes, because the reason is in the trace.
    let rows_of = |u: &str| {
        r.outcomes
            .iter()
            .filter(|o| o.user_id == u)
            .map(|o| o.outcome.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(rows_of(U3), rows_of(U5));
    assert_ne!(class_of(U3), class_of(U5));
    assert_eq!(c.classes.len(), 4);
    // A disabled account with the same rows as an enabled one is never in its class.
    const U6: &str = "00000000-0000-4000-8000-000000000506";
    let mut off = user(U6, "Frankie Six");
    off["accountEnabled"] = json!(false);
    let s2 = snapshot(
        vec![policy(
            P1,
            "MFA",
            json!({ "includeUsers": [U1, U6] }),
            &["mfa"],
        )],
        vec![user(U1, "Avery One"), off],
        json!({}),
    );
    let r2 = run(&s2, &cases(BROWSER_CASE));
    let c2 = account_classes(&r2).unwrap();
    assert_eq!(r2.outcomes.len(), 2, "the disabled account has rows too");
    assert_eq!(c2.classes.len(), 2);
    assert_eq!(c2.classes.iter().filter(|k| k.enabled).count(), 1);
    // P3 excludes U3 by name: that reason keeps U3's own id in the normalised trace (never the token).
    let u3_class = c
        .classes
        .iter()
        .find(|k| k.members.iter().any(|m| m == U3))
        .unwrap();
    let u3_trace = &c.traces[&u3_class.rows[0].trace];
    let p3_entry = u3_trace.policies.iter().find(|e| e.id == P3).unwrap();
    let p3_text = serde_json::to_string(&p3_entry.result).unwrap();
    assert!(
        p3_text.contains(U3) && !p3_text.contains(THIS_ACCOUNT),
        "{p3_text}"
    );
    // Every identity field holds the token; the policy lists (U1 and U2 in P1's includeUsers, U3 in
    // P2's excludeUsers) are untouched.
    for t in c.traces.values() {
        for e in &t.policies {
            match &e.result {
                ca_rehearsal::coverage::TraceResult::Applies {
                    via: ca_rehearsal::Via::User { id },
                    ..
                } => {
                    assert_eq!(id, THIS_ACCOUNT)
                }
                ca_rehearsal::coverage::TraceResult::DoesNotApply(
                    ca_rehearsal::NotApplying::Condition {
                        condition,
                        case_value,
                        policy_value,
                    },
                ) if condition == "conditions.users" => {
                    assert_eq!(case_value, &json!(THIS_ACCOUNT));
                    let lists = policy_value.to_string();
                    assert!(lists.contains(U1) || lists.contains(U3), "{lists}");
                }
                _ => {}
            }
        }
    }
    // Lossless: the expansion equals coverage()'s rows and traces.
    let (rows, traces) = expand(&c).unwrap();
    let key = |o: &ca_rehearsal::coverage::OutcomeRow| {
        (o.user_id.clone(), o.case_id.clone(), o.activated)
    };
    let mut got = rows.clone();
    got.sort_by_key(key);
    let mut want = r.outcomes.clone();
    want.sort_by_key(key);
    assert_eq!(got, want);
    assert_eq!(traces, r.traces);
    // The pinned fixture expands back too.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let snap: TenantSnapshot =
        serde_json::from_str(&fs::read_to_string(dir.join("coverage-snapshot.json")).unwrap())
            .unwrap();
    let r = run(
        &snap,
        &parse_cases(&fs::read_to_string(dir.join("coverage-cases.toml")).unwrap()).unwrap(),
    );
    let (rows, traces) = expand(&account_classes(&r).unwrap()).unwrap();
    assert_eq!((rows.len(), traces), (r.outcomes.len(), r.traces));
}

// Report paging design v4, C3: the heatmap, the boards and the page's row data grow with account
// classes and distinct traces, never with the number of accounts in a class.
#[test]
fn fifty_identical_accounts_cost_the_page_one_class_not_fifty_rows() {
    let page_for = |n: usize| {
        let users: Vec<Value> = (0..n)
            .map(|i| {
                user(
                    &format!("00000000-0000-4000-8000-{:012}", 9000 + i),
                    &format!("Person {i:02}"),
                )
            })
            .collect();
        // Included by id: every account's own trace names it, so only the normalisation makes their
        // traces (and boards) one.
        let ids: Vec<String> = (0..n)
            .map(|i| format!("00000000-0000-4000-8000-{:012}", 9000 + i))
            .collect();
        let s = snapshot(
            vec![policy(P1, "MFA", json!({ "includeUsers": ids }), &["mfa"])],
            users,
            json!({}),
        );
        let r = run(&s, &cases(BROWSER_CASE));
        assert_eq!(r.outcomes.len(), n);
        report_html(&r)
    };
    let section = |html: &str, id: &str| {
        let open = format!("<section class=\"ov\" id=\"{id}\">");
        let a = html.find(&open).unwrap();
        html[a..a + html[a..].find("</section>").unwrap()].to_string()
    };
    let (one, fifty) = (page_for(1), page_for(50));
    for id in ["ov-heatmap", "ov-pachinko"] {
        let (a, b) = (section(&one, id), section(&fifty, id));
        assert_eq!(a.matches("<tr>").count(), b.matches("<tr>").count(), "{id}");
        assert!(b.len() < a.len() + 200, "{id}: {} vs {}", a.len(), b.len());
    }
    assert!(section(&fifty, "ov-heatmap").contains("Person 00 and 49 more"));
    // The data: one row set per class. What still grows per account is per account, not per case:
    // its member entry, its matrix cells (accounts x policies) and its People entry, about 1 KB.
    let rows = |html: &str| html.matches("\"caseId\"").count();
    assert_eq!(rows(&one), rows(&fifty));
    assert!(
        fifty.len() < one.len() + 49 * 1_500,
        "{} vs {}",
        one.len(),
        fifty.len()
    );
}

// Review note on #17: a row whose trace is missing is refused by name, never skipped, in both the
// classing and the expansion.
#[test]
fn a_row_whose_trace_is_missing_is_refused_not_dropped() {
    use ca_rehearsal::classes::{account_classes, expand, ClassesError};
    let s = snapshot(
        vec![policy(
            P1,
            "MFA",
            json!({"includeUsers": ["All"]}),
            &["mfa"],
        )],
        vec![user(U1, "Avery One"), user(U2, "Blake Two")],
        json!({}),
    );
    let mut r = run(&s, &cases(BROWSER_CASE));
    let mut classed = account_classes(&r).unwrap();
    let key = classed.classes[0].rows[0].trace.clone();
    classed.traces.remove(&key);
    assert!(matches!(
        expand(&classed),
        Err(ClassesError::MissingTrace { .. })
    ));
    let gone = r.outcomes[0].trace.clone();
    r.traces.remove(&gone);
    match account_classes(&r) {
        Err(e @ ClassesError::MissingTrace { .. }) => assert!(e.to_string().contains(&gone)),
        other => panic!("{other:?}"),
    }
}
