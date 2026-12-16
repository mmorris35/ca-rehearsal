//! The rehearsal view: which results count, the header refusal, the group key, the cause table
//! as data (unexplained, ambiguous, no first match), the headline and its twins, the "not read"
//! columns, the CSV guard, and the order-independence property. Each mutant of docs/p3-notes.md
//! names the test here that kills it.

use ca_rehearsal::causes::{parse_causes, Cause, OutcomeKind, DEFAULT_CAUSES};
use ca_rehearsal::coverage::ReadStatus;
use ca_rehearsal::rehearsal::{
    days_of_data, explain, rehearsal, Column, Explanation, FieldTable, RehearsalError,
    RehearsalReport, Verdict,
};
use ca_rehearsal::report::{groups_csv, rehearsal_html_section, rehearsal_json};
use ca_rehearsal::{default_causes, Policy, SCHEMA_VERSION};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const P_LEGACY: &str = "00000000-0000-4000-8000-000000000f02";
const P_DEVICE: &str = "00000000-0000-4000-8000-000000000f03";

fn policies() -> Vec<Policy> {
    vec![
        serde_json::from_value(json!({
            "id": P_LEGACY, "displayName": "Block legacy authentication",
            "state": "enabledForReportingButNotEnforced",
            "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["exchangeActiveSync", "other"]},
            "grantControls": {"operator": "OR", "builtInControls": ["block"]}
        }))
        .unwrap(),
        serde_json::from_value(json!({
            "id": P_DEVICE, "displayName": "Require a compliant device",
            "state": "enabledForReportingButNotEnforced",
            "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["browser"]},
            "grantControls": {"operator": "OR", "builtInControls": ["compliantDevice"]}
        }))
        .unwrap(),
    ]
}

/// One sign-in on `day` (2026-12-dd) with one applied policy result.
fn sign_in(id: &str, day: u32, client: &str, policy: &str, result: &str) -> Value {
    json!({
        "id": id,
        "createdDateTime": format!("2026-12-{day:02}T10:00:00Z"),
        "userId": "00000000-0000-4000-8000-0000000000a1",
        "userPrincipalName": "user.one@example.invalid",
        "appId": "00000000-0000-4000-8000-000000000e01",
        "appDisplayName": "Example Mail",
        "clientAppUsed": client,
        "isInteractive": true,
        "deviceDetail": {"isCompliant": false, "isManaged": false, "trustType": "", "operatingSystem": "Windows 10"},
        "riskLevelDuringSignIn": "none",
        "riskLevelAggregated": "none",
        "appliedConditionalAccessPolicies": [
            {"id": policy, "displayName": "x", "result": result}
        ]
    })
}

fn run(sign_ins: &[Value], read: ReadStatus, causes: &[Cause], min_days: u32) -> RehearsalReport {
    rehearsal(
        sign_ins,
        read,
        &policies(),
        causes,
        &FieldTable::from_data(),
        min_days,
        &ca_rehearsal::StrengthCatalog::default(),
    )
    .unwrap()
}

fn seven_days(client: &str, policy: &str, result: &str) -> Vec<Value> {
    (1..=7)
        .map(|d| sign_in(&format!("s{d}"), d, client, policy, result))
        .collect()
}

// Check 1: only reportOnlyFailure and reportOnlyInterrupted count.
// Mutant "count reportOnlySuccess": killed here.
#[test]
fn only_failure_and_interrupted_count() {
    for (result, counts) in [
        ("reportOnlyFailure", true),
        ("reportOnlyInterrupted", true),
        ("reportOnlySuccess", false),
        ("reportOnlyNotApplied", false),
        ("success", false),
        ("failure", false),
        ("notApplied", false),
        ("notEnabled", false),
        ("unknown", false),
    ] {
        let r = run(
            &seven_days("IMAP", P_LEGACY, result),
            ReadStatus::Complete,
            &default_causes(),
            7,
        );
        assert_eq!(r.groups.len(), usize::from(counts), "{result}");
        assert_eq!(r.counted_sign_ins, if counts { 7 } else { 0 }, "{result}");
        if counts {
            let g = &r.groups[0];
            assert_eq!(g.sign_ins, 7);
            assert_eq!(
                g.would_block,
                if result == "reportOnlyFailure" { 7 } else { 0 }
            );
            assert_eq!(
                g.would_challenge,
                if result == "reportOnlyInterrupted" {
                    7
                } else {
                    0
                }
            );
        }
    }
}

// Check 2: unknownFutureValue is refused by name.
// Mutant "skip the header refusal": killed here.
#[test]
fn unknown_future_value_is_refused_by_name() {
    let mut s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    s.push(sign_in("hidden", 3, "IMAP", P_LEGACY, "unknownFutureValue"));
    let err = rehearsal(
        &s,
        ReadStatus::Complete,
        &policies(),
        &default_causes(),
        &FieldTable::from_data(),
        7,
        &ca_rehearsal::StrengthCatalog::default(),
    )
    .unwrap_err();
    assert_eq!(
        err,
        RehearsalError::UnknownFutureValue {
            sign_in_id: "hidden".into()
        }
    );
    let text = err.to_string();
    assert!(
        text.contains("Prefer: include-unknown-enum-members"),
        "{text}"
    );
    assert!(text.contains("fetched without"), "{text}");
}

// Check 3: the group key. Two sign-ins differing in ONE key field land in two groups; identical
// ones merge with a count.
#[test]
fn identical_sign_ins_merge_and_one_field_splits() {
    let base = seven_days("Browser", P_DEVICE, "reportOnlyFailure");
    let r = run(&base, ReadStatus::Complete, &default_causes(), 7);
    assert_eq!(r.groups.len(), 1);
    assert_eq!(r.groups[0].sign_ins, 7);
    assert_eq!(r.groups[0].first_seen, "2026-12-01T10:00:00Z");
    assert_eq!(r.groups[0].last_seen, "2026-12-07T10:00:00Z");

    type Change = Box<dyn Fn(&mut Value)>;
    let variants: Vec<(&str, Change)> = vec![
        (
            "policy",
            Box::new(|v| v["appliedConditionalAccessPolicies"][0]["id"] = json!(P_LEGACY)),
        ),
        (
            "user",
            Box::new(|v| v["userId"] = json!("00000000-0000-4000-8000-0000000000a2")),
        ),
        (
            "app",
            Box::new(|v| v["appId"] = json!("00000000-0000-4000-8000-000000000e02")),
        ),
        (
            "clientAppUsed",
            Box::new(|v| v["clientAppUsed"] = json!("Mobile Apps and Desktop clients")),
        ),
        (
            "interactive",
            Box::new(|v| v["isInteractive"] = json!(false)),
        ),
        (
            "device compliant",
            Box::new(|v| v["deviceDetail"]["isCompliant"] = json!(true)),
        ),
        (
            "device managed",
            Box::new(|v| v["deviceDetail"]["isManaged"] = json!(true)),
        ),
        (
            "trust type",
            Box::new(|v| v["deviceDetail"]["trustType"] = json!("Azure AD joined")),
        ),
        (
            "operating system",
            Box::new(|v| v["deviceDetail"]["operatingSystem"] = json!("MacOs")),
        ),
        // Check 3 twin (B2): two sign-ins that differ ONLY in the sign-in risk level.
        (
            "sign-in risk",
            Box::new(|v| v["riskLevelDuringSignIn"] = json!("medium")),
        ),
        (
            "user risk",
            Box::new(|v| v["riskLevelAggregated"] = json!("high")),
        ),
    ];
    for (name, change) in variants {
        let mut s = base.clone();
        change(&mut s[6]);
        let r = run(&s, ReadStatus::Complete, &default_causes(), 7);
        assert_eq!(r.groups.len(), 2, "a change in {name} must split the group");
        let counts: Vec<usize> = r.groups.iter().map(|g| g.sign_ins).collect();
        assert_eq!(counts.iter().sum::<usize>(), 7, "{name}");
        assert!(
            counts.contains(&6) && counts.contains(&1),
            "{name}: {counts:?}"
        );
    }
    // A column that is not read never splits: two sign-ins that differ only there merge.
    let mut s = base.clone();
    s[6]["isThroughGlobalSecureAccess"] = json!(true);
    let r = run(&s, ReadStatus::Complete, &default_causes(), 7);
    assert_eq!(r.groups.len(), 1, "a not-read column is not a key field");
    assert_eq!(r.groups[0].key.compliant_network, Column::NotRead);
}

// Check 4: causes.toml is data. A group with no row is unexplained; adding a row (a temp copy)
// moves it to that cause; two rows matching is ambiguous, in any order.
#[test]
fn unexplained_until_a_row_is_added() {
    // An "Other clients" sign-in on a compliant managed device: no default row matches it when
    // the legacy row is removed from a temp copy of the file.
    let without_legacy: String = DEFAULT_CAUSES
        .split("[[cause]]")
        .filter(|t| !t.contains("id = \"legacy-client\""))
        .collect::<Vec<_>>()
        .join("[[cause]]");
    let causes = parse_causes(&without_legacy).unwrap();
    let s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    let r = run(&s, ReadStatus::Complete, &causes, 7);
    assert_eq!(r.groups[0].explanation, Explanation::Unexplained);
    assert_eq!(r.readiness.unexplained_or_ambiguous, 1);
    assert_eq!(r.readiness.verdict, Verdict::No);

    // Add a row to the temp copy: no code changes, the group moves to that cause.
    let with_row = format!(
        "{without_legacy}\n[[cause]]\nid = \"imap-mailbox\"\noutcome = \"intended\"\n\
         cause = \"An IMAP mailbox client.\"\nfix = \"None.\"\nwhen.clientAppUsed = \"IMAP\"\n"
    );
    let causes = parse_causes(&with_row).unwrap();
    let r = run(&s, ReadStatus::Complete, &causes, 7);
    match &r.groups[0].explanation {
        Explanation::Cause(c) => {
            assert_eq!(c.id, "imap-mailbox");
            assert_eq!(c.outcome, OutcomeKind::Intended);
        }
        other => panic!("expected the new cause, got {other:?}"),
    }
    assert_eq!(r.readiness.unexplained_or_ambiguous, 0);
    assert_eq!(r.readiness.verdict, Verdict::Yes);
}

fn two_overlapping_rows(first: &str, second: &str) -> Vec<Cause> {
    // The same two rows every time (alpha intended, beta fix-first); only their order varies.
    let row = |id: &str| {
        let outcome = if id == "alpha" {
            "intended"
        } else {
            "fix-first"
        };
        format!(
            "[[cause]]\nid = \"{id}\"\noutcome = \"{outcome}\"\ncause = \"{id} cause\"\n\
             fix = \"{id} fix\"\nwhen.clientAppUsed = \"IMAP\"\n"
        )
    };
    let text = format!("{}{}", row(first), row(second));
    parse_causes(&text).unwrap()
}

// Check 4 (B1): two matching rows -> ambiguous, every match listed, counted like unexplained.
// Mutant "first match wins": killed here (the order of the file changes nothing).
#[test]
fn two_matching_rows_are_ambiguous_regardless_of_order() {
    let s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    let a = run(
        &s,
        ReadStatus::Complete,
        &two_overlapping_rows("alpha", "beta"),
        7,
    );
    let b = run(
        &s,
        ReadStatus::Complete,
        &two_overlapping_rows("beta", "alpha"),
        7,
    );
    for r in [&a, &b] {
        match &r.groups[0].explanation {
            Explanation::Ambiguous { matches } => {
                let ids: Vec<&str> = matches.iter().map(|m| m.id.as_str()).collect();
                assert_eq!(ids, ["alpha", "beta"], "every match listed, by id");
            }
            other => panic!("expected ambiguous, got {other:?}"),
        }
        assert_eq!(r.readiness.unexplained_or_ambiguous, 1);
        assert_eq!(
            r.readiness.fix_first, 0,
            "an ambiguous group is not a fix-first group"
        );
        assert_eq!(r.readiness.intended, 0, "nor an intended one");
        assert_eq!(r.readiness.verdict, Verdict::No);
    }
    // Reordering causes.toml changes nothing: the two reports are byte-identical.
    assert_eq!(rehearsal_json(&a), rehearsal_json(&b));
    assert_eq!(groups_csv(&a), groups_csv(&b));
    // And the default file reordered gives the same explanation for every default group.
    let rows = default_causes();
    let mut reversed = rows.clone();
    reversed.reverse();
    let key = &run(&s, ReadStatus::Complete, &rows, 7).groups[0].key;
    assert_eq!(explain(key, &rows), explain(key, &reversed));
}

// Check 5: the headline and its twins.
#[test]
fn only_intended_groups_make_ready_yes() {
    let r = run(
        &seven_days("IMAP", P_LEGACY, "reportOnlyFailure"),
        ReadStatus::Complete,
        &default_causes(),
        7,
    );
    assert_eq!(r.readiness.verdict, Verdict::Yes);
    assert_eq!(r.readiness.days_of_data, 7);
    assert_eq!(r.readiness.intended, 1);
    assert_eq!(
        r.readiness.headline(),
        "ready to enforce: yes (days of data 7 of minimum 7, unexplained or ambiguous groups 0, \
         fix-first groups 0)"
    );
}

#[test]
fn one_fix_first_group_makes_ready_no() {
    let mut s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    s.push(sign_in("b", 4, "Browser", P_DEVICE, "reportOnlyFailure"));
    let r = run(&s, ReadStatus::Complete, &default_causes(), 7);
    assert_eq!(r.readiness.fix_first, 1);
    assert_eq!(r.readiness.unexplained_or_ambiguous, 0);
    assert_eq!(r.readiness.verdict, Verdict::No);
    assert!(r.readiness.headline().starts_with("ready to enforce: no ("));
}

// Mutant "drop the unexplained branch": killed here.
#[test]
fn one_unexplained_group_makes_ready_no() {
    let mut s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    // A browser sign-in from a compliant managed device that a device policy still failed: no
    // default row explains it.
    let mut odd = sign_in("odd", 4, "Browser", P_DEVICE, "reportOnlyFailure");
    odd["deviceDetail"] = json!({"isCompliant": true, "isManaged": true, "trustType": "Azure AD joined", "operatingSystem": "Windows 11"});
    s.push(odd);
    let r = run(&s, ReadStatus::Complete, &default_causes(), 7);
    assert_eq!(r.readiness.unexplained_or_ambiguous, 1);
    assert_eq!(r.readiness.fix_first, 0);
    assert_eq!(r.readiness.verdict, Verdict::No);
}

// Mutant "ignore the days minimum": killed here.
#[test]
fn too_few_days_makes_ready_no() {
    let s: Vec<Value> = seven_days("IMAP", P_LEGACY, "reportOnlyFailure")
        .into_iter()
        .take(6)
        .collect();
    assert_eq!(days_of_data(&s), 6);
    let r = run(&s, ReadStatus::Complete, &default_causes(), 7);
    assert_eq!(r.readiness.days_of_data, 6);
    assert_eq!(r.readiness.unexplained_or_ambiguous, 0);
    assert_eq!(r.readiness.fix_first, 0);
    assert_eq!(r.readiness.verdict, Verdict::No);
    // Days of data count every sign-in in the window, not only the counted ones, first to last
    // inclusive, and a window with no sign-ins has 0 days.
    let mut s = s;
    s.push(sign_in(
        "quiet",
        9,
        "Browser",
        P_DEVICE,
        "reportOnlySuccess",
    ));
    assert_eq!(days_of_data(&s), 9);
    assert_eq!(days_of_data(&[]), 0);
}

#[test]
fn a_partial_read_is_not_decided() {
    let s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    for status in [ReadStatus::Partial, ReadStatus::Unavailable] {
        let r = run(&s, status, &default_causes(), 7);
        assert_eq!(r.readiness.verdict, Verdict::NotDecided, "{status:?}");
        assert!(r
            .readiness
            .headline()
            .starts_with("ready to enforce: not decided ("));
        // The counts are still printed.
        assert!(r
            .readiness
            .headline()
            .contains("days of data 7 of minimum 7"));
    }
}

// Check 6: a column that was not confirmed in the docs is "not read" in the report, never
// guessed, and a table that says a column is read reads it.
#[test]
fn unconfirmed_columns_are_not_read() {
    let s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    let r = run(&s, ReadStatus::Complete, &default_causes(), 7);
    let k = &r.groups[0].key;
    assert_eq!(k.compliant_network, Column::NotRead);
    assert_eq!(k.named_location, Column::NotRead);
    assert_eq!(k.sign_in_risk, Column::Read("none".into()));
    assert_eq!(k.user_risk, Column::Read("none".into()));
    let not_read: Vec<&str> = r.not_read.iter().map(|n| n.column.as_str()).collect();
    assert_eq!(not_read, ["compliantNetwork", "namedLocation"]);
    let csv = groups_csv(&r);
    let line = csv.lines().nth(1).unwrap();
    assert!(line.contains(",not read,none,none,not read,"), "{line}");
    let html = rehearsal_html_section(&r);
    assert!(html.contains("<td>not read</td>"));
    assert!(html.contains("Columns not read"));

    // The table is data: a copy that marks the column as read, naming the beta property, reads
    // it (and "unknown" when the sign-in lacks it) with no code change.
    let mut table = FieldTable::from_data();
    let c = table
        .columns
        .iter_mut()
        .find(|c| c.column == "compliantNetwork")
        .unwrap();
    c.read = true;
    c.field = Some("isThroughGlobalSecureAccess".into());
    let mut s = s;
    s[0]["isThroughGlobalSecureAccess"] = json!(true);
    let r = rehearsal(
        &s,
        ReadStatus::Complete,
        &policies(),
        &default_causes(),
        &table,
        7,
        &ca_rehearsal::StrengthCatalog::default(),
    )
    .unwrap();
    let mut values: Vec<&Column> = r.groups.iter().map(|g| &g.key.compliant_network).collect();
    values.sort();
    assert_eq!(
        values,
        [
            &Column::Read("true".into()),
            &Column::Read("unknown".into())
        ]
    );
    assert_eq!(r.not_read.len(), 1);
}

// Check 7 (unit part): the CSV formula guard on every tenant string, and HTML escaping.
// Mutant "break the CSV guard": killed here.
#[test]
fn csv_formula_cell_is_inert_and_html_is_escaped() {
    let mut s = seven_days("IMAP", P_LEGACY, "reportOnlyFailure");
    for v in &mut s {
        v["userPrincipalName"] = json!("=HYPERLINK(\"http://example.invalid/x\")");
        v["appDisplayName"] = json!("<script>alert(1)</script>");
        v["deviceDetail"]["operatingSystem"] = json!("+cmd");
        v["appliedConditionalAccessPolicies"][0]["displayName"] = json!("@policy");
    }
    // The policy name comes from the policies read when it lists the policy; here it does not.
    let mut p = policies();
    p[0].display_name = Some("-Block legacy".into());
    let r = rehearsal(
        &s,
        ReadStatus::Complete,
        &p,
        &default_causes(),
        &FieldTable::from_data(),
        7,
        &ca_rehearsal::StrengthCatalog::default(),
    )
    .unwrap();
    let csv = groups_csv(&r);
    let line = csv.lines().nth(1).unwrap();
    assert!(
        line.contains("\"'=HYPERLINK(\"\"http://example.invalid/x\"\")\""),
        "{line}"
    );
    assert!(line.contains(",'-Block legacy,"), "{line}");
    assert!(line.contains(",'+cmd,"), "{line}");
    for cell in line.split(',') {
        let c = cell.trim_start_matches('"');
        assert!(
            !c.starts_with(['=', '+', '-', '@', '\t', '\r']),
            "cell {cell:?} would be read as a formula"
        );
    }
    let html = rehearsal_html_section(&r);
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("=HYPERLINK(&quot;http://example.invalid/x&quot;)"));
}

// Check 8 (property): group-by is order-independent. 200 permutations of the fixture's
// sign-ins give the same groups.csv bytes.
#[test]
fn grouping_is_independent_of_the_input_order() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/rehearsal-snapshot/snapshot.json");
    let snapshot: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let read = snapshot["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "signIns")
        .unwrap();
    let mut sign_ins: Vec<Value> = read["pages"][0]["body"]["value"]
        .as_array()
        .unwrap()
        .clone();
    let policies: Vec<Policy> = snapshot["reads"][0]["pages"][0]["body"]["value"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| serde_json::from_value(p.clone()).unwrap())
        .collect();
    let go = |s: &[Value]| {
        let r = rehearsal(
            s,
            ReadStatus::Complete,
            &policies,
            &default_causes(),
            &FieldTable::from_data(),
            7,
            &ca_rehearsal::StrengthCatalog::default(),
        )
        .unwrap();
        (groups_csv(&r), rehearsal_json(&r))
    };
    let expected = go(&sign_ins);
    assert!(expected.0.lines().count() > 3, "the fixture has groups");
    // A small linear congruential generator, so the permutations are reproducible.
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize
    };
    for round in 0..200 {
        for i in (1..sign_ins.len()).rev() {
            let j = next() % (i + 1);
            sign_ins.swap(i, j);
        }
        assert_eq!(go(&sign_ins), expected, "permutation {round}");
    }
}

#[test]
fn the_json_carries_the_schema_version_and_every_group() {
    let r = run(
        &seven_days("IMAP", P_LEGACY, "reportOnlyFailure"),
        ReadStatus::Complete,
        &default_causes(),
        7,
    );
    let v: Value = serde_json::from_str(&rehearsal_json(&r)).unwrap();
    assert_eq!(v["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(v["view"], "rehearsal");
    assert_eq!(v["readiness"]["verdict"], "yes");
    assert_eq!(v["groups"].as_array().unwrap().len(), 1);
    assert_eq!(v["groups"][0]["explanation"]["kind"], "cause");
    assert_eq!(v["groups"][0]["key"]["compliantNetwork"], "notRead");
    assert_eq!(v["groups"][0]["key"]["signInRisk"], json!({"read": "none"}));
    // Every report-only policy is listed, with or without groups.
    assert_eq!(v["policies"].as_array().unwrap().len(), 2);
    assert_eq!(v["policies"][1]["groups"], 0);
}

// Real-tenant run 12-16, bug 2: zero counted sign-ins is "can't tell" with its reason, never "yes"
// (0 problems out of 0). Mutant "the zero check removed": killed here.
#[test]
fn zero_counted_sign_ins_is_cant_tell_never_yes() {
    let r = run(
        &seven_days("Browser", P_LEGACY, "reportOnlySuccess"),
        ReadStatus::Complete,
        &default_causes(),
        7,
    );
    assert_eq!(r.counted_sign_ins, 0);
    assert_eq!(r.readiness.days_of_data, 7);
    assert_eq!(r.readiness.verdict, Verdict::CantTell);
    let reason = ca_rehearsal::rehearsal::Wording::from_data().no_counted_sign_ins;
    assert_eq!(r.readiness.reason.as_deref(), Some(reason.as_str()));
    assert!(r
        .readiness
        .headline()
        .starts_with(&format!("ready to enforce: can't tell ({reason})")));
    // The headline card reads the same verdict object and says why.
    let card = ca_rehearsal::overview::headline(Some(&r));
    assert_eq!(card.big, "Ready to enforce: can't tell");
    assert_eq!(card.sentences[0], format!("Can't tell: {reason}."));
    // Positive control: one counted, intended sign-in a day gives yes, with no reason.
    let yes = run(
        &seven_days("IMAP", P_LEGACY, "reportOnlyFailure"),
        ReadStatus::Complete,
        &default_causes(),
        7,
    );
    assert_eq!(
        (yes.readiness.verdict, yes.readiness.reason),
        (Verdict::Yes, None)
    );
}
