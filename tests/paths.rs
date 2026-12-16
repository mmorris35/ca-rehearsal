//! The Before / After tab and the People tab, and the observed-path output they share: one row
//! per distinct observed sign-in path, each ending equal to `combine_results` for that path's
//! sign-ins, "mixed" when the sign-ins end differently, changed rows first, distinct people in
//! the no-change count, tiles equal to the library's outcome (unknown is grey, never green), the
//! cross-check against the Details tables, the pinned policy, and the mutants. Each check is a
//! function here, used by the test that proves the written page passes it and by the mutant
//! test that proves a broken page fails it.

use ca_rehearsal::coverage::{CoverageReport, ReadStatus};
use ca_rehearsal::overview::{
    before_after, fixes_view, path_ending, people_view, policy_rows, BeforeAfter, FixesView, People,
};
use ca_rehearsal::paths::{sign_in_results, EndingPart, ObservedPath};
use ca_rehearsal::rehearsal::{rehearsal, FieldTable, Standing};
use ca_rehearsal::report::{csp_hash, report_html_with_rehearsal};
use ca_rehearsal::signin::{combine_results, CanBeMet, Outcome};
use ca_rehearsal::{default_causes, Policy, RehearsalReport, StrengthCatalog};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

/// The snapshot's sign-ins and policies (neutral synthetic data).
fn snapshot() -> (Vec<Value>, Vec<Policy>) {
    let snapshot: Value =
        serde_json::from_str(&fixture("rehearsal-snapshot/snapshot.json")).unwrap();
    let read = |key: &str| -> Vec<Value> {
        snapshot["reads"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["key"] == key)
            .unwrap()["pages"][0]["body"]["value"]
            .as_array()
            .unwrap()
            .clone()
    };
    let policies = read("policies")
        .into_iter()
        .map(|p| serde_json::from_value(p).unwrap())
        .collect();
    (read("signIns"), policies)
}

fn run(sign_ins: &[Value], policies: &[Policy]) -> RehearsalReport {
    rehearsal(
        sign_ins,
        ReadStatus::Complete,
        policies,
        &default_causes(),
        &FieldTable::from_data(),
        7,
        &StrengthCatalog::default(),
    )
    .unwrap()
}

fn coverage() -> CoverageReport {
    serde_json::from_str(&fixture("coverage-report.json")).unwrap()
}

/// The fixture rehearsal, built from the snapshot's sign-ins so `paths[]` is filled.
fn reports() -> (CoverageReport, RehearsalReport, Vec<Value>, Vec<Policy>) {
    let (s, p) = snapshot();
    (coverage(), run(&s, &p), s, p)
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let a = s.find(start)? + start.len();
    let b = a + s[a..].find(end)?;
    Some(&s[a..b])
}

fn panel<'a>(html: &'a str, id: &str) -> &'a str {
    let open = format!("<section class=\"panel\" id=\"panel-{id}\"");
    let a = html.find(&open).expect("the panel") + open.len();
    let a = a + html[a..].find('\n').unwrap() + 1;
    let rest = &html[a..];
    let b = rest
        .find("<section class=\"panel\"")
        .unwrap_or_else(|| rest.find("<script type=\"application/json\"").unwrap());
    rest[..b].strip_suffix("</section>\n").expect("closed")
}

fn inline_script(html: &str) -> &str {
    between(html, "<script>", "</script>").expect("one inline script")
}

/// One sign-in with the given risk and applied results, on the user-two Mac browser path.
fn sign_in(id: &str, risk: &str, applied: &[(&str, &str)]) -> Value {
    json!({
        "id": id,
        "createdDateTime": "2026-12-08T10:00:00Z",
        "userId": "00000000-0000-4000-8000-0000000000a2",
        "userPrincipalName": "user.two@example.invalid",
        "appId": "00000000-0000-4000-8000-0000000000e02",
        "appDisplayName": "Example Portal",
        "clientAppUsed": "Browser",
        "isInteractive": true,
        "deviceDetail": {"isCompliant": false, "isManaged": false, "trustType": "", "operatingSystem": "MacOs"},
        "riskLevelDuringSignIn": risk,
        "riskLevelAggregated": "none",
        "appliedConditionalAccessPolicies": applied.iter().map(|(id, r)| json!({"id": id, "displayName": "x", "result": r})).collect::<Vec<_>>()
    })
}

const P_MFA: &str = "00000000-0000-4000-8000-0000000000f01";
const P_LEGACY: &str = "00000000-0000-4000-8000-0000000000f02";
const P_DEVICE: &str = "00000000-0000-4000-8000-0000000000f03";

/// (person, app, client, operating system).
type PathId = (String, String, String, String);
/// (today's endings with counts, with-on endings with counts, sign-ins).
type Expected = (BTreeMap<String, usize>, BTreeMap<String, usize>, usize);

fn key_of(s: &Value) -> PathId {
    let t = |k: &str| s[k].as_str().unwrap_or("").to_string();
    (
        t("userId"),
        t("appId"),
        t("clientAppUsed"),
        s["deviceDetail"]["operatingSystem"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    )
}

fn ending_key(o: &Outcome, m: &Option<CanBeMet>) -> String {
    format!(
        "{}|{}",
        serde_json::to_string(o).unwrap(),
        ca_rehearsal::paths::met_class(m)
    )
}

fn parts_key(parts: &[EndingPart]) -> BTreeMap<String, usize> {
    parts
        .iter()
        .map(|p| (ending_key(&p.outcome, &p.can_be_met), p.sign_ins))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The checks.

/// Check 1: exactly one path per distinct (person, operating system, app, client) among the
/// sign-ins the log evaluated; each path's today and with-on parts equal, ending by ending and
/// count by count, `combine_results` over the enforced results and over every result of each
/// of its sign-ins; a path whose sign-ins end differently has one part per ending with a
/// non-empty "when" clause.
fn paths_check(
    paths: &[ObservedPath],
    sign_ins: &[Value],
    policies: &[Policy],
) -> Result<(), String> {
    let catalog = StrengthCatalog::default();
    let mut expect: BTreeMap<PathId, Expected> = BTreeMap::new();
    for s in sign_ins {
        let Some((case, enforced, all)) = sign_in_results(s, policies, &catalog) else {
            continue;
        };
        let refs = |v: &[(String, ca_rehearsal::signin::PolicyResult)]| -> Vec<(String, ca_rehearsal::signin::PolicyResult)> { v.to_vec() };
        let e = refs(&enforced);
        let e: Vec<_> = e.iter().map(|(i, r)| (i.as_str(), r)).collect();
        let a = refs(&all);
        let a: Vec<_> = a.iter().map(|(i, r)| (i.as_str(), r)).collect();
        let (t, tm, _) = combine_results(&e, &case);
        let (w, wm, _) = combine_results(&a, &case);
        let entry = expect.entry(key_of(s)).or_default();
        *entry.0.entry(ending_key(&t, &tm)).or_default() += 1;
        *entry.1.entry(ending_key(&w, &wm)).or_default() += 1;
        entry.2 += 1;
    }
    if paths.len() != expect.len() {
        return Err(format!(
            "{} paths for {} distinct observed paths",
            paths.len(),
            expect.len()
        ));
    }
    for p in paths {
        let k = (
            p.key.user_id.clone(),
            p.key.app_id.clone(),
            p.key.client_app_used.clone().unwrap_or_default(),
            p.key.operating_system.clone().unwrap_or_default(),
        );
        let Some((today, with_on, n)) = expect.get(&k) else {
            return Err(format!("path {k:?} is not an observed path"));
        };
        if p.sign_ins != *n {
            return Err(format!(
                "path {k:?} counts {} sign-ins, not {n}",
                p.sign_ins
            ));
        }
        if &parts_key(&p.today) != today {
            return Err(format!(
                "path {k:?} today {:?} is not combine_results {today:?}",
                parts_key(&p.today)
            ));
        }
        if &parts_key(&p.with_on) != with_on {
            return Err(format!(
                "path {k:?} with-on {:?} is not combine_results {with_on:?}",
                parts_key(&p.with_on)
            ));
        }
        for parts in [&p.today, &p.with_on] {
            if parts.len() > 1 && parts.iter().any(|q| !q.when.starts_with("when ")) {
                return Err(format!(
                    "path {k:?} is mixed but a part has no deciding words"
                ));
            }
            if parts.len() == 1 && !parts[0].when.is_empty() {
                return Err(format!(
                    "path {k:?} has one ending but carries deciding words"
                ));
            }
        }
    }
    Ok(())
}

/// Check 2: changed rows first; the no-change count names DISTINCT people among the no-change
/// rows; every row carries its person id, and the rows of one person are exactly that person's.
fn before_after_check(v: &BeforeAfter, panel_html: &str) -> Result<(), String> {
    let first_same = v.rows.iter().position(|r| !r.changed);
    if let Some(i) = first_same {
        if v.rows[i..].iter().any(|r| r.changed) {
            return Err("a changed row comes after a no-change row".into());
        }
    }
    let same_people: BTreeSet<&str> = v
        .rows
        .iter()
        .filter(|r| !r.changed)
        .map(|r| r.user_id.as_str())
        .collect();
    if v.no_change_people != same_people.len() {
        return Err(format!(
            "no-change people {} is not the {} distinct people",
            v.no_change_people,
            same_people.len()
        ));
    }
    let changed_people: BTreeSet<&str> = v
        .rows
        .iter()
        .filter(|r| r.changed)
        .map(|r| r.user_id.as_str())
        .collect();
    if v.changed_people != changed_people.len() {
        return Err("changed people is not the distinct count".into());
    }
    let expected_text = match v.no_change_rows {
        0 => "Every observed path changes.".to_string(),
        n => format!(
            "{} do not change: {} see no change.",
            ca_rehearsal::overview::plural(n, "path", "paths"),
            match same_people.len() {
                1 => "1 person".to_string(),
                m => format!("{m} people"),
            }
        ),
    };
    if v.no_change_text != expected_text {
        return Err(format!(
            "no-change text {:?} is not {expected_text:?}",
            v.no_change_text
        ));
    }
    if !panel_html.contains(&ca_rehearsal::report::html_escape(&v.no_change_text)) {
        return Err("the page does not carry the no-change sentence".into());
    }
    // The precomputed filter data: one data-user per row, equal to the row's person.
    let rows: Vec<&str> = panel_html.split("<tr class=\"path ").skip(1).collect();
    if rows.len() != v.rows.len() {
        return Err(format!(
            "{} rows on the page, {} in the view",
            rows.len(),
            v.rows.len()
        ));
    }
    for (html, r) in rows.iter().zip(&v.rows) {
        let user = between(html, "data-user=\"", "\"").ok_or("a row without data-user")?;
        if user != ca_rehearsal::report::html_escape(&r.user_id) {
            return Err(format!("row for {} carries data-user {user}", r.user_name));
        }
        let cls = html.split('"').next().unwrap_or("");
        if cls != if r.changed { "changed" } else { "same" } {
            return Err(format!("row for {} is marked {cls}", r.user_name));
        }
    }
    for (id, _) in &v.people {
        let mine: Vec<&&str> = rows
            .iter()
            .filter(|h| {
                between(h, "data-user=\"", "\"") == Some(&ca_rehearsal::report::html_escape(id))
            })
            .collect();
        let expect = v.rows.iter().filter(|r| &r.user_id == id).count();
        if mine.len() != expect {
            return Err(format!(
                "filtering to {id} shows {} rows, not {expect}",
                mine.len()
            ));
        }
    }
    Ok(())
}

/// Check 3: each tile's two states and sentences equal the library's ending for that path;
/// a not-evaluated ending is grey, never green; a person with no path shows the no-sign-ins
/// sentence and no tile.
fn people_check(v: &People, r: &RehearsalReport, c: &CoverageReport) -> Result<(), String> {
    for person in &v.persons {
        let mine: Vec<&ObservedPath> = r
            .paths
            .iter()
            .filter(|p| p.key.user_id == person.user_id)
            .collect();
        if mine.is_empty() {
            if !person.tiles.is_empty() || !person.none_text.contains("No sign-ins in the window") {
                return Err(format!(
                    "{} has no path but shows tiles or no sentence",
                    person.user_name
                ));
            }
            continue;
        }
        if !person.none_text.is_empty() || person.tiles.len() != mine.len() {
            return Err(format!(
                "{} has {} paths but {} tiles",
                person.user_name,
                mine.len(),
                person.tiles.len()
            ));
        }
        for p in mine {
            let title_start = format!(
                "{}, {}: {}",
                p.key
                    .operating_system
                    .as_deref()
                    .unwrap_or("unknown device"),
                p.key.client_app_used.as_deref().unwrap_or("unknown client"),
                p.key.app_name
            );
            let tile = person
                .tiles
                .iter()
                .find(|t| t.title == title_start)
                .ok_or(format!("no tile {title_start}"))?;
            for (side, parts) in [(&tile.today, &p.today), (&tile.with_on, &p.with_on)] {
                let expect = path_ending(parts);
                if *side != expect {
                    return Err(format!(
                        "tile {title_start}: {side:?} is not the library's {expect:?}"
                    ));
                }
                let unknown = parts
                    .iter()
                    .any(|q| matches!(q.outcome, Outcome::NotEvaluated { .. }));
                if unknown && side.state == "green" {
                    return Err(format!("tile {title_start} is green with an unknown part"));
                }
                // A part the classifier decided (a standing) is what it says, whatever the
                // replay alone would have said; the rest is undecided when the replay is.
                let undecided = |q: &EndingPart| {
                    q.standing.is_none()
                        && (matches!(q.outcome, Outcome::NotEvaluated { .. })
                            || matches!(q.can_be_met, Some(CanBeMet::Unknown { .. })))
                };
                if parts.iter().any(|q| q.standing.is_some()) && side.state == "green" {
                    return Err(format!("tile {title_start} is green with a counted part"));
                }
                if parts
                    .iter()
                    .any(|q| matches!(q.standing, Some(Standing::CantTell { .. })))
                    && side.state != "grey"
                {
                    return Err(format!(
                        "tile {title_start} is {} with a can't-tell part",
                        side.state
                    ));
                }
                if parts.iter().any(undecided) && side.state == "green" {
                    return Err(format!(
                        "tile {title_start} is green with an undecided part"
                    ));
                }
                // The colour, the swatch and the first words of the sentence agree.
                let first_word_ok = match side.state {
                    "red" => side.text.starts_with("blocked"),
                    "grey" => {
                        side.text.starts_with("can't tell")
                            || side.text.starts_with("not evaluated")
                    }
                    "yellow" => {
                        side.text.starts_with("asked for")
                            || side.text.starts_with("needs the device")
                    }
                    "green" => side.text.starts_with("signs in with nothing asked"),
                    _ => false,
                };
                if !first_word_ok {
                    return Err(format!(
                        "tile {title_start} is {} but says {:?}",
                        side.state, side.text
                    ));
                }
                if side.state == "red" && !["blocked", "cannotBeMet"].contains(&side.key) {
                    return Err(format!(
                        "tile {title_start} is red but wears the {} colour",
                        side.key
                    ));
                }
                if side.state == "grey" && side.key != "notEvaluated" {
                    return Err(format!(
                        "tile {title_start} is grey but wears the {} colour",
                        side.key
                    ));
                }
                if parts.iter().all(undecided) && side.state != "grey" {
                    return Err(format!(
                        "tile {title_start} is {} for a can't-tell path",
                        side.state
                    ));
                }
            }
        }
    }
    for u in c.users.iter().filter(|u| u.account_enabled) {
        if !v.persons.iter().any(|p| p.user_id == u.id) {
            return Err(format!("enabled account {} is missing from People", u.id));
        }
    }
    Ok(())
}

/// Check 4: the cross-check against the Details tables. Every pattern that would block or
/// challenge (a `groups[]` row) has a path row with the same person, app, client and device;
/// that row's with-on is never "signs in fine", and its fix is the pattern's fix (or "needs a
/// look"). A path row with a fix names a Details pattern's fix.
fn details_cross_check(v: &BeforeAfter, r: &RehearsalReport) -> Result<(), String> {
    for g in &r.groups {
        let row = v.rows.iter().find(|row| {
            row.user_id == g.key.user_id
                && row.app_name == g.key.app_name
                && row.device_text
                    == format!(
                        "{}, {}",
                        g.key
                            .device
                            .operating_system
                            .as_deref()
                            .unwrap_or("unknown device"),
                        g.key.client_app_used.as_deref().unwrap_or("unknown client")
                    )
        });
        let Some(row) = row else {
            return Err(format!(
                "Details pattern for {} in {} has no path row",
                g.key.user_name, g.key.app_name
            ));
        };
        if row.with_on.state == "green" {
            return Err(format!(
                "row for {} in {} is green with on, but Details says the pattern would be hit",
                g.key.user_name, g.key.app_name
            ));
        }
        let fix = match &g.explanation {
            ca_rehearsal::rehearsal::Explanation::Cause(cm) => cm.fix.clone(),
            _ => "Needs a look: the tool cannot explain this pattern.".to_string(),
        };
        if !row.fix.contains(&fix) {
            return Err(format!(
                "row for {} in {} says fix {:?}, Details says {fix:?}",
                g.key.user_name, g.key.app_name, row.fix
            ));
        }
    }
    let all_fixes: Vec<String> = r
        .groups
        .iter()
        .map(|g| match &g.explanation {
            ca_rehearsal::rehearsal::Explanation::Cause(cm) => cm.fix.clone(),
            _ => "Needs a look: the tool cannot explain this pattern.".to_string(),
        })
        .collect();
    for row in v.rows.iter().filter(|r| !r.fix.is_empty()) {
        if !all_fixes.iter().any(|f| row.fix.contains(f)) {
            return Err(format!(
                "row for {} carries a fix no Details pattern has",
                row.user_name
            ));
        }
    }
    Ok(())
}

/// Check 4b: the Before / After rows agree with the Fixes tab's headline lines. N ("would lose
/// access", blocked only) is the distinct people with a non-intended pattern whose STANDING is
/// blocked (the log's reportOnlyFailure, or an interruption the replay says cannot be met, as
/// user.three's Example Mail path), and each of them has a path row that is red with on. P ("a
/// new sign-in prompt") is the distinct people whose non-intended patterns are all prompted;
/// each of them has a with-on row that is not green. Nobody is in both.
fn headline_cross_check(
    v: &BeforeAfter,
    fx: &FixesView,
    r: &RehearsalReport,
) -> Result<(), String> {
    let mut n: BTreeSet<&str> = BTreeSet::new();
    let mut p: BTreeSet<&str> = BTreeSet::new();
    let mut c: BTreeSet<&str> = BTreeSet::new();
    for g in r
        .groups
        .iter()
        .filter(|g| g.explanation.word() != "intended")
    {
        let user = g.key.user_id.as_str();
        match g.standing {
            Standing::Blocked => n.insert(user),
            Standing::CantTell { .. } => c.insert(user),
            Standing::Prompted => p.insert(user),
        };
    }
    let c: BTreeSet<&str> = c.difference(&n).copied().collect();
    let p: BTreeSet<&str> = p
        .difference(&n)
        .copied()
        .collect::<BTreeSet<&str>>()
        .difference(&c)
        .copied()
        .collect();
    if fx.cant_tell_people != c.len() {
        return Err(format!(
            "Fixes says {} people are can't tell; {} people have a can't-tell pattern",
            fx.cant_tell_people,
            c.len()
        ));
    }
    if fx.affected_people != n.len() {
        return Err(format!(
            "Fixes says {} people would lose access; {} people have a non-intended blocked pattern",
            fx.affected_people,
            n.len()
        ));
    }
    if fx.prompted_people != p.len() {
        return Err(format!(
            "Fixes says {} people get a new prompt; {} people are only prompted",
            fx.prompted_people,
            p.len()
        ));
    }
    let with_on = |user: &str, f: &dyn Fn(&str) -> bool| {
        v.rows
            .iter()
            .any(|row| row.user_id == user && f(row.with_on.state))
    };
    for user in &n {
        if !with_on(user, &|s| s == "red") {
            return Err(format!(
                "{user} would lose access in Fixes but has no blocked path row with on"
            ));
        }
    }
    for user in &p {
        if !with_on(user, &|s| s != "green") {
            return Err(format!(
                "{user} gets a new prompt in Fixes but every path row of theirs is green with on"
            ));
        }
    }
    Ok(())
}

/// The class of a with-on state: what the Before / After and People tabs say about a path.
fn class_of_state(state: &str) -> Result<&'static str, String> {
    match state {
        "red" => Ok("blocked"),
        "grey" => Ok("can't tell"),
        "yellow" => Ok("prompted"),
        other => Err(format!("a counted pattern's path is {other} with on")),
    }
}

/// Check 4c (one source for lock-outs): for every person in a non-intended Fixes item, the
/// Fixes classification (the pattern's standing) equals the Before / After row's and the People
/// tile's with-on class for that person and app. No tab disagrees, and none is green.
fn class_check(fx: &FixesView, v: &BeforeAfter, people: &People) -> Result<(), String> {
    let mut checked = 0;
    for it in fx.items.iter().filter(|it| it.kind != "intended") {
        for person in &it.people {
            let want = person.standing.word();
            let rows: Vec<&str> = v
                .rows
                .iter()
                .filter(|row| row.user_id == person.user_id && row.app_name == person.app)
                .map(|row| row.with_on.state)
                .collect();
            if rows.is_empty() {
                return Err(format!(
                    "{} in {} is in Fixes but has no Before / After row",
                    person.user_name, person.app
                ));
            }
            let worst = |states: &[&str]| -> Result<&'static str, String> {
                let mut classes = Vec::new();
                for st in states {
                    classes.push(class_of_state(st)?);
                }
                let rank = |c: &str| match c {
                    "blocked" => 0,
                    "can't tell" => 1,
                    _ => 2,
                };
                Ok(classes
                    .into_iter()
                    .min_by_key(|c| rank(c))
                    .unwrap_or("prompted"))
            };
            let got = worst(&rows)?;
            if got != want {
                return Err(format!(
                    "{} in {}: Fixes says {want}, Before / After says {got}",
                    person.user_name, person.app
                ));
            }
            let tiles: Vec<&str> = people
                .persons
                .iter()
                .filter(|pv| pv.user_id == person.user_id)
                .flat_map(|pv| pv.tiles.iter())
                .filter(|t| t.title.ends_with(&format!(": {}", person.app)))
                .map(|t| t.with_on.state)
                .collect();
            let got = worst(&tiles)?;
            if got != want {
                return Err(format!(
                    "{} in {}: Fixes says {want}, People says {got}",
                    person.user_name, person.app
                ));
            }
            checked += 1;
        }
    }
    if checked == 0 {
        return Err("no non-intended person to check".into());
    }
    Ok(())
}

/// The script's Before / After and People sections only toggle classes and `hidden`: no text is
/// written, no element is created, nothing is computed from the data.
fn script_leaves_paths_static(script: &str) -> Result<(), String> {
    let part = between(script, "// ---- Before / After", "// ---- The groups")
        .ok_or("no paths section in the script")?;
    for word in [
        "textContent",
        "createElement",
        "innerHTML",
        "parseData",
        "combine",
        "appendChild",
    ] {
        if part.contains(word) {
            return Err(format!("the paths script uses {word}"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The written page passes every check.

#[test]
fn one_path_per_observed_sign_in_path_and_both_endings_equal_combine_results() {
    let (c, r, s, p) = reports();
    assert!(!r.paths.is_empty());
    paths_check(&r.paths, &s, &p).unwrap();
    // The rehearsal is what the page embeds.
    let html = report_html_with_rehearsal(&c, &r);
    let embed = between(
        &html,
        "<script type=\"application/json\" id=\"report-data\">",
        "</script>",
    )
    .unwrap();
    let embedded: Value = serde_json::from_str(embed).unwrap();
    assert_eq!(embedded["paths"].as_array().unwrap().len(), r.paths.len());
}

#[test]
fn one_risky_and_one_normal_sign_in_on_one_path_show_mixed_with_both_counts() {
    let (_, policies) = snapshot();
    // The risky sign-in is also the one the log says the legacy policy did not consider; the
    // device policy would fail it as the normal one. A third policy only applies to the risky one.
    let mut policies = policies;
    let risky: Policy = serde_json::from_value(json!({
        "id": "00000000-0000-4000-8000-0000000000f09", "displayName": "Block risky sign-ins",
        "state": "enabled",
        "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}, "signInRiskLevels": ["medium", "high"]},
        "grantControls": {"operator": "OR", "builtInControls": ["block"]}
    }))
    .unwrap();
    policies.push(risky);
    let s = vec![
        sign_in(
            "s1",
            "none",
            &[(P_MFA, "success"), (P_DEVICE, "reportOnlyFailure")],
        ),
        sign_in(
            "s2",
            "medium",
            &[
                (P_MFA, "success"),
                ("00000000-0000-4000-8000-0000000000f09", "failure"),
                (P_DEVICE, "reportOnlyFailure"),
            ],
        ),
    ];
    let r = run(&s, &policies);
    assert_eq!(r.paths.len(), 1, "one path");
    let p = &r.paths[0];
    assert_eq!(p.sign_ins, 2);
    assert_eq!(p.today.len(), 2, "today is mixed: {:?}", p.today);
    let blocked = p
        .today
        .iter()
        .find(|q| q.outcome == Outcome::Blocked)
        .unwrap();
    let mfa = p
        .today
        .iter()
        .find(|q| q.outcome == Outcome::MfaOnly)
        .unwrap();
    assert_eq!((blocked.sign_ins, mfa.sign_ins), (1, 1));
    assert_eq!(blocked.when, "when the sign-in risk is medium");
    assert_eq!(mfa.when, "when the sign-in risk is none");
    let e = path_ending(&p.today);
    assert!(e.mixed && e.state == "red", "{e:?}");
    assert!(e.text.starts_with("mixed: blocked for 1 sign-in when the sign-in risk is medium; asked for MFA, then signs in for 1 sign-in when the sign-in risk is none"), "{}", e.text);
    // The tile shows the worst state plus "sometimes".
    let c = coverage();
    let html = report_html_with_rehearsal(&c, &r);
    assert!(panel(&html, "people")
        .contains("mixed: blocked for 1 sign-in when the sign-in risk is medium"));
    assert!(panel(&html, "people").contains("(sometimes)"));
    paths_check(&r.paths, &s, &policies).unwrap();
}

#[test]
fn changed_rows_first_no_change_counts_distinct_people_and_the_filter_data_is_per_person() {
    let (c, r, _, _) = reports();
    let v = before_after(&c, Some(&r));
    let html = report_html_with_rehearsal(&c, &r);
    before_after_check(&v, panel(&html, "before-after")).unwrap();
    assert!(
        v.rows.iter().any(|r| r.changed) && v.rows.iter().any(|r| !r.changed),
        "the fixture has both kinds"
    );
    assert!(panel(&html, "before-after").contains(&ca_rehearsal::report::html_escape(&v.summary)));
    assert!(
        panel(&html, "before-after").contains("id=\"ba-person\"")
            && panel(&html, "before-after").contains("id=\"ba-all\"")
    );
}

#[test]
fn people_tiles_equal_the_library_outcomes_unknown_is_grey_and_no_sign_ins_is_never_green() {
    let (c, r, _, _) = reports();
    let v = people_view(&c, Some(&r));
    people_check(&v, &r, &c).unwrap();
    let html = report_html_with_rehearsal(&c, &r);
    let pp = panel(&html, "people");
    assert!(pp.contains("id=\"pp-person\"") && pp.contains("id=\"pp-on\""));
    // A person in the directory with no sign-ins: the sentence, no tile, grey.
    let none = v
        .persons
        .iter()
        .find(|p| p.tiles.is_empty())
        .expect("the fixture coverage has an account with no sign-ins");
    assert!(none.none_text.contains("No sign-ins in the window"));
    assert!(pp.contains(&format!(
        "<p class=\"tile st-grey none\">{}</p>",
        ca_rehearsal::report::html_escape(&none.none_text)
    )));
    // A can't-tell dependency: the log names a policy the policies read does not hold.
    let (_, policies) = snapshot();
    let s = vec![sign_in(
        "s1",
        "none",
        &[
            ("00000000-0000-4000-8000-0000000000f77", "success"),
            (P_DEVICE, "reportOnlyFailure"),
        ],
    )];
    let r2 = run(&s, &policies);
    let v2 = people_view(&c, Some(&r2));
    let tile = &v2
        .persons
        .iter()
        .find(|p| !p.tiles.is_empty())
        .unwrap()
        .tiles[0];
    assert_eq!(tile.today.state, "grey");
    assert!(tile.today.text.starts_with("can't tell: nothing required; also a requirement the tool can't read if policy 00000000-0000-4000-8000-0000000000f77 applies (can't tell: policy 00000000-0000-4000-8000-0000000000f77 is in the sign-in log but was not read)"), "{}", tile.today.text);
    people_check(&v2, &r2, &c).unwrap();
}

#[test]
fn before_after_and_people_sentences_agree_with_the_details_tables() {
    let (c, r, _, _) = reports();
    let v = before_after(&c, Some(&r));
    details_cross_check(&v, &r).unwrap();
    // The Fixes headline lines: user.two is blocked (N), user.three is only prompted (P); the
    // Before / After rows and the lock-out count say the same.
    let fx = fixes_view(&c, Some(&r));
    headline_cross_check(&v, &fx, &r).unwrap();
    assert_eq!(
        (fx.affected_people, fx.prompted_people, fx.cant_tell_people),
        (2, 0, 0)
    );
    assert!(
        v.summary.ends_with("become a lock-out.") || v.summary.ends_with("becomes a lock-out."),
        "{}",
        v.summary
    );
    let p = people_view(&c, Some(&r));
    for person in &p.persons {
        for t in &person.tiles {
            let row = v
                .rows
                .iter()
                .find(|row| {
                    row.user_id == person.user_id
                        && t.title == format!("{}: {}", row.device_text, row.app_name)
                })
                .unwrap();
            assert_eq!(
                (&t.today, &t.with_on, &t.fix),
                (&row.today, &row.with_on, &row.fix)
            );
        }
    }
}

#[test]
fn csp_hashes_match_and_hostile_names_stay_inert_in_rows_and_tiles() {
    let payload = "</script><img src=x onerror=alert(1)>&\"";
    let (c, mut r, _, _) = reports();
    r.paths[0].key.user_name = payload.into();
    r.paths[0].key.app_name = format!("app {payload}");
    r.paths[0].key.operating_system = Some(format!("os {payload}"));
    let html = report_html_with_rehearsal(&c, &r);
    let csp = between(
        &html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"",
        "\">",
    )
    .unwrap();
    assert!(csp.contains(&format!("script-src '{}'", csp_hash(inline_script(&html)))));
    assert!(csp.contains(&format!(
        "style-src '{}'",
        csp_hash(between(&html, "<style>", "</style>").unwrap())
    )));
    assert_eq!(html.matches("<script>").count(), 1);
    for id in ["before-after", "people"] {
        let p = panel(&html, id);
        assert!(!p.contains(payload), "{id} carries the raw payload");
        assert!(
            p.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;&amp;&quot;"),
            "{id}"
        );
        assert!(!p.contains("<img"), "{id}");
    }
    script_leaves_paths_static(inline_script(&html)).unwrap();
}

#[test]
fn both_tabs_use_plain_language_and_show_their_content_without_scripts() {
    let (c, r, _, _) = reports();
    let html = report_html_with_rehearsal(&c, &r);
    for id in ["before-after", "people"] {
        let p = panel(&html, id).to_lowercase();
        for word in [
            "group",
            "at rest",
            "grant",
            "trust type",
            "json",
            "coming next",
        ] {
            assert!(!p.contains(word), "{id} says {word:?}");
        }
        assert!(!p.contains(" hidden"), "{id} hides content in the HTML");
    }
    assert!(panel(&html, "before-after").contains("<table id=\"ba-table\">"));
    assert!(panel(&html, "people").contains("<ul class=\"tiles\">"));
}

// ---------------------------------------------------------------------------------------------
// Check 7: the mutants, each killed by a named check.

#[test]
fn mutant_dropping_a_path_row_is_caught_by_paths_check() {
    let (_, r, s, p) = reports();
    let mut mutant = r.paths.clone();
    mutant.remove(0);
    assert!(paths_check(&mutant, &s, &p)
        .unwrap_err()
        .contains("distinct observed paths"));
}

#[test]
fn mutant_showing_the_first_sign_ins_ending_for_a_mixed_path_is_caught_by_paths_check() {
    let (_, policies) = snapshot();
    let s = vec![
        sign_in(
            "s1",
            "none",
            &[(P_MFA, "success"), (P_DEVICE, "reportOnlyFailure")],
        ),
        sign_in(
            "s2",
            "none",
            &[
                (P_MFA, "success"),
                (P_LEGACY, "failure"),
                (P_DEVICE, "reportOnlyFailure"),
            ],
        ),
    ];
    let r = run(&s, &policies);
    assert_eq!(r.paths[0].today.len(), 2);
    paths_check(&r.paths, &s, &policies).unwrap();
    let mut mutant = r.paths.clone();
    let first = mutant[0].today[0].clone();
    mutant[0].today = vec![EndingPart {
        sign_ins: 2,
        when: String::new(),
        ..first
    }];
    assert!(paths_check(&mutant, &s, &policies)
        .unwrap_err()
        .contains("is not combine_results"));
}

#[test]
fn mutant_recomputing_the_with_on_ending_in_the_script_is_caught_by_script_leaves_paths_static() {
    let (c, r, _, _) = reports();
    let html = report_html_with_rehearsal(&c, &r);
    let script = inline_script(&html);
    script_leaves_paths_static(script).unwrap();
    let mutant = script.replace(
        "baRender();\n  }",
        "baRender();\n    baRows[0].cells[5].textContent = combine(baRows[0]);\n  }",
    );
    assert_ne!(mutant, script);
    assert!(script_leaves_paths_static(&mutant)
        .unwrap_err()
        .contains("textContent"));
    assert!(
        !html.replace(script, &mutant).contains(&csp_hash(&mutant)),
        "the pinned hash no longer matches"
    );
}

#[test]
fn mutant_showing_a_cant_tell_tile_green_is_caught_by_people_check() {
    let (c, _, _, _) = reports();
    let (_, policies) = snapshot();
    let s = vec![sign_in(
        "s1",
        "none",
        &[("00000000-0000-4000-8000-0000000000f77", "success")],
    )];
    let r = run(&s, &policies);
    let mut v = people_view(&c, Some(&r));
    let person = v.persons.iter_mut().find(|p| !p.tiles.is_empty()).unwrap();
    person.tiles[0].today.state = "green";
    person.tiles[0].today.text = "signs in with nothing asked".into();
    assert!(people_check(&v, &r, &c)
        .unwrap_err()
        .contains("is not the library's"));
}

#[test]
fn mutant_showing_a_person_with_no_sign_ins_green_is_caught_by_people_check() {
    let (c, r, _, _) = reports();
    let mut v = people_view(&c, Some(&r));
    let person = v.persons.iter_mut().find(|p| p.tiles.is_empty()).unwrap();
    person.none_text = "Signs in fine.".into();
    assert!(people_check(&v, &r, &c)
        .unwrap_err()
        .contains("no sentence"));
}

#[test]
fn mutant_fixes_headline_counting_a_prompted_person_as_blocked_is_caught_by_headline_cross_check() {
    let (c, r, _, _) = reports();
    let v = before_after(&c, Some(&r));
    let mut fx = fixes_view(&c, Some(&r));
    headline_cross_check(&v, &fx, &r).unwrap();
    fx.affected_people += 1;
    assert_eq!(
        headline_cross_check(&v, &fx, &r),
        Err(
            "Fixes says 3 people would lose access; 2 people have a non-intended blocked pattern"
                .into()
        )
    );
    let mut fx = fixes_view(&c, Some(&r));
    fx.prompted_people = 1;
    assert_eq!(
        headline_cross_check(&v, &fx, &r),
        Err("Fixes says 1 people get a new prompt; 0 people are only prompted".into())
    );
    let mut fx = fixes_view(&c, Some(&r));
    fx.cant_tell_people = 1;
    assert_eq!(
        headline_cross_check(&v, &fx, &r),
        Err("Fixes says 1 people are can't tell; 0 people have a can't-tell pattern".into())
    );
    // A blocked person shown as a prompt-only row with on is caught too.
    let fx = fixes_view(&c, Some(&r));
    let mut v = before_after(&c, Some(&r));
    for row in v.rows.iter_mut().filter(|row| row.with_on.state == "red") {
        row.with_on.state = "yellow";
    }
    assert!(headline_cross_check(&v, &fx, &r)
        .unwrap_err()
        .ends_with("has no blocked path row with on"));
}

#[test]
fn mutant_summing_people_across_rows_is_caught_by_before_after_check() {
    let (c, r, _, _) = reports();
    let html = report_html_with_rehearsal(&c, &r);
    let mut v = before_after(&c, Some(&r));
    v.no_change_people = v.no_change_rows;
    assert_ne!(
        v.no_change_people,
        v.rows
            .iter()
            .filter(|r| !r.changed)
            .map(|r| r.user_id.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        "the fixture has a person with two no-change paths"
    );
    assert!(before_after_check(&v, panel(&html, "before-after"))
        .unwrap_err()
        .contains("distinct people"));
}

#[test]
fn mutant_changed_row_after_a_no_change_row_is_caught_by_before_after_check() {
    let (c, r, _, _) = reports();
    let html = report_html_with_rehearsal(&c, &r);
    let mut v = before_after(&c, Some(&r));
    v.rows.reverse();
    assert!(before_after_check(&v, panel(&html, "before-after"))
        .unwrap_err()
        .contains("changed row comes after"));
}

// ---------------------------------------------------------------------------------------------
// One source for lock-outs (the known issue of the Before / After PR): the replay's can-be-met
// is carried into groups[] by the one classifier, so a reportOnlyInterrupted sign-in whose
// requirement cannot be met is blocked on every tab.

#[test]
fn user_three_is_blocked_on_fixes_before_after_and_people_and_in_nobody_s_prompt_line() {
    let (c, r, _, _) = reports();
    let fx = fixes_view(&c, Some(&r));
    let v = before_after(&c, Some(&r));
    let p = people_view(&c, Some(&r));
    class_check(&fx, &v, &p).unwrap();
    headline_cross_check(&v, &fx, &r).unwrap();
    let three = "00000000-0000-4000-8000-0000000000a3";
    // The pattern: the log says interrupted, the replay says cannot be met, the standing is
    // blocked.
    let g = r.groups.iter().find(|g| g.key.user_id == three).unwrap();
    assert_eq!(
        (g.would_block, g.would_challenge),
        (0, 1),
        "the log's counts stay"
    );
    assert_eq!(g.can_be_met, ca_rehearsal::rehearsal::Met::No);
    assert_eq!(g.standing, Standing::Blocked);
    assert_eq!((g.blocked, g.prompted, g.cant_tell), (1, 0, 0));
    // Fixes: in N, not P; the fix item unblocks; the person line says blocked and why.
    assert_eq!(
        (fx.affected_people, fx.prompted_people, fx.cant_tell_people),
        (2, 0, 0)
    );
    assert_eq!(
        fx.verdict,
        "2 people would lose access; do these 2 things first"
    );
    assert_eq!(
        fx.prompt,
        "Nobody would get a new sign-in prompt (MFA or device check)"
    );
    let item = fx
        .items
        .iter()
        .find(|it| it.people.iter().any(|p| p.user_id == three))
        .unwrap();
    assert_eq!(item.kind, "fix-first");
    assert!(item.unblocks);
    assert_eq!(item.badge, "1 person locked out otherwise");
    let line = item.people.iter().find(|p| p.user_id == three).unwrap();
    assert_eq!(line.standing, Standing::Blocked);
    assert!(line.text.contains("1 would be blocked"), "{}", line.text);
    assert!(line.text.contains("lock-out"), "{}", line.text);
    // Who is affected: blocked 1, prompted 0.
    let who = fx.who.iter().find(|w| w.user_id == three).unwrap();
    assert_eq!((who.blocked, who.prompted, who.cant_tell), (1, 0, 0));
    // Policies: the compliant-device row counts the lock-out as blocked.
    let rows = policy_rows(&r);
    let dev = rows.iter().find(|row| row.policy_id == P_DEVICE).unwrap();
    assert_eq!((dev.blocked, dev.prompted, dev.cant_tell), (4, 0, 0));
    assert!(
        dev.hit_text.starts_with("4 would be blocked, 2 people"),
        "{}",
        dev.hit_text
    );
    // Before / After: red with on, and a lock-out in the summary count.
    let row = v
        .rows
        .iter()
        .find(|row| row.user_id == three && row.app_name == "Example Mail")
        .unwrap();
    assert_eq!(row.with_on.state, "red");
    assert!(
        row.with_on.text.starts_with("blocked in effect"),
        "{}",
        row.with_on.text
    );
    assert!(row.changed && row.today.state != "red");
    let want = v
        .rows
        .iter()
        .filter(|r| r.changed && r.with_on.state == "red" && r.today.state != "red")
        .count();
    assert_eq!(v.lock_outs, want);
    // People: the tile is red.
    let tile = p
        .persons
        .iter()
        .find(|pv| pv.user_id == three)
        .unwrap()
        .tiles
        .iter()
        .find(|t| t.title.ends_with(": Example Mail"))
        .unwrap();
    assert_eq!(tile.with_on.state, "red");
}

/// A sign-in the log says passed under a report-only policy whose requirement the replay says
/// cannot be met: the two sources disagree, so it is can't tell (grey) on every tab, never
/// green and never a prompt, and ready to enforce stays no.
#[test]
fn success_with_cannot_be_met_is_cant_tell_on_every_tab_and_keeps_the_verdict_no() {
    let (_, policies) = snapshot();
    let mut s: Vec<Value> = (8..15)
        .map(|day| {
            let mut v = sign_in(
                &format!("s{day}"),
                "none",
                &[(P_MFA, "success"), (P_DEVICE, "reportOnlySuccess")],
            );
            v["createdDateTime"] = json!(format!("2026-12-{day:02}T10:00:00Z"));
            v
        })
        .collect();
    let r = run(&s, &policies);
    assert_eq!(r.groups.len(), 1);
    let g = &r.groups[0];
    assert_eq!((g.would_block, g.would_challenge), (0, 0));
    assert_eq!(g.can_be_met, ca_rehearsal::rehearsal::Met::No);
    assert!(matches!(g.standing, Standing::CantTell { .. }));
    assert_eq!((g.blocked, g.prompted, g.cant_tell), (0, 0, 7));
    assert_eq!(r.counted_sign_ins, 7);
    assert_eq!(r.readiness.days_of_data, 7);
    assert_eq!(r.readiness.cant_tell, 1);
    assert_eq!(r.readiness.verdict, ca_rehearsal::Verdict::No);
    let c = coverage();
    let fx = fixes_view(&c, Some(&r));
    let v = before_after(&c, Some(&r));
    let p = people_view(&c, Some(&r));
    class_check(&fx, &v, &p).unwrap();
    headline_cross_check(&v, &fx, &r).unwrap();
    assert_eq!(
        (fx.affected_people, fx.prompted_people, fx.cant_tell_people),
        (0, 0, 1)
    );
    assert_eq!(fx.verdict_key, "no");
    assert!(
        fx.cant_tell.starts_with("1 person: can't tell yet"),
        "{}",
        fx.cant_tell
    );
    assert_eq!(
        fx.verdict,
        "Nobody is known to lose access yet; 1 person can't tell"
    );
    let row = &v.rows[0];
    assert_eq!(row.with_on.state, "grey");
    assert!(
        row.with_on
            .text
            .starts_with("can't tell: the log and the replay disagree"),
        "{}",
        row.with_on.text
    );
    // Mutant: the same disagreement shown green on Before / After is caught by the class check.
    let mut green = before_after(&c, Some(&r));
    green.rows[0].with_on.state = "green";
    assert_eq!(
        class_check(&fx, &green, &p),
        Err("a counted pattern's path is green with on".into())
    );
    // Mutant: shown as a prompt (yellow) is caught too.
    let mut yellow = before_after(&c, Some(&r));
    yellow.rows[0].with_on.state = "yellow";
    assert_eq!(
        class_check(&fx, &yellow, &p),
        Err("user.two@example.invalid in Example Portal: Fixes says can't tell, Before / After says prompted".into())
    );
    // The same sign-ins, with the replay agreeing (a compliant device): nothing is counted.
    for v in &mut s {
        v["deviceDetail"]["isCompliant"] = json!(true);
        v["deviceDetail"]["isManaged"] = json!(true);
    }
    let r = run(&s, &policies);
    assert!(r.groups.is_empty());
    assert_eq!(r.readiness.cant_tell, 0);
}

#[test]
fn mutant_before_after_reading_the_log_result_for_user_three_is_caught_by_class_check() {
    let (c, r, _, _) = reports();
    let fx = fixes_view(&c, Some(&r));
    let p = people_view(&c, Some(&r));
    let mut v = before_after(&c, Some(&r));
    class_check(&fx, &v, &p).unwrap();
    // The mutant: the row shows the log's word (asked for MFA, yellow) for user.three.
    let row = v
        .rows
        .iter_mut()
        .find(|row| row.user_name == "user.three@example.invalid" && row.app_name == "Example Mail")
        .unwrap();
    row.with_on.state = "yellow";
    assert_eq!(
        class_check(&fx, &v, &p),
        Err("user.three@example.invalid in Example Mail: Fixes says blocked, Before / After says prompted".into())
    );
    // And the People tile alone.
    let v = before_after(&c, Some(&r));
    let mut p = people_view(&c, Some(&r));
    let tile = p
        .persons
        .iter_mut()
        .find(|pv| pv.user_name == "user.three@example.invalid")
        .unwrap()
        .tiles
        .iter_mut()
        .find(|t| t.title.ends_with(": Example Mail"))
        .unwrap();
    tile.with_on.state = "yellow";
    assert_eq!(
        class_check(&fx, &v, &p),
        Err(
            "user.three@example.invalid in Example Mail: Fixes says blocked, People says prompted"
                .into()
        )
    );
}

/// Mutant (caught by a screenshot before this check existed): a blocked standing shown with the
/// replay's can't-tell words and swatch.
#[test]
fn mutant_red_tile_with_the_replays_cant_tell_words_is_caught_by_people_check() {
    let (c, r, _, _) = reports();
    let mut v = people_view(&c, Some(&r));
    people_check(&v, &r, &c).unwrap();
    let tile = v
        .persons
        .iter_mut()
        .find(|p| p.user_name == "user.two@example.invalid")
        .unwrap()
        .tiles
        .iter_mut()
        .find(|t| t.title.starts_with("Windows 11"))
        .unwrap();
    assert_eq!(tile.with_on.state, "red");
    assert!(
        tile.with_on
            .text
            .starts_with("blocked: the sign-in log says"),
        "{}",
        tile.with_on.text
    );
    tile.with_on.text =
        "can't tell: MFA plus device, but whether this sign-in can meet it depends on case.browser"
            .into();
    // The equality with the library's own ending catches it first; the first-word guard is
    // what would catch the library itself printing the wrong words.
    let err = people_check(&v, &r, &c).unwrap_err();
    assert!(
        err.contains("is not the library's") || err.contains("is red but says"),
        "{err}"
    );
}
