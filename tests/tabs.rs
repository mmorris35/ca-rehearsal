//! The tabbed report: the Fixes tab (fix list, verdict, who is affected, could not be read), the
//! Policies tab, the moved Pachinko and Details content, the pinned policy and the mutants.
//! Each check is a function here, used by the test that proves the written page passes it and
//! by the mutant test that proves a broken page fails it.

use ca_rehearsal::coverage::CoverageReport;
use ca_rehearsal::overview::{
    fix_list, fixes_view, not_read_sentence, policy_rows, verdict_sentence, FixItem, FixesView,
};
use ca_rehearsal::rehearsal::{CauseMatch, Explanation, Group};
use ca_rehearsal::report::{csp_hash, html_escape, report_html, report_html_with_rehearsal, TABS};
use ca_rehearsal::{OutcomeKind, RehearsalReport};
use serde_json::Value;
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

fn reports() -> (CoverageReport, RehearsalReport) {
    (
        serde_json::from_str(&fixture("coverage-report.json")).unwrap(),
        serde_json::from_str(&fixture("rehearsal-report.json")).unwrap(),
    )
}

fn page() -> (String, CoverageReport, RehearsalReport) {
    let (c, r) = reports();
    (report_html_with_rehearsal(&c, &r), c, r)
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let a = s.find(start)? + start.len();
    let b = a + s[a..].find(end)?;
    Some(&s[a..b])
}

/// A tab panel's inner HTML (without the wrapper section).
fn panel<'a>(html: &'a str, id: &str) -> &'a str {
    let open = format!("<section class=\"panel\" id=\"panel-{id}\"");
    let a = html.find(&open).expect("the panel") + open.len();
    let a = a + html[a..].find('\n').unwrap() + 1;
    // The panel ends at the next panel, or at the data embeds.
    let rest = &html[a..];
    let b = rest
        .find("<section class=\"panel\"")
        .unwrap_or_else(|| rest.find("<script type=\"application/json\"").unwrap());
    rest[..b].strip_suffix("</section>\n").expect("closed")
}

fn inline_script(html: &str) -> &str {
    between(html, "<script>", "</script>").expect("one inline script")
}

fn cause_id(g: &Group) -> Option<&str> {
    match &g.explanation {
        Explanation::Cause(c) => Some(c.id.as_str()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// The checks.

/// Check 1: every item's people and counts equal the groups it was built from; an item built from
/// a cause row holds groups of that one cause id under one policy; an unexplained or ambiguous
/// group is an item of its own; the order is fix-first, needs-a-look, intended; every counted
/// group is in exactly one item.
fn items_check(items: &[FixItem], r: &RehearsalReport) -> Result<(), String> {
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    let rank = |k: &str| match k {
        "fix-first" => 0,
        "needs-a-look" => 1,
        "intended" => 2,
        _ => 9,
    };
    for (n, it) in items.iter().enumerate() {
        let groups: Vec<&Group> = it.group_indexes.iter().map(|i| &r.groups[*i]).collect();
        if groups.is_empty() {
            return Err(format!("item {n} has no groups"));
        }
        for i in &it.group_indexes {
            if !seen.insert(*i) {
                return Err(format!("group {i} is in two items"));
            }
        }
        let ids: BTreeSet<Option<&str>> = groups.iter().map(|g| cause_id(g)).collect();
        if ids.len() != 1 {
            return Err(format!("item {n} mixes cause ids {ids:?}"));
        }
        if groups.iter().any(|g| g.key.policy_id != it.policy_id) {
            return Err(format!("item {n} mixes policies"));
        }
        match it.kind {
            "needs-a-look" if groups.len() != 1 => {
                return Err(format!(
                    "needs-a-look item {n} holds {} groups",
                    groups.len()
                ));
            }
            "fix-first" | "intended" if ids.contains(&None) => {
                return Err(format!("item {n} has no cause row but is {}", it.kind));
            }
            _ => {}
        }
        let people: BTreeSet<&str> = groups.iter().map(|g| g.key.user_id.as_str()).collect();
        if it.people_count != people.len() || it.people.len() != groups.len() {
            return Err(format!("item {n}: people do not match its groups"));
        }
        let sum = |f: fn(&Group) -> usize| groups.iter().map(|g| f(g)).sum::<usize>();
        if it.would_block != sum(|g| g.would_block)
            || it.would_challenge != sum(|g| g.would_challenge)
            || it.sign_ins != sum(|g| g.sign_ins)
        {
            return Err(format!("item {n}: counts do not match its groups"));
        }
        if n > 0 && rank(items[n - 1].kind) > rank(it.kind) {
            return Err(format!(
                "item {n} ({}) comes after {}",
                it.kind,
                items[n - 1].kind
            ));
        }
    }
    let counted: BTreeSet<usize> = r
        .groups
        .iter()
        .enumerate()
        .filter(|(_, g)| g.would_block + g.would_challenge > 0)
        .map(|(i, _)| i)
        .collect();
    if seen != counted {
        return Err("the items do not cover exactly the counted groups".into());
    }
    Ok(())
}

/// Check 2: the N in the verdict sentence equals the number of distinct people in the fix-first
/// and needs-a-look items, and "Who is affected" lists each person once.
fn verdict_n_check(v: &FixesView) -> Result<(), String> {
    let distinct: BTreeSet<&str> = v
        .items
        .iter()
        .filter(|it| it.kind != "intended")
        .flat_map(|it| it.people.iter().map(|p| p.user_id.as_str()))
        .collect();
    let first = v.verdict.split_whitespace().next().unwrap_or("");
    let n: usize = if first == "Nobody" {
        0
    } else {
        first
            .parse()
            .map_err(|_| format!("verdict does not start with a count: {}", v.verdict))?
    };
    if n != distinct.len() {
        return Err(format!(
            "the verdict says {n} people; {} distinct people are in the items",
            distinct.len()
        ));
    }
    if v.affected_people != distinct.len() {
        return Err("affected_people is not the distinct count".into());
    }
    let ids: BTreeSet<&str> = v.who.iter().map(|w| w.user_id.as_str()).collect();
    if ids.len() != v.who.len() {
        return Err("a person is listed twice in Who is affected".into());
    }
    Ok(())
}

/// Check 3: the Policies table has one row per report-only policy, each equal to the library's
/// single-policy line, and no row that adds policies together.
fn policies_table_check(panel_html: &str, r: &RehearsalReport) -> Result<(), String> {
    let body = between(panel_html, "<tbody>\n", "</tbody>").ok_or("no table body")?;
    let rows: Vec<&str> = body.lines().filter(|l| l.starts_with("<tr>")).collect();
    if rows.len() != r.policies.len() {
        return Err(format!(
            "{} rows for {} policies",
            rows.len(),
            r.policies.len()
        ));
    }
    for (row, line) in rows.iter().zip(policy_rows(r)) {
        let p = r.policies.iter().find(|p| p.id == line.policy_id).unwrap();
        if line.patterns != p.groups
            || line.would_block != p.would_block
            || line.would_challenge != p.would_challenge
        {
            return Err(format!("row for {} differs from policies[]", p.name));
        }
        let cells: Vec<&str> = row
            .split("<td>")
            .skip(1)
            .map(|c| c.split("</td>").next().unwrap())
            .collect();
        if cells.first() != Some(&html_escape(&p.name).as_str())
            || cells.get(1) != Some(&html_escape(&line.hit_text).as_str())
        {
            return Err(format!(
                "row for {} does not print the library's line",
                p.name
            ));
        }
    }
    let lower = panel_html.to_lowercase();
    for bad in ["total", "all policies", "combined", "together would"] {
        if lower.contains(bad) {
            return Err(format!("the Policies tab says {bad:?}"));
        }
    }
    Ok(())
}

/// Check 4: the moved sections equal main 0392c4e5's, byte for byte, minus the wrapper.
fn sections(html: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for id in ["ov-headline", "ov-users", "ov-heatmap", "ov-pachinko"] {
        let open = format!("<section class=\"ov\" id=\"{id}\">");
        let a = html.find(&open).expect(id);
        let b = a + html[a..].find("</section>\n").unwrap() + "</section>\n".len();
        out.insert(id.to_string(), html[a..b].to_string());
    }
    let cov = "<h1>Conditional Access coverage</h1>\n";
    if let Some(a) = html.find("<h1>Conditional Access rehearsal</h1>\n") {
        let b = html.find(cov).unwrap();
        out.insert("rehearsal".into(), html[a..b].to_string());
    }
    let a = html.find(cov).unwrap();
    let b = html.find("<script type=\"application/json\"").unwrap();
    let region = html[a..b]
        .strip_suffix("</section>\n")
        .unwrap_or(&html[a..b]);
    out.insert("coverage".into(), region.to_string());
    out
}

fn sections_check(html: &str, main_key: &str) -> Result<(), String> {
    let main: Value = serde_json::from_str(&fixture("sections-main-0392c4e5.json")).unwrap();
    let main = main[main_key].as_object().ok_or("no main sections")?;
    let now = sections(html);
    if now.len() != main.len() {
        return Err(format!(
            "{} sections now, {} at main",
            now.len(),
            main.len()
        ));
    }
    for (k, v) in main {
        if now.get(k).map(String::as_str) != v.as_str() {
            return Err(format!("section {k} differs from main 0392c4e5"));
        }
    }
    Ok(())
}

/// Check 7 (JS computes a count): the script never names an element of the Fixes or Policies
/// tabs, so it cannot write into them.
fn script_leaves_fixes_static(script: &str) -> Result<(), String> {
    for bad in [
        "fx-",
        "pol-",
        "panel-fixes",
        "panel-policies",
        "fixitem",
        "badge",
    ] {
        if script.contains(bad) {
            return Err(format!("the script names {bad:?}"));
        }
    }
    Ok(())
}

/// The plain-language rule for the Fixes and Policies tabs.
fn plain_language_check(panel_html: &str) -> Result<(), String> {
    let lower = panel_html.to_lowercase();
    for bad in ["grant control", "trust type", "at rest"] {
        if lower.contains(bad) {
            return Err(format!("the tab says {bad:?}"));
        }
    }
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .collect();
    if words.iter().any(|w| *w == "group" || *w == "groups") {
        return Err("the tab says \"group\"".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Check 1.

#[test]
fn fix_items_equal_the_groups_they_were_built_from() {
    let (_, r) = reports();
    let items = fix_list(&r);
    items_check(&items, &r).unwrap();
    let kinds: Vec<&str> = items.iter().map(|it| it.kind).collect();
    assert_eq!(
        kinds,
        ["fix-first", "fix-first", "needs-a-look", "intended"],
        "fix-first, then needs-a-look, then intended"
    );
    // The two unmanaged-device groups of one person are one item with one person.
    assert_eq!(items[0].cause_id, "unmanaged-device");
    assert_eq!(items[0].group_indexes, vec![3, 4]);
    assert_eq!(items[0].people_count, 1);
    assert_eq!(items[0].people.len(), 2);
    assert_eq!(items[0].badge, "1 person locked out otherwise");
    assert_eq!(items[1].cause_id, "managed-not-compliant");
    assert_eq!(items[1].badge, "1 person asked for MFA otherwise");
    assert_eq!(items[2].cause_id, "unexplained");
    assert_eq!(items[2].group_indexes, vec![5]);
    assert!(items[2].title.starts_with("Decide:"));
    assert_eq!(items[3].cause_id, "legacy-client");
    assert_eq!(items[3].group_indexes, vec![0, 1, 2]);
    assert_eq!(items[3].people_count, 2);
    assert_eq!(items[3].badge, "intended, 2 people");
    // Within an item, most blocked first.
    assert!(items[3].people[0].would_block >= items[3].people[1].would_block);
}

#[test]
fn two_cause_rows_with_the_same_fix_wording_stay_two_items() {
    let (_, mut r) = reports();
    let fix = match &r.groups[3].explanation {
        Explanation::Cause(c) => c.fix.clone(),
        _ => unreachable!(),
    };
    if let Explanation::Cause(c) = &mut r.groups[6].explanation {
        c.fix = fix.clone();
        c.outcome = OutcomeKind::FixFirst;
    }
    let items = fix_list(&r);
    items_check(&items, &r).unwrap();
    let same: Vec<&FixItem> = items.iter().filter(|it| it.title == fix).collect();
    assert_eq!(same.len(), 2, "same wording, different ids: two items");
    assert_ne!(same[0].cause_id, same[1].cause_id);
}

#[test]
fn unexplained_and_ambiguous_groups_are_needs_a_look_items_one_each() {
    let (_, mut r) = reports();
    r.groups[6].explanation = Explanation::Ambiguous {
        matches: vec![
            CauseMatch {
                id: "a".into(),
                outcome: OutcomeKind::FixFirst,
                cause: "cause a".into(),
                fix: "fix a".into(),
            },
            CauseMatch {
                id: "b".into(),
                outcome: OutcomeKind::Intended,
                cause: "cause b".into(),
                fix: "fix b".into(),
            },
        ],
    };
    let items = fix_list(&r);
    items_check(&items, &r).unwrap();
    let look: Vec<&FixItem> = items
        .iter()
        .filter(|it| it.kind == "needs-a-look")
        .collect();
    assert_eq!(look.len(), 2);
    assert_eq!(look[1].cause_id, "ambiguous");
    assert!(look[1].why.contains("2 cause rows match"));
    assert!(look[1].why.contains("cause a (fix: fix a)"));
    assert_eq!(items.iter().filter(|it| it.kind == "fix-first").count(), 1);
}

// ---------------------------------------------------------------------------------------------
// Check 2.

#[test]
fn verdict_and_could_not_be_read_sentences_come_from_the_library() {
    let (html, c, r) = page();
    let v = fixes_view(&c, Some(&r));
    assert_eq!(
        v.verdict,
        "2 people would lose access; do these 2 things first"
    );
    assert_eq!((v.affected_people, v.fix_first_items), (2, 2));
    assert_eq!(v.verdict_key, "no", "the readiness verdict's colour");
    assert_eq!(
        v.not_read,
        "2 sign-in fields could not be read (compliant network, named location); a policy \
         condition that needs one of them is shown as not evaluated rather than guessed."
    );
    assert_eq!(
        not_read_sentence(&[]),
        "Every sign-in field the rehearsal uses could be read."
    );
    let fixes = panel(&html, "fixes");
    assert!(fixes.contains(&html_escape(&v.verdict)));
    assert!(fixes.contains(&html_escape(&v.not_read)));
    assert!(fixes.contains("1 item is the block you intended and needs nothing."));
    // Zero and no-rehearsal cases.
    assert_eq!(
        verdict_sentence(&[]),
        "Nobody would lose access; nothing to do first"
    );
    let none = fixes_view(&c, None);
    assert_eq!(none.verdict, "No sign-in rehearsal in this report");
    assert!(none.items.is_empty() && none.who.is_empty());
}

#[test]
fn verdict_n_counts_distinct_people_including_a_needs_a_look_person() {
    let (c, r) = reports();
    let v = fixes_view(&c, Some(&r));
    verdict_n_check(&v).unwrap();
    // user.two is in the unmanaged-device fix AND in the needs-a-look item: the sum of the
    // non-intended items' people is one higher than N.
    let summed: usize = v
        .items
        .iter()
        .filter(|it| it.kind != "intended")
        .map(|it| it.people_count)
        .sum();
    assert_eq!(summed, 3);
    assert_eq!(v.affected_people, 2);
    let look = v.items.iter().find(|it| it.kind == "needs-a-look").unwrap();
    assert_eq!(look.people[0].user_name, "user.two@example.invalid");
    let two = v
        .who
        .iter()
        .find(|w| w.user_name == "user.two@example.invalid")
        .unwrap();
    assert_eq!(two.items, vec![1, 3], "listed once, with both items");
    assert_eq!(two.items_text, "fix 1, needs a look 3");
    assert_eq!(two.would_block, 3);
    assert_eq!(v.who.len(), 4, "each person once");
    assert!(v.who[0].would_block >= v.who[1].would_block);
    // The intended-only person counts in Who is affected, not in N.
    assert!(v.who.iter().any(|w| w.items_text == "intended 4"));
    assert!(v
        .everyone_else
        .starts_with("Everyone else (2 enabled accounts)"));
}

// ---------------------------------------------------------------------------------------------
// Check 3.

#[test]
fn policies_rows_equal_the_single_policy_results_and_nothing_sums_them() {
    let (html, _, r) = page();
    let pol = panel(&html, "policies");
    policies_table_check(pol, &r).unwrap();
    let rows = policy_rows(&r);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].hit_text, "4 would be blocked, 2 people");
    assert_eq!(
        (rows[0].intended, rows[0].fix_first, rows[0].needs_a_look),
        (3, 0, 0)
    );
    assert_eq!(
        rows[1].hit_text,
        "3 would be blocked and 1 asked for MFA, 2 people"
    );
    assert_eq!(
        (rows[1].intended, rows[1].fix_first, rows[1].needs_a_look),
        (0, 3, 1)
    );
    assert_eq!(
        rows[2].hit_text,
        "nothing: no sign-in in the window would change"
    );
    assert!(pol.contains("never added up"));
    assert!(
        !pol.contains("<input") && !pol.contains("<button"),
        "no toggles"
    );
}

// ---------------------------------------------------------------------------------------------
// Check 4.

#[test]
fn pachinko_and_details_tabs_hold_main_0392c4e5_sections_byte_for_byte() {
    let (html, c, _) = page();
    sections_check(&html, "with-rehearsal").unwrap();
    sections_check(&report_html(&c), "coverage-only").unwrap();
    // And on the right tabs.
    assert!(panel(&html, "pachinko").contains("<section class=\"ov\" id=\"ov-pachinko\">"));
    let details = panel(&html, "details");
    for id in ["ov-headline", "ov-users", "ov-heatmap"] {
        assert!(
            details.contains(&format!("<section class=\"ov\" id=\"{id}\">")),
            "{id}"
        );
    }
    assert!(details.contains("<h1>Conditional Access rehearsal</h1>"));
    assert!(details.contains("<h1>Conditional Access coverage</h1>"));
    assert!(details.contains("<tbody id=\"matrix-body\">"));
    assert!(!details.contains("ov-pachinko"));
}

// ---------------------------------------------------------------------------------------------
// Check 5.

#[test]
fn csp_hashes_match_the_tabbed_page_and_hostile_names_are_escaped() {
    let payload = "</script><img src=x onerror=alert(1)>&\"";
    let (mut c, mut r) = reports();
    r.groups[3].key.user_name = payload.into();
    r.groups[3].key.app_name = format!("app {payload}");
    r.policies[1].name = format!("policy {payload}");
    for g in &mut r.groups {
        if g.key.policy_id == r.policies[1].id {
            g.key.policy_name = r.policies[1].name.clone();
        }
    }
    if let Explanation::Cause(cm) = &mut r.groups[3].explanation {
        cm.fix = format!("fix {payload}");
        cm.cause = format!("cause {payload}");
    }
    c.users[0].display_name = payload.into();
    let html = report_html_with_rehearsal(&c, &r);
    let csp = between(
        html.as_str(),
        "<meta http-equiv=\"Content-Security-Policy\" content=\"",
        "\">",
    )
    .unwrap();
    assert!(csp.contains(&format!("script-src '{}'", csp_hash(inline_script(&html)))));
    assert!(csp.contains(&format!(
        "style-src '{}'",
        csp_hash(between(&html, "<style>", "</style>").unwrap())
    )));
    assert!(
        !csp.contains("unsafe-inline")
            && csp.contains("connect-src 'none'")
            && csp.contains("img-src 'none'")
    );
    assert_eq!(html.matches("<script>").count(), 1);
    for id in ["fixes", "policies"] {
        let p = panel(&html, id);
        assert!(!p.contains(payload), "{id} carries the raw payload");
        assert!(
            p.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;&amp;&quot;"),
            "{id}"
        );
        assert!(!p.contains("<img"), "{id}");
    }
    assert!(panel(&html, "fixes").contains("fix &lt;/script&gt;"));
    assert!(panel(&html, "policies").contains("policy &lt;/script&gt;"));
}

// ---------------------------------------------------------------------------------------------
// The shell: tab order, the default, scripts off, the display-only script, plain language.

#[test]
fn tabs_are_in_order_fixes_is_selected_and_every_panel_is_on_the_page_without_scripts() {
    let (html, _, _) = page();
    let bar = between(&html, "<div class=\"tabs hide\" role=\"tablist\"", "</div>").unwrap();
    let mut last = 0;
    for (i, (id, label)) in TABS.iter().enumerate() {
        let tab = format!(
            "<button type=\"button\" role=\"tab\" id=\"tab-{id}\" aria-controls=\"panel-{id}\" \
             aria-selected=\"{}\" tabindex=\"{}\">{label}</button>",
            if i == 0 { "true" } else { "false" },
            if i == 0 { "0" } else { "-1" }
        );
        assert!(bar.contains(&tab), "{tab}");
        let open = format!("<section class=\"panel\" id=\"panel-{id}\" role=\"tabpanel\" aria-labelledby=\"tab-{id}\" tabindex=\"0\">\n<h2 class=\"panel-title\">{label}</h2>");
        let at = html.find(&open).unwrap_or_else(|| panic!("panel {id}"));
        assert!(at > last, "panel {id} out of order");
        last = at;
    }
    assert_eq!(TABS[0].0, "fixes");
    assert!(!html.contains("<section class=\"panel\" id=\"panel-fixes\" role=\"tabpanel\" aria-labelledby=\"tab-fixes\" tabindex=\"0\" hidden"));
    assert_eq!(
        html.matches(" hidden>").count(),
        html.matches("<div class=\"board\"").count() - 1,
        "only the boards after the first are hidden in the HTML"
    );
    assert!(panel(&html, "before-after").contains("Coming next"));
    assert!(panel(&html, "people").contains("Coming next"));
    let script = inline_script(&html);
    script_leaves_fixes_static(script).unwrap();
    assert!(script.contains("ArrowRight") && script.contains("aria-selected"));
}

#[test]
fn fixes_and_policies_tabs_use_plain_language() {
    let (html, _, _) = page();
    plain_language_check(panel(&html, "fixes")).unwrap();
    plain_language_check(panel(&html, "policies")).unwrap();
    assert!(plain_language_check("<p>the group is blocked</p>").is_err());
    assert!(plain_language_check("<p>Grant control</p>").is_err());
}

// ---------------------------------------------------------------------------------------------
// Check 7: the mutants, each killed by a named check.

#[test]
fn mutant_merging_two_cause_ids_is_caught_by_items_check() {
    let (_, r) = reports();
    let mut items = fix_list(&r);
    items_check(&items, &r).unwrap();
    // Merge the two fix-first items (different cause ids, same policy) into one.
    let second = items.remove(1);
    items[0].group_indexes.extend(second.group_indexes);
    items[0].people.extend(second.people);
    items[0].people_count += second.people_count;
    items[0].would_block += second.would_block;
    items[0].would_challenge += second.would_challenge;
    items[0].sign_ins += second.sign_ins;
    assert_eq!(
        items_check(&items, &r),
        Err(
            "item 0 mixes cause ids {Some(\"managed-not-compliant\"), Some(\"unmanaged-device\")}"
                .into()
        )
    );
}

#[test]
fn mutant_total_row_summing_people_across_policies_is_caught_by_policies_table_check() {
    let (html, _, r) = page();
    let pol = panel(&html, "policies");
    policies_table_check(pol, &r).unwrap();
    let people: usize = policy_rows(&r).iter().map(|p| p.people).sum();
    let mutant = pol.replace(
        "</tbody>",
        &format!("<tr><td>All policies</td><td>{people} people</td><td></td><td></td><td></td></tr>\n</tbody>"),
    );
    assert_ne!(mutant, pol);
    assert_eq!(
        policies_table_check(&mutant, &r),
        Err("4 rows for 3 policies".into())
    );
}

#[test]
fn mutant_verdict_summing_item_counts_is_caught_by_verdict_n_check() {
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    verdict_n_check(&v).unwrap();
    let summed: usize = v
        .items
        .iter()
        .filter(|it| it.kind != "intended")
        .map(|it| it.people_count)
        .sum();
    v.verdict = format!("{summed} people would lose access; do these 2 things first");
    assert_eq!(
        verdict_n_check(&v),
        Err("the verdict says 3 people; 2 distinct people are in the items".into())
    );
}

#[test]
fn mutant_script_writing_a_count_into_fixes_is_caught_by_script_leaves_fixes_static() {
    let (html, _, _) = page();
    let script = inline_script(&html);
    script_leaves_fixes_static(script).unwrap();
    let mutant = format!(
        "{script}\nbyId(\"fx-verdict\").textContent = document.querySelectorAll(\"#fx-list li\").length + \" people would lose access\";"
    );
    assert_eq!(
        script_leaves_fixes_static(&mutant),
        Err("the script names \"fx-\"".into())
    );
    // And the pin no longer matches the written script.
    let page_mutant = html.replace(script, &mutant);
    assert!(!page_mutant.contains(&csp_hash(&mutant)));
}

#[test]
fn mutant_changed_pachinko_section_is_caught_by_sections_check() {
    let (html, _, _) = page();
    sections_check(&html, "with-rehearsal").unwrap();
    let mutant = html.replace("Pick an account and a case.", "Pick a user and a case.");
    assert_ne!(mutant, html);
    assert_eq!(
        sections_check(&mutant, "with-rehearsal"),
        Err("section ov-pachinko differs from main 0392c4e5".into())
    );
    let mutant = html.replace("<h2>Users x policies</h2>", "<h2>Users x policy</h2>");
    assert_eq!(
        sections_check(&mutant, "with-rehearsal"),
        Err("section coverage differs from main 0392c4e5".into())
    );
}
