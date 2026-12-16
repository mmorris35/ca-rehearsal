//! The tabbed report: the Fixes tab (fix list, verdict, who is affected, could not be read), the
//! Policies tab, the moved Pachinko and Details content, the pinned policy and the mutants.
//! Each check is a function here, used by the test that proves the written page passes it and
//! by the mutant test that proves a broken page fails it.

use ca_rehearsal::coverage::CoverageReport;
use ca_rehearsal::overview::{
    before_after, blocked_and_prompted_people, cant_tell_sentence, fix_list, fixes_view,
    not_read_sentence, people_view, policy_rows, prompt_sentence, verdict_sentence, FixItem,
    FixPerson, FixesView,
};
use ca_rehearsal::rehearsal::{standing, CauseMatch, Explanation, Group, LogResult, Met, Standing};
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
        if it.blocked != sum(|g| g.blocked)
            || it.prompted != sum(|g| g.prompted)
            || it.cant_tell != sum(|g| g.cant_tell)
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
        if it.unblocks != (it.blocked > 0) {
            return Err(format!(
                "item {n}: unblocks does not match its blocked count"
            ));
        }
        if n > 0 && items[n - 1].kind == it.kind && !items[n - 1].unblocks && it.unblocks {
            return Err(format!(
                "item {n} unblocks someone but comes after a prompt-only {} item",
                it.kind
            ));
        }
    }
    // Every pattern in groups[] is counted: the classifier already left the rest out.
    let counted: BTreeSet<usize> = (0..r.groups.len()).collect();
    if seen != counted {
        return Err("the items do not cover exactly the counted groups".into());
    }
    Ok(())
}

/// Check 2: the N in the verdict sentence equals the number of distinct people with a
/// would-block sign-in in the fix-first and needs-a-look items (blocked only; an unexplained
/// block counts); the P in the prompt sentence equals the distinct people in those items who
/// are only prompted; nobody is in both; M counts the fix-first items that unblock someone;
/// and "Who is affected" lists each person once.
fn verdict_n_check(v: &FixesView) -> Result<(), String> {
    let mut blocked: BTreeSet<&str> = BTreeSet::new();
    let mut prompted: BTreeSet<&str> = BTreeSet::new();
    let mut cant_tell: BTreeSet<&str> = BTreeSet::new();
    for p in v
        .items
        .iter()
        .filter(|it| it.kind != "intended")
        .flat_map(|it| it.people.iter())
    {
        // The standing, never the log's result, says which set a person is in.
        match p.standing {
            Standing::Blocked => blocked.insert(p.user_id.as_str()),
            Standing::CantTell { .. } => cant_tell.insert(p.user_id.as_str()),
            Standing::Prompted => prompted.insert(p.user_id.as_str()),
        };
    }
    let cant_tell: BTreeSet<&str> = cant_tell.difference(&blocked).copied().collect();
    let prompted: BTreeSet<&str> = prompted
        .difference(&blocked)
        .copied()
        .collect::<BTreeSet<&str>>()
        .difference(&cant_tell)
        .copied()
        .collect();
    let count = |sentence: &str| -> Result<usize, String> {
        let first = sentence.split_whitespace().next().unwrap_or("");
        if first == "Nobody" {
            Ok(0)
        } else {
            first
                .parse()
                .map_err(|_| format!("sentence does not start with a count: {sentence}"))
        }
    };
    let n = count(&v.verdict)?;
    if n != blocked.len() {
        return Err(format!(
            "the verdict says {n} people; {} distinct people would be blocked in the items",
            blocked.len()
        ));
    }
    if v.affected_people != blocked.len() {
        return Err("affected_people is not the distinct blocked count".into());
    }
    let p = count(&v.prompt)?;
    if p != prompted.len() {
        return Err(format!(
            "the prompt line says {p} people; {} distinct people are only prompted",
            prompted.len()
        ));
    }
    if v.prompted_people != prompted.len() {
        return Err("prompted_people is not the distinct prompt-only count".into());
    }
    if blocked.intersection(&prompted).next().is_some() {
        return Err("a person is in both N and P".into());
    }
    let c = count(&v.cant_tell)?;
    if c != cant_tell.len() {
        return Err(format!(
            "the can't-tell line says {c} people; {} distinct people are can't tell",
            cant_tell.len()
        ));
    }
    if v.cant_tell_people != cant_tell.len() {
        return Err("cant_tell_people is not the distinct can't-tell count".into());
    }
    if c > 0 && v.verdict_key == "yes" {
        return Err("ready to enforce is yes with a can't-tell person".into());
    }
    let m = v
        .items
        .iter()
        .filter(|it| it.kind == "fix-first" && it.blocked > 0)
        .count();
    if v.fix_first_items != m {
        return Err(format!(
            "fix_first_items is {}; {m} fix-first items unblock someone",
            v.fix_first_items
        ));
    }
    if let Some(rest) = v.verdict.strip_suffix(" first").filter(|_| n > 0) {
        let said: usize = rest
            .rsplit(' ')
            .find_map(|w| w.parse().ok())
            .ok_or("the verdict names no item count")?;
        let look = v
            .items
            .iter()
            .filter(|it| it.kind == "needs-a-look" && it.blocked > 0)
            .count();
        if said != if m > 0 { m } else { look } {
            return Err(format!(
                "the verdict says {said} things first; {m} fix-first items unblock someone"
            ));
        }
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
        if line.patterns != p.groups || line.blocked != p.blocked || line.prompted != p.prompted {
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
    // The log says asked for MFA, the replay says cannot be met: a lock-out, so it unblocks.
    assert_eq!(items[1].badge, "1 person locked out otherwise");
    assert_eq!(
        items.iter().map(|it| it.unblocks).collect::<Vec<_>>(),
        [true, true, true, true],
        "every fixture item unblocks someone since the lock-out ruling"
    );
    assert_eq!(items[2].cause_id, "unexplained");
    assert_eq!(items[2].group_indexes, vec![5]);
    assert!(items[2].title.starts_with("Decide:"));
    assert_eq!(items[3].cause_id, "legacy-client");
    assert_eq!(items[3].group_indexes, vec![0, 1, 2]);
    assert_eq!(items[3].people_count, 2);
    assert_eq!(items[3].badge, "intended, 2 people");
    // Within an item, most blocked first.
    assert!(items[3].people[0].blocked >= items[3].people[1].blocked);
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
    // Both needs-a-look patterns are blocked now (the ambiguous one is user.three's lock-out),
    // so the order between them falls to the cause id; look it up by id.
    let amb = look.iter().find(|it| it.cause_id == "ambiguous").unwrap();
    assert!(look.iter().any(|it| it.cause_id == "unexplained"));
    assert!(amb.why.contains("2 cause rows match"));
    assert!(amb.why.contains("cause a (fix: fix a)"));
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
    assert_eq!(
        v.prompt,
        "Nobody would get a new sign-in prompt (MFA or device check)"
    );
    assert_eq!(v.cant_tell, "Nobody is left as can't tell");
    assert_eq!(
        (
            v.affected_people,
            v.prompted_people,
            v.fix_first_items,
            v.prompt_only_items
        ),
        (2, 0, 2, 0)
    );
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
    assert!(fixes.contains(&format!(
        "<p class=\"lead\" id=\"fx-prompt\">{}</p>",
        html_escape(&v.prompt)
    )));
    assert!(fixes.contains(&html_escape(&v.not_read)));
    assert!(fixes.contains("1 item is the block you intended and needs nothing."));
    // Zero and no-rehearsal cases.
    assert_eq!(
        verdict_sentence(&[]),
        "Nobody would lose access; nothing to do first"
    );
    assert_eq!(
        prompt_sentence(&[]),
        "Nobody would get a new sign-in prompt (MFA or device check)"
    );
    let none = fixes_view(&c, None);
    assert_eq!(none.verdict, "No sign-in rehearsal in this report");
    assert!(none.prompt.is_empty());
    assert!(none.items.is_empty() && none.who.is_empty());
}

#[test]
fn verdict_n_counts_distinct_people_including_a_needs_a_look_person() {
    let (c, r) = reports();
    let v = fixes_view(&c, Some(&r));
    verdict_n_check(&v).unwrap();
    // user.two is in the unmanaged-device fix AND in the needs-a-look item (an unexplained
    // block): one person in N. user.three's log says asked for MFA, but the replay says the
    // requirement cannot be met, so they are in N too, not P. The sum of the non-intended
    // items' people is 3; N is 2.
    let summed: usize = v
        .items
        .iter()
        .filter(|it| it.kind != "intended")
        .map(|it| it.people_count)
        .sum();
    assert_eq!(summed, 3);
    assert_eq!((v.affected_people, v.prompted_people), (2, 0));
    let look = v.items.iter().find(|it| it.kind == "needs-a-look").unwrap();
    assert_eq!(look.people[0].user_name, "user.two@example.invalid");
    let two = v
        .who
        .iter()
        .find(|w| w.user_name == "user.two@example.invalid")
        .unwrap();
    assert_eq!(two.items, vec![1, 3], "listed once, with both items");
    assert_eq!(two.items_text, "fix 1, needs a look 3");
    assert_eq!(two.blocked, 3);
    assert_eq!(v.who.len(), 4, "each person once");
    assert!(v.who[0].blocked >= v.who[1].blocked);
    // The intended-only person counts in Who is affected, not in N.
    assert!(v.who.iter().any(|w| w.items_text == "intended 4"));
    assert!(v
        .everyone_else
        .starts_with("Everyone else (2 enabled accounts)"));
}

/// A fix item built by hand: one person with the given blocked and prompted counts.
fn item(
    kind: &'static str,
    cause_id: &str,
    user: &str,
    blocked: usize,
    prompted: usize,
) -> FixItem {
    FixItem {
        kind,
        cause_id: cause_id.into(),
        policy_id: "p".into(),
        policy_name: "Policy".into(),
        title: String::new(),
        why: String::new(),
        badge: String::new(),
        unblocks: blocked > 0,
        people_count: 1,
        sign_ins: blocked + prompted,
        blocked,
        prompted,
        cant_tell: 0,
        group_indexes: Vec::new(),
        people: vec![FixPerson {
            user_id: user.into(),
            user_name: user.into(),
            app: "App".into(),
            device: "device".into(),
            sign_ins: blocked + prompted,
            blocked,
            prompted,
            cant_tell: 0,
            standing: if blocked > 0 {
                Standing::Blocked
            } else {
                Standing::Prompted
            },
            text: String::new(),
        }],
    }
}

/// A fix item built by hand whose one person is can't tell.
fn cant_tell_item(kind: &'static str, cause_id: &str, user: &str) -> FixItem {
    let mut it = item(kind, cause_id, user, 0, 1);
    it.prompted = 0;
    it.cant_tell = 1;
    it.people[0].prompted = 0;
    it.people[0].cant_tell = 1;
    it.people[0].standing = Standing::CantTell {
        reason: "test".into(),
    };
    it
}

#[test]
fn blocked_only_in_n_prompt_only_in_p_and_an_unexplained_block_is_in_n() {
    // The fixture: user.three's log says MFA-only but the replay says the requirement cannot
    // be met (a lock-out, in N); user.two is blocked by a fix-first item and by an unexplained
    // pattern (in N once).
    let (c, r) = reports();
    let v = fixes_view(&c, Some(&r));
    verdict_n_check(&v).unwrap();
    assert_eq!((v.affected_people, v.prompted_people), (2, 0));
    let three = v
        .who
        .iter()
        .find(|w| w.user_name == "user.three@example.invalid")
        .unwrap();
    assert_eq!((three.blocked, three.prompted, three.cant_tell), (1, 0, 0));
    // By hand: a person with both a block and a prompt is in N only.
    let both = [
        item("fix-first", "a", "u1", 1, 0),
        item("fix-first", "b", "u1", 0, 2),
    ];
    assert_eq!(blocked_and_prompted_people(&both), (1, 0, 0));
    assert_eq!(
        verdict_sentence(&both),
        "1 person would lose access; do this 1 thing first"
    );
    // An unexplained block alone is in N, and the verdict asks for a look.
    let unexplained = [item("needs-a-look", "unexplained", "u2", 1, 0)];
    assert_eq!(blocked_and_prompted_people(&unexplained), (1, 0, 0));
    assert_eq!(
        verdict_sentence(&unexplained),
        "1 person would lose access; look at this 1 thing first"
    );
    // Prompt-only people never reach N, even across two items.
    let prompted = [
        item("fix-first", "a", "u3", 0, 1),
        item("needs-a-look", "unexplained", "u4", 0, 1),
    ];
    assert_eq!(blocked_and_prompted_people(&prompted), (0, 2, 0));
    assert_eq!(
        cant_tell_sentence(&prompted),
        "Nobody is left as can't tell"
    );
    // A can't-tell person is in C: not P, not N; and with a block elsewhere, N only.
    let undecided = [
        item("fix-first", "a", "u5", 0, 1),
        cant_tell_item("needs-a-look", "unexplained", "u6"),
    ];
    assert_eq!(blocked_and_prompted_people(&undecided), (0, 1, 1));
    assert!(cant_tell_sentence(&undecided).starts_with("1 person: can't tell yet"));
    assert_eq!(
        verdict_sentence(&undecided),
        "Nobody is known to lose access yet; 1 person can't tell"
    );
    let undecided_and_blocked = [
        item("fix-first", "a", "u7", 1, 0),
        cant_tell_item("needs-a-look", "unexplained", "u7"),
    ];
    assert_eq!(
        blocked_and_prompted_people(&undecided_and_blocked),
        (1, 0, 0)
    );
    assert_eq!(
        verdict_sentence(&prompted),
        "Nobody would lose access; nothing to do first"
    );
    assert_eq!(
        prompt_sentence(&prompted),
        "2 people would get a new sign-in prompt (MFA or device check)"
    );
}

#[test]
fn m_counts_only_unblocking_fixes_and_mfa_only_fixes_render_under_the_prompt_line() {
    let (html, c, r) = page();
    let v = fixes_view(&c, Some(&r));
    // Two fix-first items. Both unblock someone now: the managed-not-compliant one is a
    // lock-out for user.three (the replay says the requirement cannot be met), so M is 2 and
    // no fixture item is prompt-only.
    assert_eq!(
        v.items.iter().filter(|it| it.kind == "fix-first").count(),
        2
    );
    assert_eq!((v.fix_first_items, v.prompt_only_items), (2, 0));
    assert!(
        v.verdict.ends_with("do these 2 things first"),
        "{}",
        v.verdict
    );
    let fixes = panel(&html, "fixes");
    assert!(fixes.contains("id=\"fx-prompt\""));
    assert!(
        fixes.contains("id=\"fx-cant-tell\">Nobody is left as can&#39;t tell")
            || fixes.contains("id=\"fx-cant-tell\">Nobody is left as can't tell")
    );
    assert!(!fixes.contains("prompt-only"));
    assert_eq!(fixes.matches("locked out otherwise").count(), 2);
    // By hand: an item's `unblocks` must follow its blocked count, and a prompt-only fix listed
    // before an unblocking one fails the items check.
    let (_, r) = reports();
    let mut items = fix_list(&r);
    items[1].unblocks = false;
    items[1].blocked = 0;
    assert_eq!(
        items_check(&items, &r),
        Err("item 1: counts do not match its groups".into())
    );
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
    assert_eq!(rows[1].hit_text, "4 would be blocked, 2 people");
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
    assert!(panel(&html, "before-after").contains("<table id=\"ba-table\">"));
    assert!(panel(&html, "people").contains("<ul class=\"tiles\">"));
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
    items[0].blocked += second.blocked;
    items[0].prompted += second.prompted;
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
        Err("the verdict says 3 people; 2 distinct people would be blocked in the items".into())
    );
}

#[test]
fn mutant_counting_a_prompt_only_person_in_n_is_caught_by_verdict_n_check() {
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    verdict_n_check(&v).unwrap();
    // The mutant: N counts everyone in the non-intended items, prompted or blocked (the
    // pre-ruling behaviour). The fixture has no prompt-only person since the lock-out ruling,
    // so the items are built by hand: one blocked, one prompted.
    v.items = vec![
        item("fix-first", "a", "u1", 1, 0),
        item("fix-first", "b", "u2", 0, 1),
    ];
    v.verdict = "2 people would lose access; do this 1 thing first".into();
    assert_eq!(
        verdict_n_check(&v),
        Err("the verdict says 2 people; 1 distinct people would be blocked in the items".into())
    );
    // The same mutant on the counts alone.
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    v.affected_people = 3;
    assert_eq!(
        verdict_n_check(&v),
        Err("affected_people is not the distinct blocked count".into())
    );
    // And a prompt line that counts a blocked person.
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    v.prompt = "1 person would get a new sign-in prompt (MFA or device check)".into();
    assert_eq!(
        verdict_n_check(&v),
        Err("the prompt line says 1 people; 0 distinct people are only prompted".into())
    );
    // And M counting a fix that unblocks nobody.
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    v.verdict = "2 people would lose access; do these 3 things first".into();
    assert_eq!(
        verdict_n_check(&v),
        Err("the verdict says 3 things first; 2 fix-first items unblock someone".into())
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

// ---------------------------------------------------------------------------------------------
// One source for lock-outs: the classifier and the tabs that read it.

/// Every Fixes line's counts and standing equal the pattern it was built from, every Who row's
/// counts are the sums over that person's patterns, and N, P and C are the distinct people by
/// standing over the non-intended patterns. A tab that read the log's result instead of the
/// standing fails here.
fn standing_check(v: &FixesView, r: &RehearsalReport) -> Result<(), String> {
    for (n, it) in v.items.iter().enumerate() {
        let mut want: Vec<(String, usize, usize, usize, &str)> = it
            .group_indexes
            .iter()
            .map(|i| &r.groups[*i])
            .map(|g| {
                (
                    g.key.user_id.clone(),
                    g.blocked,
                    g.prompted,
                    g.cant_tell,
                    g.standing.word(),
                )
            })
            .collect();
        let mut got: Vec<(String, usize, usize, usize, &str)> = it
            .people
            .iter()
            .map(|p| {
                (
                    p.user_id.clone(),
                    p.blocked,
                    p.prompted,
                    p.cant_tell,
                    p.standing.word(),
                )
            })
            .collect();
        want.sort();
        got.sort();
        if want != got {
            return Err(format!(
                "item {n}: the lines do not carry their patterns' standing"
            ));
        }
    }
    for w in &v.who {
        let mine: Vec<&Group> = r
            .groups
            .iter()
            .filter(|g| g.key.user_id == w.user_id)
            .collect();
        let sum = |f: fn(&Group) -> usize| mine.iter().map(|g| f(g)).sum::<usize>();
        if (w.blocked, w.prompted, w.cant_tell)
            != (
                sum(|g| g.blocked),
                sum(|g| g.prompted),
                sum(|g| g.cant_tell),
            )
        {
            return Err(format!(
                "Who is affected row for {} does not sum the patterns' standing counts",
                w.user_name
            ));
        }
    }
    let mut n = BTreeSet::new();
    let mut p = BTreeSet::new();
    let mut c = BTreeSet::new();
    for g in r
        .groups
        .iter()
        .filter(|g| g.explanation.word() != "intended")
    {
        match g.standing {
            Standing::Blocked => n.insert(g.key.user_id.as_str()),
            Standing::CantTell { .. } => c.insert(g.key.user_id.as_str()),
            Standing::Prompted => p.insert(g.key.user_id.as_str()),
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
    if (v.affected_people, v.prompted_people, v.cant_tell_people) != (n.len(), p.len(), c.len()) {
        return Err(format!(
            "the headline counts {:?} are not the distinct people by standing {:?}",
            (v.affected_people, v.prompted_people, v.cant_tell_people),
            (n.len(), p.len(), c.len())
        ));
    }
    Ok(())
}

/// Check 1: one classifier, one row for every log result against every can-be-met verdict.
#[test]
fn the_classifier_has_one_row_for_every_log_result_against_every_verdict() {
    use LogResult::*;
    let cant_tell = |s: &Option<Standing>| matches!(s, Some(Standing::CantTell { .. }));
    let table: [(LogResult, Met, Option<Standing>); 12] = [
        (Failure, Met::Yes, Some(Standing::Blocked)),
        (Failure, Met::No, Some(Standing::Blocked)),
        (Failure, Met::Unknown, Some(Standing::Blocked)),
        (Interrupted, Met::Yes, Some(Standing::Prompted)),
        (Interrupted, Met::No, Some(Standing::Blocked)),
        (
            Interrupted,
            Met::Unknown,
            Some(Standing::CantTell {
                reason: ca_rehearsal::rehearsal::UNDECIDED_REASON.into(),
            }),
        ),
        (Success, Met::Yes, None),
        (
            Success,
            Met::No,
            Some(Standing::CantTell {
                reason: ca_rehearsal::rehearsal::DISAGREE_REASON.into(),
            }),
        ),
        (Success, Met::Unknown, None),
        (NotApplied, Met::Yes, None),
        (
            NotApplied,
            Met::No,
            Some(Standing::CantTell {
                reason: ca_rehearsal::rehearsal::DISAGREE_REASON.into(),
            }),
        ),
        (NotApplied, Met::Unknown, None),
    ];
    let mut seen = BTreeSet::new();
    for (log, met, want) in &table {
        assert!(seen.insert((*log, *met)), "{log:?} {met:?} twice");
        let got = standing(*log, *met);
        assert_eq!(&got, want, "{log:?} against {met:?}");
        // Mutant "classifier ignores can-be-met": interrupted would be prompted whatever the
        // replay says. Mutant "unknown treated as prompted": interrupted + unknown would be
        // prompted. Both rows above say otherwise.
        if *log == Interrupted {
            assert_eq!(got == Some(Standing::Prompted), *met == Met::Yes);
        }
        // Mutant "success + cannot be met is green": the disagreement must count, as can't tell.
        if *met == Met::No {
            assert!(got.is_some(), "{log:?} + cannot be met is never left out");
            assert!(got != Some(Standing::Prompted));
        }
        if cant_tell(&got) {
            assert!(*met != Met::Yes, "a met requirement is never can't tell");
        }
    }
    assert_eq!(seen.len(), 12, "every combination once");
    assert!(ca_rehearsal::rehearsal::DISAGREE_REASON.contains("the log and the replay disagree"));
    // Every log value the docs name parses; the enforced values do not.
    assert_eq!(LogResult::parse("reportOnlyFailure"), Some(Failure));
    assert_eq!(LogResult::parse("reportOnlyInterrupted"), Some(Interrupted));
    assert_eq!(LogResult::parse("reportOnlySuccess"), Some(Success));
    assert_eq!(LogResult::parse("reportOnlyNotApplied"), Some(NotApplied));
    for other in [
        "success",
        "failure",
        "notApplied",
        "notEnabled",
        "unknown",
        "",
    ] {
        assert_eq!(LogResult::parse(other), None, "{other}");
    }
}

/// Check 2: the Fixes tab reads the standing for user.three and the page prints it.
#[test]
fn user_three_lands_in_n_on_the_fixes_tab_and_its_page() {
    let (html, c, r) = page();
    let v = fixes_view(&c, Some(&r));
    standing_check(&v, &r).unwrap();
    verdict_n_check(&v).unwrap();
    items_check(&v.items, &r).unwrap();
    let three = v
        .who
        .iter()
        .find(|w| w.user_name == "user.three@example.invalid")
        .unwrap();
    assert_eq!((three.blocked, three.prompted, three.cant_tell), (1, 0, 0));
    assert_eq!(three.items_text, "fix 2");
    assert_eq!(v.items[1].badge, "1 person locked out otherwise");
    let fixes = panel(&html, "fixes");
    assert!(fixes.contains("2 people would lose access; do these 2 things first"));
    assert!(fixes.contains("Nobody would get a new sign-in prompt"));
    assert!(fixes.contains("id=\"fx-cant-tell\""));
    assert!(fixes.contains("Can&#39;t tell</th>") || fixes.contains("Can't tell</th>"));
    assert!(
        fixes.contains("1 would be blocked (the log says asked for more; the replay says the requirement cannot be met, so this is a lock-out)"),
        "{fixes}"
    );
    // The Policies tab says the same.
    let rows = policy_rows(&r);
    let dev = rows
        .iter()
        .find(|row| row.policy_name == "Require a compliant device")
        .unwrap();
    assert_eq!((dev.blocked, dev.prompted, dev.cant_tell), (4, 0, 0));
    // And the other two tabs: no tab disagrees for any fixture person.
    let ba = before_after(&c, Some(&r));
    let pe = people_view(&c, Some(&r));
    for it in v.items.iter().filter(|it| it.kind != "intended") {
        for p in &it.people {
            let row_states: BTreeSet<&str> = ba
                .rows
                .iter()
                .filter(|row| row.user_id == p.user_id && row.app_name == p.app)
                .map(|row| row.with_on.state)
                .collect();
            let tile_states: BTreeSet<&str> = pe
                .persons
                .iter()
                .filter(|pv| pv.user_id == p.user_id)
                .flat_map(|pv| pv.tiles.iter())
                .filter(|t| t.title.ends_with(&format!(": {}", p.app)))
                .map(|t| t.with_on.state)
                .collect();
            let want = match p.standing {
                Standing::Blocked => "red",
                Standing::Prompted => "yellow",
                Standing::CantTell { .. } => "grey",
            };
            assert!(
                row_states.contains(want),
                "{} {}: {row_states:?}",
                p.user_name,
                p.app
            );
            assert_eq!(row_states, tile_states, "{} {}", p.user_name, p.app);
        }
    }
}

/// Mutant "a tab reads the raw log result": Who is affected shows the log's counts for
/// user.three (0 blocked, 1 asked for MFA).
#[test]
fn mutant_who_row_showing_the_log_result_for_user_three_is_caught_by_standing_check() {
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    standing_check(&v, &r).unwrap();
    let three = v
        .who
        .iter_mut()
        .find(|w| w.user_name == "user.three@example.invalid")
        .unwrap();
    three.blocked = 0;
    three.prompted = 1;
    assert_eq!(
        standing_check(&v, &r),
        Err("Who is affected row for user.three@example.invalid does not sum the patterns' standing counts".into())
    );
    // The fix-list line too.
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    let line = v
        .items
        .iter_mut()
        .flat_map(|it| it.people.iter_mut())
        .find(|p| p.user_name == "user.three@example.invalid")
        .unwrap();
    line.standing = Standing::Prompted;
    assert_eq!(
        standing_check(&v, &r),
        Err("item 1: the lines do not carry their patterns' standing".into())
    );
    // And the headline that puts user.three back in P.
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    v.affected_people = 1;
    v.prompted_people = 1;
    assert_eq!(
        standing_check(&v, &r),
        Err(
            "the headline counts (1, 1, 0) are not the distinct people by standing (2, 0, 0)"
                .into()
        )
    );
}

/// Mutant "unknown treated as prompted": a can't-tell person counted on the prompt line.
#[test]
fn mutant_cant_tell_person_counted_as_prompted_is_caught_by_verdict_n_check() {
    let (c, r) = reports();
    let mut v = fixes_view(&c, Some(&r));
    v.items = vec![cant_tell_item("needs-a-look", "unexplained", "u1")];
    v.verdict = verdict_sentence(&v.items);
    v.prompt = prompt_sentence(&v.items);
    v.cant_tell = cant_tell_sentence(&v.items);
    (v.affected_people, v.prompted_people, v.cant_tell_people) =
        blocked_and_prompted_people(&v.items);
    v.fix_first_items = 0;
    verdict_n_check(&v).unwrap();
    assert_eq!(
        (v.affected_people, v.prompted_people, v.cant_tell_people),
        (0, 0, 1)
    );
    // The mutant: the person is on the prompt line.
    v.prompt = "1 person would get a new sign-in prompt (MFA or device check)".into();
    assert_eq!(
        verdict_n_check(&v),
        Err("the prompt line says 1 people; 0 distinct people are only prompted".into())
    );
    // The mutant: the can't-tell line says nobody.
    v.prompt = prompt_sentence(&v.items);
    v.cant_tell = "Nobody is left as can't tell".into();
    assert_eq!(
        verdict_n_check(&v),
        Err("the can't-tell line says 0 people; 1 distinct people are can't tell".into())
    );
    // The mutant: ready to enforce yes with a can't-tell person.
    v.cant_tell = cant_tell_sentence(&v.items);
    v.verdict_key = "yes";
    assert_eq!(
        verdict_n_check(&v),
        Err("ready to enforce is yes with a can't-tell person".into())
    );
}
