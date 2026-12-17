//! Report paging design v4, C2 (build delta keyed b0cab5b2): a report over the page cap is a summary
//! plus one page per account class; nothing is lost, every page is self-contained under the same
//! CSP, and the summary carries no row.

use ca_rehearsal::coverage::{coverage, CoverageReport, TenantSnapshot};
use ca_rehearsal::pages::{report_pages, ReportPages};
use ca_rehearsal::{default_cases, EvaluateOptions, StrengthCatalog};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn uid(i: usize) -> String {
    format!("00000000-0000-4000-8000-{:012}", 9000 + i)
}

/// Twenty policies (so traces are large and the class pages outweigh the summary) and nine
/// accounts in three classes: A by id (enabled), B by group exclusion (enabled), C disabled.
fn tenant() -> CoverageReport {
    let g = "00000000-0000-4000-8000-000000000601";
    let mut policies = Vec::new();
    for n in 0..20 {
        policies.push(json!({
            "id": format!("00000000-0000-4000-8000-{:012}", 800 + n),
            "displayName": format!("Policy {n:02}"),
            "state": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"], "excludeGroups": [g]},
                "applications": {"includeApplications": ["All"]},
                "clientAppTypes": ["all"]
            },
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}
        }));
    }
    let users: Vec<Value> = (0..9)
        .map(|i| {
            json!({"id": uid(i), "displayName": format!("Person {i}"),
                   "userPrincipalName": format!("p{i}@example.test"), "userType": "Member",
                   "externalUserState": null, "accountEnabled": i < 6})
        })
        .collect();
    let s: TenantSnapshot = serde_json::from_value(json!({
        "policies": policies,
        "users": users,
        "groups": [{"id": g, "displayName": "Excluded", "members": [uid(3), uid(4), uid(5)],
                    "directMembers": [uid(3), uid(4), uid(5)], "read": "complete"}],
        "reads": {"users": "complete", "activeRoles": "complete", "eligibleRoles": "complete"}
    }))
    .unwrap();
    coverage(
        &s,
        &default_cases(),
        &StrengthCatalog::new(),
        &EvaluateOptions::new(),
    )
}

fn data(html: &str) -> Value {
    let open = "<script type=\"application/json\" id=\"coverage-data\">";
    let a = html.find(open).unwrap() + open.len();
    let b = a + html[a..].find("</script>").unwrap();
    serde_json::from_str(&html[a..b]).unwrap()
}

/// The rows a page shows: its class rows expanded to every member, as the page's script does.
fn rows(html: &str) -> BTreeSet<(String, String, String, String)> {
    let v = data(html);
    let members: BTreeMap<String, Vec<String>> = v["classes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let m = c["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["userId"].as_str().unwrap().to_string());
            (c["rep"].as_str().unwrap().to_string(), m.collect())
        })
        .collect();
    let mut out = BTreeSet::new();
    for r in v["outcomes"].as_array().unwrap() {
        for m in &members[r["userId"].as_str().unwrap()] {
            out.insert((
                m.clone(),
                r["caseId"].as_str().unwrap().to_string(),
                r["row"].as_str().unwrap().to_string(),
                r["outcome"].as_str().unwrap().to_string(),
            ));
        }
    }
    out
}

fn csp(html: &str) -> String {
    let a = html.find("Content-Security-Policy").unwrap();
    html[a..a + html[a..].find('>').unwrap()].to_string()
}

fn hrefs(html: &str) -> Vec<String> {
    html.split("href=\"")
        .skip(1)
        .map(|s| s[..s.find('"').unwrap()].to_string())
        .collect()
}

fn paged(r: &CoverageReport, max: usize) -> ReportPages {
    report_pages(r, None, max).unwrap()
}

#[test]
fn a_report_under_the_cap_is_one_page() {
    let r = tenant();
    let p = paged(&r, usize::MAX);
    assert!(p.pages.is_empty());
    assert!(p.report_html.contains("id=\"outcomes-body\""));
}

#[test]
fn over_the_cap_the_summary_holds_no_row_and_the_class_pages_hold_every_row() {
    let r = tenant();
    let full = paged(&r, usize::MAX).report_html;
    let p = paged(&r, full.len() - 1);
    assert_eq!(p.pages.len(), 3, "three classes, each on one page");
    // The summary: no outcome row, no trace key, no board; every page under the cap.
    let summary = data(&p.report_html);
    assert_eq!(summary["outcomes"], json!([]));
    assert!(r.traces.keys().all(|k| !p.report_html.contains(k.as_str())));
    assert!(!p.report_html.contains("class=\"board\""));
    assert!(p.report_html.len() < full.len() && p.pages.iter().all(|x| x.html.len() < full.len()));
    // Lossless: the union of the class pages' rows equals the one-page report's rows.
    let mut union = BTreeSet::new();
    for page in &p.pages {
        union.extend(rows(&page.html));
    }
    assert_eq!(union, rows(&full));
    // Each page's traces are exactly the ones its rows name.
    for page in &p.pages {
        let v = data(&page.html);
        let named: BTreeSet<&str> = v["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["trace"].as_str().unwrap())
            .collect();
        let held: BTreeSet<&str> = v["traces"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(named, held, "{}", page.path);
    }
    // Same CSP on every page; links go only to sibling report pages or anchors; nothing loads.
    for page in std::iter::once(&p.report_html).chain(p.pages.iter().map(|x| &x.html)) {
        assert_eq!(csp(page), csp(&p.report_html));
        assert!(!page.contains(" src=") && !page.contains("fetch("));
        for h in hrefs(page) {
            assert!(
                h.starts_with("details/class-") || h == "../report.html" || h.starts_with('#'),
                "{h}"
            );
        }
    }
    // R3: the index lists every class page, the disabled class with its status.
    let index_links: BTreeSet<String> = hrefs(&p.report_html)
        .into_iter()
        .filter(|h| h.starts_with("details/"))
        .map(|h| h.split('#').next().unwrap().to_string())
        .collect();
    let paths: BTreeSet<String> = p.pages.iter().map(|x| x.path.clone()).collect();
    assert_eq!(index_links, paths);
    assert!(p.pages.iter().any(|x| !x.enabled));
    assert!(p.report_html.contains("<td>disabled</td>"));
    // R4: every class page says once what the token stands for.
    for page in &p.pages {
        assert_eq!(
            page.html
                .matches("stands for each member&#39;s own id")
                .count()
                + page.html.matches("stands for each member's own id").count(),
            1,
            "{}",
            page.path
        );
    }
}

// Review R2: a class page over the cap is cut by case ranges; nothing is lost, every part fits, the
// index names every part, and a heatmap link to a case on part b lands on part b.
#[test]
fn a_class_page_over_the_cap_is_cut_by_case_ranges() {
    let r = tenant();
    let full = paged(&r, usize::MAX).report_html;
    let whole = paged(&r, full.len() - 1);
    let biggest = whole.pages.iter().map(|x| x.html.len()).max().unwrap();
    let max = biggest * 6 / 10;
    assert!(
        whole.report_html.len() < max,
        "the summary must fit for this test: {} vs {max}",
        whole.report_html.len()
    );
    let p = paged(&r, max);
    assert!(
        p.pages.iter().any(|x| x.part == Some('b')),
        "a class was cut"
    );
    assert!(p.pages.iter().all(|x| x.html.len() <= max));
    let mut union = BTreeSet::new();
    for page in &p.pages {
        union.extend(rows(&page.html));
    }
    assert_eq!(union, rows(&full));
    let index: BTreeSet<String> = hrefs(&p.report_html)
        .into_iter()
        .filter(|h| h.starts_with("details/"))
        .map(|h| h.split('#').next().unwrap().to_string())
        .collect();
    assert_eq!(index, p.pages.iter().map(|x| x.path.clone()).collect());
    // Every heatmap link lands on the page that holds its case: a case on part b links to part b.
    let mut parts_linked = BTreeSet::new();
    for cell in p.report_html.split("<td class=\"oc ").skip(1) {
        let attr = |name: &str| {
            let k = format!("{name}=\"");
            let at = cell.find(&k).unwrap() + k.len();
            cell[at..at + cell[at..].find('"').unwrap()].to_string()
        };
        let case = attr("data-case");
        let Some(h) = cell.find("href=\"").map(|i| &cell[i + 6..]) else {
            continue;
        };
        let path = h[..h.find('"').unwrap()]
            .split('#')
            .next()
            .unwrap()
            .to_string();
        let page = p.pages.iter().find(|x| x.path == path).unwrap();
        assert!(page.case_ids.contains(&case), "{case} links to {path}");
        parts_linked.insert(page.part);
    }
    assert!(
        parts_linked.contains(&Some('b')),
        "some heatmap cell links to a part b: {parts_linked:?}"
    );
}

// Review N3: a heatmap cell's counts sum to its column's case count and match the class's rows.
#[test]
fn heatmap_cell_counts_sum_to_the_column_and_match_the_rows() {
    let r = tenant();
    let hm = ca_rehearsal::overview::heatmap(&r);
    for row in &hm.rows {
        for (cell, g) in row.cells.iter().zip(&hm.groups) {
            let mut want: BTreeMap<&str, usize> = BTreeMap::new();
            for case in &g.case_ids {
                let o = r
                    .outcomes
                    .iter()
                    .find(|o| o.user_id == row.user_id && &o.case_id == case && !o.activated)
                    .unwrap();
                *want
                    .entry(ca_rehearsal::overview::outcome_swatch(&o.outcome, &o.can_be_met).label)
                    .or_default() += 1;
            }
            let got: BTreeMap<&str, usize> = cell
                .detail
                .lines()
                .map(|l| {
                    let (k, v) = l.rsplit_once(": ").unwrap();
                    (k, v.parse().unwrap())
                })
                .collect();
            assert_eq!(got, want);
            assert_eq!(got.values().sum::<usize>(), g.case_ids.len());
            assert!(!cell.detail.contains('/'), "no case id in a cell title");
        }
    }
}

// Review N4: a class page that would need more than 26 parts is refused by name, never lettered
// past 'z'.
#[test]
fn more_than_twenty_six_parts_is_refused_by_name() {
    let r = tenant();
    let full = paged(&r, usize::MAX).report_html.len();
    let mut refused = false;
    for pct in (1..60).rev() {
        match report_pages(&r, None, full * pct / 100) {
            Ok(p) => assert!(p
                .pages
                .iter()
                .all(|x| x.part.is_none_or(|c| c.is_ascii_lowercase()))),
            Err(ca_rehearsal::pages::PageError::TooManyParts { class_id }) => {
                assert!(class_id.starts_with('c'));
                refused = true;
                break;
            }
            Err(_) => {}
        }
    }
    assert!(
        refused,
        "some cap needs more than 26 parts for this tenant (37 cases)"
    );
}
