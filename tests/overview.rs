//! The overview layer of report.html: the headline card, the user cards, the heatmap and the
//! Pachinko boards. Every value is computed by the library (src/overview.rs); these tests pin
//! them on the fixtures, check the colour pairs, and kill the mutants named in the brief.

use ca_rehearsal::coverage::{CoverageReport, PairOutcome, Trace, TraceResult};
use ca_rehearsal::overview::{
    board_count_check, contrast, enforced_replay, heatmap, overview, pegs, rows_worst_first,
    with_report_only_ending, Board, Heatmap, PAGE_BACKGROUND, SWATCHES, VERDICT_SWATCHES,
};
use ca_rehearsal::report::{board_svg, report_html_with_rehearsal};
use ca_rehearsal::signin::CanBeMet;
use ca_rehearsal::RehearsalReport;
use serde_json::Value;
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

fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let a = s.find(start)? + start.len();
    let b = a + s[a..].find(end)?;
    Some(&s[a..b])
}

fn embed(html: &str, id: &str) -> Value {
    let open = format!("<script type=\"application/json\" id=\"{id}\">");
    serde_json::from_str(between(html, &open, "</script>").expect("the data embed")).unwrap()
}

/// The legacy-client case of the fixture: the report-only "block legacy authentication" policy
/// applies, so turning it on flips the outcome.
const LEGACY_CASE: &str = "unmanaged/windows/exchangeActiveSync/other/All";

fn board_for(c: &CoverageReport, case_id: &str) -> Board {
    let ov = overview(c, None);
    ov.pachinko
        .boards
        .into_iter()
        .find(|b| b.case_id == case_id)
        .expect("a board for the case")
}

// ---------------------------------------------------------------------------------------------
// Check 1: the view model comes from the library, pinned on the fixture.

#[test]
fn headline_sentences_come_from_the_readiness_counts() {
    let (c, r) = reports();
    let ov = overview(&c, Some(&r));
    assert_eq!(ov.headline.big, "Ready to enforce: no");
    assert_eq!(ov.headline.verdict_key, "no");
    assert_eq!(
        ov.headline.sentences,
        vec![
            "There are 8 days of sign-in data; 7 days are needed.",
            "1 group has no single cause (unexplained or ambiguous).",
            "3 groups need a fix before these policies are enforced.",
            "3 groups are the block or challenge you intended.",
        ]
    );
    // Without sign-ins the card says so instead of inventing a verdict.
    let bare = overview(&c, None);
    assert_eq!(bare.headline.big, "No sign-in rehearsal in this report");
    assert!(bare.users.is_empty());
}

#[test]
fn one_card_per_affected_user_worst_first_with_cause_and_fix() {
    let (c, r) = reports();
    let ov = overview(&c, Some(&r));
    let mut affected: Vec<&str> = r
        .groups
        .iter()
        .filter(|g| g.would_block + g.would_challenge > 0)
        .map(|g| g.key.user_id.as_str())
        .collect();
    affected.sort();
    affected.dedup();
    assert_eq!(ov.users.len(), affected.len(), "one card per affected user");
    let blocks: Vec<usize> = ov.users.iter().map(|u| u.would_block).collect();
    let mut sorted = blocks.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(blocks, sorted, "worst first by would-block count");
    for card in &ov.users {
        let groups: Vec<_> = r
            .groups
            .iter()
            .filter(|g| g.key.user_id == card.user_id)
            .collect();
        assert_eq!(card.items.len(), groups.len(), "one line per group");
        assert_eq!(
            card.would_block,
            groups.iter().map(|g| g.would_block).sum::<usize>()
        );
        for item in &card.items {
            let g = groups
                .iter()
                .find(|g| {
                    g.key.app_name == item.app
                        && g.key.policy_name == item.policy
                        && g.sign_ins == item.sign_ins
                        && g.would_block == item.would_block
                        && g.explanation.word() == item.word
                })
                .unwrap_or_else(|| panic!("no group for {item:?}"));
            if let ca_rehearsal::rehearsal::Explanation::Cause(m) = &g.explanation {
                assert_eq!(item.cause, m.cause);
                assert_eq!(item.fix, m.fix);
            }
            assert!(!item.fix.is_empty());
        }
    }
    let top = &ov.users[0];
    assert!(
        top.summary.starts_with("would be blocked"),
        "{}",
        top.summary
    );
}

#[test]
fn heatmap_cells_are_the_worst_at_rest_outcome_per_case_group() {
    let (c, _) = reports();
    let hm = heatmap(&c);
    assert_eq!(hm.legend.len(), SWATCHES.len());
    let enabled = c.users.iter().filter(|u| u.account_enabled).count();
    assert_eq!(hm.rows.len(), enabled);
    assert_eq!(
        hm.groups.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
        vec!["compliant/browser", "unmanaged/exchangeActiveSync"]
    );
    assert_eq!(hm.groups[1].label, "unmanaged device, exchange active sync");
    for row in &hm.rows {
        for (cell, g) in row.cells.iter().zip(&hm.groups) {
            let outcomes: Vec<&ca_rehearsal::coverage::OutcomeRow> = c
                .outcomes
                .iter()
                .filter(|o| {
                    o.user_id == row.user_id && !o.activated && g.case_ids.contains(&o.case_id)
                })
                .collect();
            let worst = outcomes
                .iter()
                .map(|o| ca_rehearsal::overview::outcome_swatch(&o.outcome, &o.can_be_met).rank)
                .min()
                .unwrap();
            assert_eq!(cell.rank, worst, "{} {}", row.user, g.id);
            assert!(!cell.symbol.is_empty() && !cell.short.is_empty());
        }
    }
    // The legacy column is "cannot be met" (loudest) for every account; the browser column MFA.
    assert!(hm.rows.iter().all(|r| r.cells[1].key == "cannotBeMet"));
    assert!(hm.rows.iter().all(|r| r.cells[0].key == "mfaOnly"));
    rows_worst_first(&hm).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Check 2: the Pachinko pegs and the two endings.

#[test]
fn pegs_list_every_considered_policy_with_mode_verdict_and_reason() {
    let (c, _) = reports();
    for (key, trace) in &c.traces {
        let pegs = pegs(trace);
        let considered: Vec<&str> = trace
            .policies
            .iter()
            .filter(|p| !matches!(p.result, TraceResult::Disabled))
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(pegs.len(), considered.len(), "trace {key}");
        for peg in &pegs {
            let entry = trace.policies.iter().find(|p| p.id == peg.id).unwrap();
            assert_eq!(peg.mode, if entry.counted { "on" } else { "report-only" });
            assert!(["applies", "does not apply", "not evaluated"].contains(&peg.verdict));
            assert!(!peg.reason.is_empty(), "{peg:?}");
        }
        // Stable order: by name then id.
        let names: Vec<_> = pegs
            .iter()
            .map(|p| (p.policy.clone(), p.id.clone()))
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }
    let b = board_for(&c, LEGACY_CASE);
    assert_eq!(b.pegs.len(), 2);
    assert_eq!(b.pegs[0].policy, "Block legacy authentication");
    assert_eq!(b.pegs[0].mode, "report-only");
    assert_eq!(b.pegs[0].verdict, "applies");
    assert!(b.pegs[0].reason.contains("block"), "{}", b.pegs[0].reason);
    assert_eq!(b.pegs[1].mode, "on");
}

#[test]
fn enforced_ending_equals_the_library_result_for_every_fixture_trace() {
    let (c, _) = reports();
    let cases: std::collections::BTreeMap<&str, _> =
        c.cases.iter().map(|x| (x.id.as_str(), x)).collect();
    let ov = overview(&c, None);
    assert_eq!(ov.pachinko.boards_total, ov.pachinko.boards_embedded);
    assert!(!ov.pachinko.boards.is_empty());
    for b in &ov.pachinko.boards {
        let trace = &c.traces[&b.trace];
        let case = cases[b.case_id.as_str()].sign_in_case();
        // The replay of the counted results gives the trace's own outcome.
        assert_eq!(
            PairOutcome::from(enforced_replay(trace, &case)),
            trace.outcome,
            "board {}",
            b.index
        );
        let expected = ca_rehearsal::overview::outcome_swatch(&trace.outcome, &trace.can_be_met);
        assert_eq!(b.enforced.key, expected.key);
        assert_eq!(b.with_report_only, with_report_only_ending(trace, &case));
    }
    // Every outcome row points at the board of its trace and case.
    let html = report_html_with_rehearsal(&c, &reports().1);
    let cov = embed(&html, "coverage-data");
    for row in cov["outcomes"].as_array().unwrap() {
        let i: usize = row["board"].as_str().unwrap().parse().unwrap();
        let b = &ov.pachinko.boards[i];
        assert_eq!(b.trace, row["trace"].as_str().unwrap());
        assert_eq!(b.case_id, row["caseId"].as_str().unwrap());
    }
    assert_eq!(
        cov["overview"]["pachinko"]["boardsEmbedded"],
        ov.pachinko.boards_embedded
    );
}

#[test]
fn a_report_only_policy_that_flips_the_outcome_shows_both_endings() {
    let (c, _) = reports();
    let b = board_for(&c, LEGACY_CASE);
    assert_eq!(b.enforced.key, "cannotBeMet");
    assert!(
        b.enforced.text.starts_with("MFA only"),
        "{}",
        b.enforced.text
    );
    assert_eq!(b.with_report_only.key, "blocked");
    assert_eq!(b.with_report_only.text, "blocked");
    assert!(b.differs);
    assert_eq!(b.rank, 0, "the worst board comes first");
    assert_eq!(b.index, 0);
    let svg = board_svg(&b);
    assert!(svg.contains("As enforced today"));
    assert!(svg.contains("With report-only policies turned on"));
    assert!(svg.contains("changes the outcome"));
    // The browser cases: the report-only policy does not apply, so the endings agree.
    let ov = overview(&c, None);
    let browser: Vec<&Board> = ov
        .pachinko
        .boards
        .iter()
        .filter(|b| b.case_id == "compliant/windows/browser/other/All")
        .collect();
    assert!(!browser.is_empty());
    for b in browser {
        assert_eq!(b.enforced.key, b.with_report_only.key, "board {}", b.index);
        assert!(!b.differs);
        assert!(b
            .pegs
            .iter()
            .any(|p| p.mode == "report-only" && p.verdict == "does not apply"));
    }
}

#[test]
fn policy_order_in_the_input_does_not_change_the_pegs_or_the_endings() {
    let (c, _) = reports();
    let cases: std::collections::BTreeMap<&str, _> =
        c.cases.iter().map(|x| (x.id.as_str(), x)).collect();
    for trace in c.traces.values() {
        let mut reversed: Trace = trace.clone();
        reversed.policies.reverse();
        assert_eq!(pegs(trace), pegs(&reversed));
        for case in cases.values() {
            let case = case.sign_in_case();
            assert_eq!(
                with_report_only_ending(trace, &case),
                with_report_only_ending(&reversed, &case)
            );
            assert_eq!(
                enforced_replay(trace, &case),
                enforced_replay(&reversed, &case)
            );
        }
    }
}

#[test]
fn static_board_is_pre_rendered_and_the_count_is_printed() {
    let (c, r) = reports();
    let html = report_html_with_rehearsal(&c, &r);
    let ov = overview(&c, Some(&r));
    assert!(html.contains("<div class=\"board\" id=\"board-0\"><svg"));
    for b in &ov.pachinko.boards[1..] {
        assert!(html.contains(&format!(
            "<div class=\"board\" id=\"board-{}\" hidden>",
            b.index
        )));
    }
    assert!(html.contains(&format!(
        "{} of {} boards embedded",
        ov.pachinko.boards_embedded, ov.pachinko.boards_total
    )));
    assert!(html.contains("<svg") && !html.contains("<img"));
    println!(
        "boards: {} embedded of {} (cap {}), svg bytes {}",
        ov.pachinko.boards_embedded,
        ov.pachinko.boards_total,
        ov.pachinko.cap,
        ov.pachinko
            .boards
            .iter()
            .map(|b| board_svg(b).len())
            .sum::<usize>()
    );
}

// ---------------------------------------------------------------------------------------------
// Check 4: escaping in the new elements.

#[test]
fn hostile_names_stay_inert_in_cards_heatmap_and_svg() {
    let user_payload = "</script><img src=x onerror=alert(1)>";
    let formula = "=HYPERLINK(\"http://example.invalid/x\")";
    let svg_payload = "</svg><script>alert(2)</script>";
    let (mut c, mut r) = reports();
    c.users[0].display_name = user_payload.into();
    c.policies[0].name = svg_payload.into();
    for t in c.traces.values_mut() {
        for p in &mut t.policies {
            if p.id == c.policies[0].id {
                p.name = svg_payload.into();
            }
        }
    }
    for g in &mut r.groups {
        g.key.user_name = user_payload.into();
        g.key.app_name = formula.into();
    }
    let html = report_html_with_rehearsal(&c, &r);
    for raw in [user_payload, svg_payload] {
        assert!(!html.contains(raw), "{raw}");
    }
    assert!(html.contains("<h3>&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;</h3>"));
    assert!(html.contains("<strong>=HYPERLINK(&quot;http://example.invalid/x&quot;)</strong>"));
    assert!(html.contains("&lt;/svg&gt;&lt;script&gt;alert(2)&lt;/script&gt; [report-only]"));
    assert_eq!(html.matches("<script>").count(), 1, "one executable script");
    assert!(!html.contains("<img"));
    assert_eq!(html.matches("<svg").count(), html.matches("</svg>").count());
}

// ---------------------------------------------------------------------------------------------
// Check 6: every colour has a label, and the pairs meet WCAG.

#[test]
fn every_swatch_has_a_label_and_meets_contrast() {
    for sw in SWATCHES.iter().chain(VERDICT_SWATCHES.iter()) {
        assert!(!sw.label.is_empty() && !sw.symbol.is_empty(), "{}", sw.key);
        let text = contrast(sw.fill, sw.text);
        assert!(
            text >= 4.5,
            "{}: label text {:.2}:1 on the fill",
            sw.key,
            text
        );
        let edge = contrast(sw.fill, PAGE_BACKGROUND);
        assert!(
            edge >= 3.0,
            "{}: fill {:.2}:1 against the page",
            sw.key,
            edge
        );
    }
    let ranks: Vec<u8> = SWATCHES.iter().map(|s| s.rank).collect();
    assert_eq!(ranks, (0..SWATCHES.len() as u8).collect::<Vec<_>>());
    assert_eq!(SWATCHES[0].key, "cannotBeMet");
    assert_eq!(SWATCHES[1].key, "nothingRequired");
    assert!(contrast("#ffffff", "#ffffff") < 1.01);
    assert!((contrast("#000000", "#ffffff") - 21.0).abs() < 0.01);
}

// ---------------------------------------------------------------------------------------------
// Check 7: mutants (the JS and innerHTML mutants live in tests/report_ui.rs).

#[test]
fn mutant_peg_dropping_a_policy_is_caught_by_board_count_check() {
    let (c, _) = reports();
    let b = board_for(&c, LEGACY_CASE);
    let trace = &c.traces[&b.trace];
    board_count_check(&b, trace).unwrap();
    let mut mutant = b.clone();
    mutant.pegs.pop();
    assert_eq!(
        board_count_check(&mutant, trace),
        Err("the board shows 1 pegs for 2 considered policies".into())
    );
}

#[test]
fn mutant_heatmap_not_worst_first_is_caught_by_rows_worst_first() {
    let (mut c, _) = reports();
    // Make every other account strictly better: their legacy case becomes MFA only, met.
    let first = c.users[0].id.clone();
    for o in &mut c.outcomes {
        if o.user_id != first && o.case_id == LEGACY_CASE {
            o.outcome = PairOutcome::MfaOnly;
            o.can_be_met = Some(CanBeMet::Yes);
        }
    }
    let hm = heatmap(&c);
    assert_eq!(hm.rows[0].user_id, first, "the worse account comes first");
    rows_worst_first(&hm).unwrap();
    let mut mutant: Heatmap = hm.clone();
    mutant.rows.reverse();
    assert!(rows_worst_first(&mutant).is_err());
}
