//! The overview layer of the HTML report: the headline card, the "who would be blocked" cards,
//! the accounts x case-groups heatmap and the Pachinko boards. Everything here is computed by
//! the library: every number, colour class, sort order, card sentence and peg verdict. The page
//! script only shows, hides and selects what this module wrote.

use crate::coverage::{CoverageReport, OutcomeRow, PairOutcome, Trace, TraceEntry, TraceResult};
use crate::rehearsal::{Explanation, Group, RehearsalReport, Verdict};
use crate::signin::{combine_results, CanBeMet, Outcome, PolicyResult};
use serde::Serialize;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------------------------
// Colours.

/// One outcome colour: its key (also the CSS class suffix), its label, the symbol that stands
/// beside the colour, the fill, the text colour on that fill, and its rank (0 is the worst).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Swatch {
    pub key: &'static str,
    pub label: &'static str,
    pub short: &'static str,
    pub symbol: &'static str,
    pub fill: &'static str,
    pub text: &'static str,
    pub rank: u8,
}

/// The outcome swatches, worst first. "Cannot be met" and "nothing required" come first and
/// carry the loudest colours; the two MFA outcomes are the quietest.
pub const SWATCHES: [Swatch; 7] = [
    Swatch {
        key: "cannotBeMet",
        label: "required, but this case cannot meet it",
        short: "cannot",
        symbol: "\u{2716}",
        fill: "#9b1c1c",
        text: "#ffffff",
        rank: 0,
    },
    Swatch {
        key: "nothingRequired",
        label: "nothing required",
        short: "none",
        symbol: "!",
        fill: "#a3470a",
        text: "#ffffff",
        rank: 1,
    },
    Swatch {
        key: "notEvaluated",
        label: "not evaluated",
        short: "?",
        symbol: "?",
        fill: "#5b5b5b",
        text: "#ffffff",
        rank: 2,
    },
    Swatch {
        key: "deviceOnly",
        label: "device only",
        short: "device",
        symbol: "D",
        fill: "#6a4fb3",
        text: "#ffffff",
        rank: 3,
    },
    Swatch {
        key: "mfaOnly",
        label: "MFA only",
        short: "MFA",
        symbol: "M",
        fill: "#1f5fa8",
        text: "#ffffff",
        rank: 4,
    },
    Swatch {
        key: "blocked",
        label: "blocked",
        short: "block",
        symbol: "\u{29b8}",
        fill: "#2d2d2d",
        text: "#ffffff",
        rank: 5,
    },
    Swatch {
        key: "mfaPlusDevice",
        label: "MFA plus device",
        short: "MFA+dev",
        symbol: "\u{2714}",
        fill: "#1b6e3a",
        text: "#ffffff",
        rank: 6,
    },
];

/// The verdict swatches of the headline card (yes, no, not decided).
pub const VERDICT_SWATCHES: [Swatch; 3] = [
    Swatch {
        key: "yes",
        label: "yes",
        short: "yes",
        symbol: "\u{2714}",
        fill: "#1b6e3a",
        text: "#ffffff",
        rank: 2,
    },
    Swatch {
        key: "no",
        label: "no",
        short: "no",
        symbol: "\u{2716}",
        fill: "#9b1c1c",
        text: "#ffffff",
        rank: 0,
    },
    Swatch {
        key: "notDecided",
        label: "not decided",
        short: "undecided",
        symbol: "?",
        fill: "#5b5b5b",
        text: "#ffffff",
        rank: 1,
    },
];

/// The page background every heatmap fill is checked against (WCAG 1.4.11, 3:1).
pub const PAGE_BACKGROUND: &str = "#ffffff";

fn swatch(key: &str) -> &'static Swatch {
    SWATCHES
        .iter()
        .find(|s| s.key == key)
        .unwrap_or(&SWATCHES[2])
}

/// The swatch of an outcome: "cannot be met" wins over the outcome itself.
pub fn outcome_swatch(o: &PairOutcome, can_be_met: &Option<CanBeMet>) -> &'static Swatch {
    if matches!(can_be_met, Some(CanBeMet::No { .. })) {
        return swatch("cannotBeMet");
    }
    match o {
        PairOutcome::Blocked => swatch("blocked"),
        PairOutcome::MfaPlusDevice => swatch("mfaPlusDevice"),
        PairOutcome::MfaOnly => swatch("mfaOnly"),
        PairOutcome::DeviceOnly => swatch("deviceOnly"),
        PairOutcome::NothingRequired => swatch("nothingRequired"),
        PairOutcome::NotEvaluated { .. } | PairOutcome::NotEvaluatedRead { .. } => {
            swatch("notEvaluated")
        }
    }
}

fn verdict_swatch(v: Verdict) -> &'static Swatch {
    let key = match v {
        Verdict::Yes => "yes",
        Verdict::No => "no",
        Verdict::NotDecided => "notDecided",
    };
    VERDICT_SWATCHES
        .iter()
        .find(|s| s.key == key)
        .unwrap_or(&VERDICT_SWATCHES[2])
}

/// The WCAG relative luminance of a `#rrggbb` colour.
pub fn luminance(hex: &str) -> f64 {
    let v = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0);
    let channel = |c: u32| {
        let c = f64::from(c) / 255.0;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel((v >> 16) & 255) + 0.7152 * channel((v >> 8) & 255) + 0.0722 * channel(v & 255)
}

/// The WCAG contrast ratio of two colours.
pub fn contrast(a: &str, b: &str) -> f64 {
    let (x, y) = (luminance(a), luminance(b));
    let (hi, lo) = if x > y { (x, y) } else { (y, x) };
    (hi + 0.05) / (lo + 0.05)
}

// ---------------------------------------------------------------------------------------------
// The view model.

/// The headline card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Headline {
    /// The large text, for example `Ready to enforce: no`.
    pub big: String,
    pub verdict_key: &'static str,
    pub symbol: &'static str,
    /// The counts as plain sentences.
    pub sentences: Vec<String>,
}

/// One device-and-app line of a user card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardItem {
    pub app: String,
    pub device: String,
    pub policy: String,
    pub sign_ins: usize,
    pub would_block: usize,
    pub would_challenge: usize,
    /// `intended`, `fix-first`, `unexplained` or `ambiguous`.
    pub word: String,
    pub cause: String,
    pub fix: String,
}

/// One "who would be blocked" card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserCard {
    pub user_id: String,
    pub user_name: String,
    pub would_block: usize,
    pub would_challenge: usize,
    pub sign_ins: usize,
    /// The one-line summary, for example `would be blocked 4 times and challenged once`.
    pub summary: String,
    pub items: Vec<CardItem>,
}

/// One heatmap column: a group of cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseGroup {
    pub id: String,
    pub label: String,
    pub case_ids: Vec<String>,
}

/// One heatmap cell: the worst at-rest outcome over the group's cases for the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeatCell {
    pub key: &'static str,
    pub symbol: &'static str,
    pub short: &'static str,
    pub label: &'static str,
    pub rank: u8,
    /// The worst case in the group, for the Pachinko selection.
    pub case_id: String,
    /// Every case of the group with its outcome, one per line.
    pub detail: String,
}

/// One heatmap row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeatRow {
    pub user_id: String,
    pub user: String,
    pub name: String,
    pub worst_rank: u8,
    pub cells: Vec<HeatCell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Heatmap {
    pub groups: Vec<CaseGroup>,
    /// Worst first.
    pub rows: Vec<HeatRow>,
    pub legend: Vec<Swatch>,
}

/// One peg of a Pachinko board: one policy the evaluation considered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Peg {
    pub policy: String,
    pub id: String,
    /// `on` or `report-only`.
    pub mode: &'static str,
    /// `applies`, `does not apply` or `not evaluated`.
    pub verdict: &'static str,
    pub verdict_key: &'static str,
    pub reason: String,
}

/// One ending of a board.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ending {
    pub key: &'static str,
    pub label: &'static str,
    pub symbol: &'static str,
    pub text: String,
}

/// One Pachinko board: one trace replayed for one case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Board {
    pub index: usize,
    pub trace: String,
    pub case_id: String,
    pub rank: u8,
    pub pegs: Vec<Peg>,
    pub disabled: usize,
    pub enforced: Ending,
    pub with_report_only: Ending,
    /// True when turning the report-only policies on changes the outcome.
    pub differs: bool,
}

/// The Pachinko section: every board, worst first, and the cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Pachinko {
    pub boards_total: usize,
    pub boards_embedded: usize,
    pub cap: usize,
    pub boards: Vec<Board>,
    /// `trace|caseId` to the board index, for every embedded board.
    pub index: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub headline: Headline,
    /// Worst first by would-block count; empty without sign-ins.
    pub users: Vec<UserCard>,
    pub heatmap: Heatmap,
    pub pachinko: Pachinko,
}

/// How many boards the page embeds at most (worst first); the page prints the cap.
pub const BOARD_CAP: usize = 400;

fn plural(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        _ => format!("{n} {many}"),
    }
}

fn times(n: usize) -> String {
    match n {
        1 => "once".into(),
        2 => "twice".into(),
        _ => format!("{n} times"),
    }
}

/// The headline card.
pub fn headline(rehearsal: Option<&RehearsalReport>) -> Headline {
    let Some(r) = rehearsal else {
        return Headline {
            big: "No sign-in rehearsal in this report".into(),
            verdict_key: "notDecided",
            symbol: "?",
            sentences: vec![
                "This report was built without sign-ins, so there is no ready-to-enforce \
                 verdict. The coverage panels below still apply."
                    .into(),
            ],
        };
    };
    let rd = &r.readiness;
    let sw = verdict_swatch(rd.verdict);
    let mut sentences = vec![format!(
        "There {} of sign-in data; {} needed.",
        match rd.days_of_data {
            1 => "is 1 day".to_string(),
            n => format!("are {n} days"),
        },
        plural(rd.minimum_days as usize, "day is", "days are")
    )];
    sentences.push(format!(
        "{} no single cause (unexplained or ambiguous).",
        plural(rd.unexplained_or_ambiguous, "group has", "groups have")
    ));
    sentences.push(format!(
        "{} a fix before these policies are enforced.",
        plural(rd.fix_first, "group needs", "groups need")
    ));
    sentences.push(format!(
        "{} the block or challenge you intended.",
        plural(rd.intended, "group is", "groups are")
    ));
    if r.sign_ins == 0 {
        sentences.push("No sign-ins were read in the window.".into());
    }
    Headline {
        big: format!("Ready to enforce: {}", rd.verdict.text()),
        verdict_key: sw.key,
        symbol: sw.symbol,
        sentences,
    }
}

fn device_text(g: &Group) -> String {
    let d = &g.key.device;
    let mut parts = vec![d
        .operating_system
        .clone()
        .unwrap_or_else(|| "unknown operating system".into())];
    parts.push(
        match d.compliant {
            Some(true) => "compliant",
            Some(false) => "not compliant",
            None => "compliance unknown",
        }
        .into(),
    );
    parts.push(
        match d.managed {
            Some(true) => "managed",
            Some(false) => "not managed",
            None => "management unknown",
        }
        .into(),
    );
    if let Some(t) = &d.trust_type {
        parts.push(t.clone());
    }
    if let Some(c) = &g.key.client_app_used {
        parts.push(format!("client {c}"));
    }
    parts.join(", ")
}

fn explanation_parts(e: &Explanation) -> (String, String, String) {
    match e {
        Explanation::Unexplained => (
            "unexplained".into(),
            "no cause row matches this group".into(),
            "add a row to data/causes.toml, or investigate the group".into(),
        ),
        Explanation::Cause(c) => (e.word().into(), c.cause.clone(), c.fix.clone()),
        Explanation::Ambiguous { matches } => {
            let join = |f: fn(&crate::rehearsal::CauseMatch) -> String| {
                matches.iter().map(f).collect::<Vec<_>>().join(" | ")
            };
            (
                "ambiguous".into(),
                join(|m| m.cause.clone()),
                join(|m| m.fix.clone()),
            )
        }
    }
}

/// The "who would be blocked" cards: one per user with a would-block or would-challenge group,
/// worst first (would-block count, then would-challenge, then name).
pub fn user_cards(rehearsal: Option<&RehearsalReport>) -> Vec<UserCard> {
    let Some(r) = rehearsal else {
        return Vec::new();
    };
    let mut by_user: BTreeMap<&str, Vec<&Group>> = BTreeMap::new();
    for g in &r.groups {
        if g.would_block + g.would_challenge > 0 {
            by_user.entry(g.key.user_id.as_str()).or_default().push(g);
        }
    }
    let mut cards: Vec<UserCard> = by_user
        .into_iter()
        .map(|(id, groups)| {
            let mut items: Vec<CardItem> = groups
                .iter()
                .map(|g| {
                    let (word, cause, fix) = explanation_parts(&g.explanation);
                    CardItem {
                        app: g.key.app_name.clone(),
                        device: device_text(g),
                        policy: g.key.policy_name.clone(),
                        sign_ins: g.sign_ins,
                        would_block: g.would_block,
                        would_challenge: g.would_challenge,
                        word,
                        cause,
                        fix,
                    }
                })
                .collect();
            items.sort_by(|a, b| {
                b.would_block
                    .cmp(&a.would_block)
                    .then(b.would_challenge.cmp(&a.would_challenge))
                    .then(a.app.cmp(&b.app))
                    .then(a.policy.cmp(&b.policy))
            });
            let would_block: usize = groups.iter().map(|g| g.would_block).sum();
            let would_challenge: usize = groups.iter().map(|g| g.would_challenge).sum();
            let sign_ins: usize = groups.iter().map(|g| g.sign_ins).sum();
            let summary = match (would_block, would_challenge) {
                (0, c) => format!(
                    "would be challenged {} over {}",
                    times(c),
                    plural(sign_ins, "sign-in", "sign-ins")
                ),
                (b, 0) => format!(
                    "would be blocked {} over {}",
                    times(b),
                    plural(sign_ins, "sign-in", "sign-ins")
                ),
                (b, c) => format!(
                    "would be blocked {} and challenged {} over {}",
                    times(b),
                    times(c),
                    plural(sign_ins, "sign-in", "sign-ins")
                ),
            };
            UserCard {
                user_id: id.to_string(),
                user_name: groups[0].key.user_name.clone(),
                would_block,
                would_challenge,
                sign_ins,
                summary,
                items,
            }
        })
        .collect();
    cards.sort_by(|a, b| {
        b.would_block
            .cmp(&a.would_block)
            .then(b.would_challenge.cmp(&a.would_challenge))
            .then(a.user_name.cmp(&b.user_name))
    });
    cards
}

fn words(camel: &str) -> String {
    let mut out = String::new();
    for c in camel.chars() {
        if c.is_ascii_uppercase() && !out.is_empty() {
            out.push(' ');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// The case groups of the heatmap: one per device state and client kind, in the cases' order.
pub fn case_groups(report: &CoverageReport) -> Vec<CaseGroup> {
    let mut groups: Vec<CaseGroup> = Vec::new();
    for c in &report.cases {
        let device = serde_json::to_value(c.device)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        let id = format!("{device}/{}", c.client);
        match groups.iter_mut().find(|g| g.id == id) {
            Some(g) => g.case_ids.push(c.id.clone()),
            None => groups.push(CaseGroup {
                label: format!("{} device, {}", words(&device), words(&c.client)),
                id,
                case_ids: vec![c.id.clone()],
            }),
        }
    }
    groups
}

/// The heatmap: enabled accounts x case groups, each cell the worst at-rest outcome over the
/// group's cases, rows worst first.
pub fn heatmap(report: &CoverageReport) -> Heatmap {
    let groups = case_groups(report);
    let mut at_rest: BTreeMap<(&str, &str), &OutcomeRow> = BTreeMap::new();
    for r in &report.outcomes {
        if !r.activated {
            at_rest.insert((r.user_id.as_str(), r.case_id.as_str()), r);
        }
    }
    let mut rows: Vec<HeatRow> = report
        .users
        .iter()
        .filter(|u| u.account_enabled)
        .map(|u| {
            let cells: Vec<HeatCell> = groups
                .iter()
                .map(|g| {
                    let mut worst: Option<(&Swatch, String)> = None;
                    let mut detail = Vec::new();
                    for case_id in &g.case_ids {
                        let Some(r) = at_rest.get(&(u.id.as_str(), case_id.as_str())) else {
                            detail.push(format!("{case_id}: no row"));
                            continue;
                        };
                        let sw = outcome_swatch(&r.outcome, &r.can_be_met);
                        detail.push(format!("{case_id}: {}", sw.label));
                        let better = match &worst {
                            None => true,
                            Some((w, _)) => sw.rank < w.rank,
                        };
                        if better {
                            worst = Some((sw, case_id.clone()));
                        }
                    }
                    let (sw, case_id) = worst.unwrap_or((swatch("notEvaluated"), String::new()));
                    HeatCell {
                        key: sw.key,
                        symbol: sw.symbol,
                        short: sw.short,
                        label: sw.label,
                        rank: sw.rank,
                        case_id,
                        detail: detail.join("\n"),
                    }
                })
                .collect();
            HeatRow {
                user_id: u.id.clone(),
                user: u.display_name.clone(),
                name: u.user_principal_name.clone(),
                worst_rank: cells.iter().map(|c| c.rank).min().unwrap_or(2),
                cells,
            }
        })
        .collect();
    rows.sort_by(|a, b| {
        let worst_count = |r: &HeatRow| r.cells.iter().filter(|c| c.rank == r.worst_rank).count();
        a.worst_rank
            .cmp(&b.worst_rank)
            .then(worst_count(b).cmp(&worst_count(a)))
            .then(a.user.cmp(&b.user))
            .then(a.user_id.cmp(&b.user_id))
    });
    Heatmap {
        groups,
        rows,
        legend: SWATCHES.to_vec(),
    }
}

fn reason_text(r: &TraceResult) -> String {
    let j = |v: &dyn Ser| v.json();
    match r {
        TraceResult::Applies { via, grant } => {
            let controls: Vec<String> = grant
                .controls
                .iter()
                .map(|c| {
                    serde_json::to_value(c)
                        .ok()
                        .and_then(|v| v["kind"].as_str().map(words))
                        .unwrap_or_default()
                })
                .collect();
            format!(
                "via {}; requires {}{}",
                via,
                if controls.is_empty() {
                    "nothing".to_string()
                } else {
                    controls.join(if grant.operator.as_deref() == Some("AND") {
                        " and "
                    } else {
                        " or "
                    })
                },
                if matches!(grant.controls.as_slice(), [crate::signin::Control::Block]) {
                    " (block)"
                } else {
                    ""
                }
            )
        }
        TraceResult::DoesNotApply(n) => format!("{n}"),
        TraceResult::NotEvaluated { condition } => format!("undecided: {condition}"),
        TraceResult::NotEvaluatedRead { because } => {
            format!("undecided: read {}", crate::report::missing_text(because))
        }
        TraceResult::Disabled => j(&"disabled"),
    }
}

trait Ser {
    fn json(&self) -> String;
}
impl<T: serde::Serialize> Ser for T {
    fn json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

fn policy_result(r: &TraceResult) -> Option<PolicyResult> {
    match r {
        TraceResult::Applies { via, grant } => Some(PolicyResult::Applies {
            via: via.clone(),
            grant: grant.clone(),
        }),
        TraceResult::DoesNotApply(n) => Some(PolicyResult::DoesNotApply(n.clone())),
        TraceResult::NotEvaluated { condition } => Some(PolicyResult::NotEvaluated {
            condition: condition.clone(),
        }),
        TraceResult::NotEvaluatedRead { because } => Some(PolicyResult::NotEvaluated {
            condition: format!("read {}", crate::report::missing_text(because)),
        }),
        TraceResult::Disabled => None,
    }
}

fn ending(o: &PairOutcome, can_be_met: &Option<CanBeMet>) -> Ending {
    let sw = outcome_swatch(o, can_be_met);
    let text = if matches!(can_be_met, Some(CanBeMet::No { .. })) {
        format!("{}: {}", crate::report::outcome_text(o), sw.label)
    } else {
        match o {
            PairOutcome::NotEvaluated {
                policy_id,
                condition,
            } => {
                format!("not evaluated: policy {policy_id}, {condition}")
            }
            PairOutcome::NotEvaluatedRead { policy_id, because } => format!(
                "not evaluated: policy {policy_id}, read {}",
                crate::report::missing_text(because)
            ),
            _ => crate::report::outcome_text(o).to_string(),
        }
    };
    Ending {
        key: sw.key,
        label: sw.label,
        symbol: sw.symbol,
        text,
    }
}

/// The pegs of a trace: every policy the evaluation considered (enabled and report-only), by
/// name then id, so the input order never changes the board.
pub fn pegs(trace: &Trace) -> Vec<Peg> {
    let mut list: Vec<&TraceEntry> = trace
        .policies
        .iter()
        .filter(|p| !matches!(p.result, TraceResult::Disabled))
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    list.iter()
        .map(|p| {
            let (verdict, verdict_key) = match p.result {
                TraceResult::Applies { .. } => ("applies", "applies"),
                TraceResult::DoesNotApply(_) => ("does not apply", "passes"),
                TraceResult::NotEvaluated { .. } | TraceResult::NotEvaluatedRead { .. } => {
                    ("not evaluated", "undecided")
                }
                TraceResult::Disabled => ("disabled", "passes"),
            };
            Peg {
                policy: p.name.clone(),
                id: p.id.clone(),
                mode: if p.counted { "on" } else { "report-only" },
                verdict,
                verdict_key,
                reason: reason_text(&p.result),
            }
        })
        .collect()
}

/// The ending with the report-only policies turned on: the trace's enabled and report-only
/// results combined together, by id, for the case.
pub fn with_report_only_ending(trace: &Trace, case: &crate::signin::SignInCase) -> Ending {
    let mut entries: Vec<(&str, PolicyResult)> = trace
        .policies
        .iter()
        .filter_map(|p| policy_result(&p.result).map(|r| (p.id.as_str(), r)))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let refs: Vec<(&str, &PolicyResult)> = entries.iter().map(|(id, r)| (*id, r)).collect();
    let (outcome, can_be_met, _) = combine_results(&refs, case);
    ending(&PairOutcome::from(outcome), &can_be_met)
}

/// The ending as enforced today, replayed from the trace's counted results: it must equal the
/// trace's own outcome (a test checks it on every fixture trace).
pub fn enforced_replay(trace: &Trace, case: &crate::signin::SignInCase) -> Outcome {
    let mut entries: Vec<(&str, PolicyResult)> = trace
        .policies
        .iter()
        .filter(|p| p.counted)
        .filter_map(|p| policy_result(&p.result).map(|r| (p.id.as_str(), r)))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let refs: Vec<(&str, &PolicyResult)> = entries.iter().map(|(id, r)| (*id, r)).collect();
    combine_results(&refs, case).0
}

/// Every (trace, case) board, worst first, capped at [`BOARD_CAP`].
pub fn pachinko(report: &CoverageReport) -> Pachinko {
    let cases: BTreeMap<&str, _> = report.cases.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut seen: BTreeMap<(String, String), Board> = BTreeMap::new();
    for r in &report.outcomes {
        let key = (r.trace.clone(), r.case_id.clone());
        if seen.contains_key(&key) {
            continue;
        }
        let (Some(trace), Some(case)) =
            (report.traces.get(&r.trace), cases.get(r.case_id.as_str()))
        else {
            continue;
        };
        let enforced = ending(&trace.outcome, &trace.can_be_met);
        let with_report_only = with_report_only_ending(trace, &case.sign_in_case());
        let differs =
            enforced.key != with_report_only.key || enforced.text != with_report_only.text;
        let rank = enforced.key_rank().min(with_report_only.key_rank());
        seen.insert(
            key,
            Board {
                index: 0,
                trace: r.trace.clone(),
                case_id: r.case_id.clone(),
                rank,
                pegs: pegs(trace),
                disabled: trace
                    .policies
                    .iter()
                    .filter(|p| matches!(p.result, TraceResult::Disabled))
                    .count(),
                enforced,
                with_report_only,
                differs,
            },
        );
    }
    let mut boards: Vec<Board> = seen.into_values().collect();
    boards.sort_by(|a, b| {
        a.rank
            .cmp(&b.rank)
            .then(b.differs.cmp(&a.differs))
            .then(a.case_id.cmp(&b.case_id))
            .then(a.trace.cmp(&b.trace))
    });
    let total = boards.len();
    boards.truncate(BOARD_CAP);
    let mut index = BTreeMap::new();
    for (i, b) in boards.iter_mut().enumerate() {
        b.index = i;
        index.insert(format!("{}|{}", b.trace, b.case_id), i);
    }
    Pachinko {
        boards_total: total,
        boards_embedded: boards.len(),
        cap: BOARD_CAP,
        boards,
        index,
    }
}

impl Ending {
    fn key_rank(&self) -> u8 {
        swatch(self.key).rank
    }
}

/// The whole overview.
pub fn overview(report: &CoverageReport, rehearsal: Option<&RehearsalReport>) -> Overview {
    Overview {
        headline: headline(rehearsal),
        users: user_cards(rehearsal),
        heatmap: heatmap(report),
        pachinko: pachinko(report),
    }
}

// ---------------------------------------------------------------------------------------------
// Checks the tests apply to the written page and to its mutants.

/// The heatmap rows are worst first: no row has a better worst rank than the row before it.
pub fn rows_worst_first(hm: &Heatmap) -> Result<(), String> {
    for pair in hm.rows.windows(2) {
        if pair[1].worst_rank < pair[0].worst_rank {
            return Err(format!(
                "row {} (rank {}) comes after row {} (rank {})",
                pair[1].user, pair[1].worst_rank, pair[0].user, pair[0].worst_rank
            ));
        }
    }
    Ok(())
}

/// A board shows one peg per policy the trace considered (every one that is not disabled).
pub fn board_count_check(board: &Board, trace: &Trace) -> Result<(), String> {
    let considered = trace
        .policies
        .iter()
        .filter(|p| !matches!(p.result, TraceResult::Disabled))
        .count();
    if board.pegs.len() != considered {
        return Err(format!(
            "the board shows {} pegs for {} considered policies",
            board.pegs.len(),
            considered
        ));
    }
    for p in &trace.policies {
        if !matches!(p.result, TraceResult::Disabled) && !board.pegs.iter().any(|g| g.id == p.id) {
            return Err(format!("policy {} has no peg", p.id));
        }
    }
    Ok(())
}
