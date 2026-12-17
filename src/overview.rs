//! The overview layer of the HTML report: the headline card, the "who would be blocked" cards,
//! the accounts x case-groups heatmap and the Pachinko boards. Everything here is computed by
//! the library: every number, colour class, sort order, card sentence and peg verdict. The page
//! script only shows, hides and selects what this module wrote.

use crate::coverage::{CoverageReport, OutcomeRow, PairOutcome, Trace, TraceEntry, TraceResult};
use crate::rehearsal::{Explanation, Group, RehearsalReport, Standing, Verdict};
use crate::signin::{combine_results, CanBeMet, Outcome, PolicyResult};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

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
        fill: "#b3001b",
        text: "#ffffff",
        rank: 0,
    },
    Swatch {
        key: "nothingRequired",
        label: "nothing required",
        short: "none",
        symbol: "!",
        fill: "#8e24aa",
        text: "#ffffff",
        rank: 1,
    },
    Swatch {
        key: "notEvaluated",
        label: "not evaluated",
        short: "?",
        symbol: "?",
        fill: "#6b6b6b",
        text: "#ffffff",
        rank: 2,
    },
    Swatch {
        key: "deviceOnly",
        label: "device only",
        short: "device",
        symbol: "D",
        fill: "#8a6d00",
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
        fill: "#1b1b1b",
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
        fill: "#b3001b",
        text: "#ffffff",
        rank: 0,
    },
    Swatch {
        key: "notDecided",
        label: "not decided",
        short: "undecided",
        symbol: "?",
        fill: "#6b6b6b",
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
        // Partly decided is still can't tell: never the colour of its decided outcome.
        PairOutcome::NotEvaluated { .. }
        | PairOutcome::NotEvaluatedRead { .. }
        | PairOutcome::Partly { .. } => swatch("notEvaluated"),
    }
}

fn verdict_swatch(v: Verdict) -> &'static Swatch {
    let key = match v {
        Verdict::Yes => "yes",
        Verdict::No => "no",
        Verdict::NotDecided | Verdict::CantTell => "notDecided",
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
    /// The Fixes tab.
    pub fixes: FixesView,
    /// The Policies tab, one row per report-only policy; empty without a rehearsal.
    pub policies: Vec<PolicyRow>,
    /// The Before / After tab.
    pub before_after: BeforeAfter,
    /// The People tab.
    pub people: People,
}

/// How many boards the page embeds at most (worst first); the page prints the cap.
pub const BOARD_CAP: usize = 400;

/// `1 one` or `n many`.
pub fn plural(n: usize, one: &str, many: &str) -> String {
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
    if let Some(reason) = &rd.reason {
        sentences.insert(0, format!("Can't tell: {reason}."));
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
                    // Report paging C2 delta D2: the cell says how many of the column's cases end
                    // each way (worst first), never every case: the class page lists those.
                    let mut counts: Vec<(u8, &str, usize)> = Vec::new();
                    let mut count = |rank: u8, label: &'static str| match counts
                        .iter_mut()
                        .find(|c| c.1 == label)
                    {
                        Some(c) => c.2 += 1,
                        None => counts.push((rank, label, 1)),
                    };
                    for case_id in &g.case_ids {
                        let Some(r) = at_rest.get(&(u.id.as_str(), case_id.as_str())) else {
                            count(u8::MAX, "no row");
                            continue;
                        };
                        let sw = outcome_swatch(&r.outcome, &r.can_be_met);
                        count(sw.rank, sw.label);
                        let better = match &worst {
                            None => true,
                            Some((w, _)) => sw.rank < w.rank,
                        };
                        if better {
                            worst = Some((sw, case_id.clone()));
                        }
                    }
                    counts.sort_by_key(|c| c.0);
                    let detail: Vec<String> =
                        counts.iter().map(|(_, l, n)| format!("{l}: {n}")).collect();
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
        TraceResult::NotEvaluated { condition, .. } => format!("undecided: {condition}"),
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
        TraceResult::NotEvaluated { condition, grant } => Some(PolicyResult::NotEvaluated {
            condition: condition.clone(),
            grant: grant.clone(),
        }),
        TraceResult::NotEvaluatedRead { because } => Some(PolicyResult::NotEvaluated {
            condition: format!("read {}", crate::report::missing_text(because)),
            grant: None,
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
            PairOutcome::Partly { .. } => crate::report::partly_text(o),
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
        fixes: fixes_view(report, rehearsal),
        policies: rehearsal.map(policy_rows).unwrap_or_default(),
        before_after: before_after(report, rehearsal),
        people: people_view(report, rehearsal),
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

// ---------------------------------------------------------------------------------------------
// The Fixes tab and the Policies tab. Every sentence, count, order and grouping here is the
// library's; the page prints them and the script never touches them.

/// One line of a fix item: one person, one app, one kind of device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FixPerson {
    pub user_id: String,
    pub user_name: String,
    pub app: String,
    pub device: String,
    pub sign_ins: usize,
    /// Sign-ins by standing, from the pattern (`groups[]`), never from the log result alone.
    pub blocked: usize,
    pub prompted: usize,
    pub cant_tell: usize,
    /// The pattern's standing: the one classifier's answer for this person here.
    pub standing: Standing,
    /// The line as the page prints it, after the name.
    pub text: String,
}

/// One item of the fix list: one fix (one cause row under one policy) with everyone it
/// unblocks, or one sign-in pattern that needs a look, or one intended block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FixItem {
    /// `fix-first`, `needs-a-look` or `intended`.
    pub kind: &'static str,
    /// The cause row id, or `unexplained` or `ambiguous`.
    pub cause_id: String,
    pub policy_id: String,
    pub policy_name: String,
    /// The heading: the fix to do, what to decide, or why nothing is needed.
    pub title: String,
    /// Why, in plain words.
    pub why: String,
    /// The badge text, for example `2 people locked out otherwise`.
    pub badge: String,
    /// Whether at least one sign-in in this item would be blocked. A fix-first item that is
    /// not one only removes a new sign-in prompt and is listed after the ones that unblock.
    pub unblocks: bool,
    /// Distinct people in this item.
    pub people_count: usize,
    pub sign_ins: usize,
    pub blocked: usize,
    pub prompted: usize,
    pub cant_tell: usize,
    /// The positions in `groups[]` this item was built from.
    pub group_indexes: Vec<usize>,
    /// Most blocked first.
    pub people: Vec<FixPerson>,
}

/// One row of "Who is affected": one person, once, with every item that concerns them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WhoRow {
    pub user_id: String,
    pub user_name: String,
    pub sign_ins: usize,
    pub blocked: usize,
    pub prompted: usize,
    pub cant_tell: usize,
    /// One-based item numbers in the fix list.
    pub items: Vec<usize>,
    /// The item numbers as the page prints them, for example `fix 1, needs a look 3`.
    pub items_text: String,
}

/// The Fixes tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FixesView {
    /// The verdict sentence, for example `2 people would lose access; do these 2 things first`.
    /// "Lose access" means blocked only.
    pub verdict: String,
    pub verdict_key: &'static str,
    pub symbol: &'static str,
    /// The prompt sentence, for example `1 person would get a new sign-in prompt (MFA or
    /// device check)`: the people who are only prompted, never blocked.
    pub prompt: String,
    /// The can't-tell sentence, for example `1 person: can't tell yet`: the people with a
    /// can't-tell pattern and no blocked one. Ready to enforce stays "no" while there is one.
    pub cant_tell: String,
    /// Distinct people with at least one blocked sign-in in a fix-first or needs-a-look item
    /// (N). An unexplained block counts, and so does a lock-out the replay finds behind a
    /// `reportOnlyInterrupted` (the requirement cannot be met).
    pub affected_people: usize,
    /// Distinct people in the fix-first and needs-a-look items who are only prompted (P).
    /// Nobody is in both N and P.
    pub prompted_people: usize,
    /// Distinct people in those items with a can't-tell pattern and no blocked one (C).
    pub cant_tell_people: usize,
    /// The fix-first items that unblock someone (M).
    pub fix_first_items: usize,
    /// The fix-first items that only remove a new sign-in prompt.
    pub prompt_only_items: usize,
    pub needs_a_look_items: usize,
    /// Caveats from the readiness counts (days of data, an incomplete read).
    pub notes: Vec<String>,
    /// The "could not be read" sentence.
    pub not_read: String,
    pub items: Vec<FixItem>,
    pub who: Vec<WhoRow>,
    /// The row for every enabled account that is in no item.
    pub everyone_else: String,
}

/// One row of the Policies tab: what turning this one policy on, alone, would hit. Never
/// summed with another row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRow {
    pub policy_id: String,
    pub policy_name: String,
    pub listed: bool,
    /// The sign-in patterns (the library's `groups` count for this policy).
    pub patterns: usize,
    pub blocked: usize,
    pub prompted: usize,
    pub cant_tell: usize,
    /// Distinct people.
    pub people: usize,
    /// Patterns by explanation.
    pub intended: usize,
    pub fix_first: usize,
    pub needs_a_look: usize,
    /// The row's first cell after the name, as printed: `3 sign-ins, 2 people`.
    pub hit_text: String,
}

fn people(n: usize) -> String {
    plural(n, "person", "people")
}

fn kind_rank(kind: &str) -> u8 {
    match kind {
        "fix-first" => 0,
        "needs-a-look" => 1,
        _ => 2,
    }
}

/// The standing counts in words: `2 would be blocked, 1 asked for MFA and 1 can't tell`.
fn standing_text(blocked: usize, prompted: usize, cant_tell: usize) -> String {
    let mut parts = Vec::new();
    if blocked > 0 {
        parts.push(format!("{blocked} would be blocked"));
    }
    if prompted > 0 {
        parts.push(format!("{prompted} would be asked for MFA"));
    }
    if cant_tell > 0 {
        parts.push(format!("{cant_tell} can't tell"));
    }
    match parts.len() {
        0 => "nothing would change".to_string(),
        1 => parts.remove(0),
        _ => {
            let last = parts.pop().unwrap_or_default();
            format!("{} and {last}", parts.join(", "))
        }
    }
}

fn distinct_people<'a>(groups: impl Iterator<Item = &'a Group>) -> usize {
    groups
        .map(|g| g.key.user_id.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

/// The fix list: `groups[]` grouped by (cause row id, policy id). Two cause rows with the same
/// fix wording but different ids stay two items. Every unexplained or ambiguous pattern is its
/// own "needs a look" item. Order: fix-first, then needs-a-look, then intended; within a kind,
/// the items that unblock someone before the ones that only remove a prompt, then most people
/// first; within an item, most blocked first.
pub fn fix_list(r: &RehearsalReport) -> Vec<FixItem> {
    // The grouping key: kind rank, cause id, policy id, and the position for the one-per-pattern
    // kinds (None for a cause row, so its patterns merge).
    let mut by_key: BTreeMap<(u8, String, String, Option<usize>), Vec<usize>> = BTreeMap::new();
    // Every pattern in `groups[]` counts: the classifier already left out the sign-ins that do
    // not (see `rehearsal::standing`).
    for (i, g) in r.groups.iter().enumerate() {
        let key = match &g.explanation {
            Explanation::Cause(c) => (
                kind_rank(g.explanation.word()),
                c.id.clone(),
                g.key.policy_id.clone(),
                None,
            ),
            Explanation::Unexplained => (1, "unexplained".into(), g.key.policy_id.clone(), Some(i)),
            Explanation::Ambiguous { .. } => {
                (1, "ambiguous".into(), g.key.policy_id.clone(), Some(i))
            }
        };
        by_key.entry(key).or_default().push(i);
    }
    let mut items: Vec<FixItem> = by_key
        .into_iter()
        .map(|((rank, cause_id, policy_id, _), idx)| {
            let groups: Vec<&Group> = idx.iter().map(|i| &r.groups[*i]).collect();
            let first = groups[0];
            let kind = match rank {
                0 => "fix-first",
                1 => "needs-a-look",
                _ => "intended",
            };
            let (title, why) = match &first.explanation {
                Explanation::Cause(c) => (c.fix.clone(), c.cause.clone()),
                Explanation::Unexplained => (
                    "Decide: this sign-in pattern has no known cause".to_string(),
                    "No cause row matches it, so the tool cannot say whether the block is \
                     intended or needs a fix. Look at it, then add a cause row."
                        .to_string(),
                ),
                Explanation::Ambiguous { matches } => (
                    "Decide: this sign-in pattern has more than one possible cause".to_string(),
                    format!(
                        "{} cause rows match it and the tool will not pick one: {}",
                        matches.len(),
                        matches
                            .iter()
                            .map(|m| format!("{} (fix: {})", m.cause, m.fix))
                            .collect::<Vec<_>>()
                            .join(" / ")
                    ),
                ),
            };
            let people_count = distinct_people(groups.iter().copied());
            let blocked: usize = groups.iter().map(|g| g.blocked).sum();
            let prompted: usize = groups.iter().map(|g| g.prompted).sum();
            let cant_tell: usize = groups.iter().map(|g| g.cant_tell).sum();
            let sign_ins: usize = groups.iter().map(|g| g.sign_ins).sum();
            let badge = match kind {
                "fix-first" if blocked > 0 => {
                    format!("{} locked out otherwise", people(people_count))
                }
                "fix-first" if cant_tell > 0 => {
                    format!("{}, can't tell yet", people(people_count))
                }
                "fix-first" => format!("{} asked for MFA otherwise", people(people_count)),
                "needs-a-look" => format!("{}, needs a look", people(people_count)),
                _ => format!("intended, {}", people(people_count)),
            };
            let mut people: Vec<FixPerson> = groups
                .iter()
                .map(|g| FixPerson {
                    user_id: g.key.user_id.clone(),
                    user_name: g.key.user_name.clone(),
                    app: g.key.app_name.clone(),
                    device: device_text(g),
                    sign_ins: g.sign_ins,
                    blocked: g.blocked,
                    prompted: g.prompted,
                    cant_tell: g.cant_tell,
                    standing: g.standing.clone(),
                    text: format!(
                        "{} on {}: {}, {}{}",
                        g.key.app_name,
                        device_text(g),
                        plural(g.sign_ins, "sign-in", "sign-ins"),
                        standing_text(g.blocked, g.prompted, g.cant_tell),
                        standing_note(g)
                    ),
                })
                .collect();
            people.sort_by(|a, b| {
                b.blocked
                    .cmp(&a.blocked)
                    .then(b.prompted.cmp(&a.prompted))
                    .then(a.user_name.cmp(&b.user_name))
                    .then(a.app.cmp(&b.app))
                    .then(a.device.cmp(&b.device))
            });
            FixItem {
                kind,
                cause_id,
                policy_id,
                policy_name: first.key.policy_name.clone(),
                title,
                why,
                badge,
                unblocks: blocked > 0,
                people_count,
                sign_ins,
                blocked,
                prompted,
                cant_tell,
                group_indexes: idx,
                people,
            }
        })
        .collect();
    items.sort_by(|a, b| {
        kind_rank(a.kind)
            .cmp(&kind_rank(b.kind))
            .then(b.unblocks.cmp(&a.unblocks))
            .then(b.people_count.cmp(&a.people_count))
            .then(b.blocked.cmp(&a.blocked))
            .then(a.cause_id.cmp(&b.cause_id))
            .then(a.policy_id.cmp(&b.policy_id))
            .then(a.group_indexes.cmp(&b.group_indexes))
    });
    items
}

/// The people in the fix-first and needs-a-look items, split: the ones with at least one
/// would-block sign-in (N, "would lose access") and the ones who are only prompted (P). A
/// person blocked in one item and prompted in another is in N only.
pub fn blocked_and_prompted_people(items: &[FixItem]) -> (usize, usize, usize) {
    let mut blocked = std::collections::BTreeSet::new();
    let mut cant_tell = std::collections::BTreeSet::new();
    let mut seen = std::collections::BTreeSet::new();
    for p in items
        .iter()
        .filter(|it| it.kind != "intended")
        .flat_map(|it| it.people.iter())
    {
        seen.insert(p.user_id.as_str());
        match p.standing {
            Standing::Blocked => {
                blocked.insert(p.user_id.as_str());
            }
            Standing::CantTell { .. } => {
                cant_tell.insert(p.user_id.as_str());
            }
            Standing::Prompted => {}
        }
    }
    let c = cant_tell.difference(&blocked).count();
    (blocked.len(), seen.len() - blocked.len() - c, c)
}

/// The note after a pattern's counts when the standing is not the log's word: a lock-out the
/// replay found behind an interruption, or a can't-tell with its reason.
fn standing_note(g: &Group) -> String {
    match &g.standing {
        Standing::Blocked if g.would_block == 0 => {
            " (the log says asked for more; the replay says the requirement cannot be met, so \
             this is a lock-out)"
                .to_string()
        }
        Standing::CantTell { reason } => format!(" ({reason})"),
        _ => String::new(),
    }
}

/// The verdict sentence: N counts DISTINCT people with a would-block sign-in across the
/// fix-first and needs-a-look items (a person in two items counts once; a prompt-only person
/// is not in N); M is the number of fix-first items that unblock someone. Blocked only: a new
/// MFA or device prompt is not losing access, so it goes in the prompt sentence instead.
pub fn verdict_sentence(items: &[FixItem]) -> String {
    let (n, _, c) = blocked_and_prompted_people(items);
    let m = items
        .iter()
        .filter(|it| it.kind == "fix-first" && it.unblocks)
        .count();
    let k = items
        .iter()
        .filter(|it| it.kind == "needs-a-look" && it.unblocks)
        .count();
    match (n, m, k) {
        (0, _, _) if c > 0 => format!(
            "Nobody is known to lose access yet; {} can't tell",
            people(c)
        ),
        (0, _, _) => "Nobody would lose access; nothing to do first".to_string(),
        (n, 0, k) => format!(
            "{} would lose access; look at {} first",
            people(n),
            match k {
                1 => "this 1 thing".to_string(),
                k => format!("these {k} things"),
            }
        ),
        (n, m, _) => format!(
            "{} would lose access; do {} first",
            people(n),
            match m {
                1 => "this 1 thing".to_string(),
                m => format!("these {m} things"),
            }
        ),
    }
}

/// The prompt sentence: P counts DISTINCT people in the fix-first and needs-a-look items who
/// would only be asked for MFA or a device check, never blocked.
pub fn prompt_sentence(items: &[FixItem]) -> String {
    let (_, p, _) = blocked_and_prompted_people(items);
    match p {
        0 => "Nobody would get a new sign-in prompt (MFA or device check)".to_string(),
        p => format!(
            "{} would get a new sign-in prompt (MFA or device check)",
            people(p)
        ),
    }
}

/// The can't-tell sentence: C counts DISTINCT people in the fix-first and needs-a-look items
/// with a can't-tell pattern and no blocked one. Printed every time, so a zero is visible.
pub fn cant_tell_sentence(items: &[FixItem]) -> String {
    let (_, _, c) = blocked_and_prompted_people(items);
    match c {
        0 => "Nobody is left as can't tell".to_string(),
        c => format!(
            "{}: can't tell yet (the log and the replay disagree, or the replay could not \
             decide); not ready to enforce until this is looked at",
            people(c)
        ),
    }
}

/// The "could not be read" sentence, from `notRead[]`.
pub fn not_read_sentence(not_read: &[crate::rehearsal::NotRead]) -> String {
    if not_read.is_empty() {
        return "Every sign-in field the rehearsal uses could be read.".to_string();
    }
    let names: Vec<String> = not_read.iter().map(|n| words(&n.column)).collect();
    format!(
        "{} could not be read ({}); a policy condition that needs one of them is shown as not \
         evaluated rather than guessed.",
        plural(not_read.len(), "sign-in field", "sign-in fields"),
        names.join(", ")
    )
}

/// The Fixes tab, from the rehearsal (the fix list, the verdict, who is affected) and the
/// coverage report (the enabled accounts that are in no item).
pub fn fixes_view(report: &CoverageReport, rehearsal: Option<&RehearsalReport>) -> FixesView {
    let Some(r) = rehearsal else {
        return FixesView {
            verdict: "No sign-in rehearsal in this report".into(),
            verdict_key: "notDecided",
            symbol: "?",
            prompt: String::new(),
            cant_tell: String::new(),
            affected_people: 0,
            prompted_people: 0,
            cant_tell_people: 0,
            fix_first_items: 0,
            prompt_only_items: 0,
            needs_a_look_items: 0,
            notes: vec![
                "This report was built without sign-ins, so there is no fix list. The Details \
                 tab still applies."
                    .into(),
            ],
            not_read: String::new(),
            items: Vec::new(),
            who: Vec::new(),
            everyone_else: String::new(),
        };
    };
    let items = fix_list(r);
    let sw = verdict_swatch(r.readiness.verdict);
    let mut notes = Vec::new();
    if r.readiness.days_of_data < r.readiness.minimum_days {
        notes.push(format!(
            "Only {} of sign-ins were read; {} needed before this is firm.",
            plural(r.readiness.days_of_data as usize, "day", "days"),
            plural(r.readiness.minimum_days as usize, "day is", "days are")
        ));
    }
    if r.readiness.verdict == Verdict::NotDecided {
        notes.push(
            "The sign-ins could not all be read, so people may be missing from this list.".into(),
        );
    }
    match items.iter().filter(|it| it.kind == "intended").count() {
        0 => {}
        1 => notes.push("1 item is the block you intended and needs nothing.".into()),
        n => notes.push(format!(
            "{n} items are the blocks you intended and need nothing."
        )),
    }
    // Who is affected: each person once, with every item that concerns them.
    let mut who_map: BTreeMap<&str, WhoRow> = BTreeMap::new();
    for (n, it) in items.iter().enumerate() {
        for p in &it.people {
            let row = who_map.entry(p.user_id.as_str()).or_insert_with(|| WhoRow {
                user_id: p.user_id.clone(),
                user_name: p.user_name.clone(),
                sign_ins: 0,
                blocked: 0,
                prompted: 0,
                cant_tell: 0,
                items: Vec::new(),
                items_text: String::new(),
            });
            row.sign_ins += p.sign_ins;
            row.blocked += p.blocked;
            row.prompted += p.prompted;
            row.cant_tell += p.cant_tell;
            if !row.items.contains(&(n + 1)) {
                row.items.push(n + 1);
            }
        }
    }
    let mut who: Vec<WhoRow> = who_map.into_values().collect();
    for row in &mut who {
        row.items_text = row
            .items
            .iter()
            .map(|n| {
                let it = &items[n - 1];
                match it.kind {
                    "fix-first" => format!("fix {n}"),
                    "needs-a-look" => format!("needs a look {n}"),
                    _ => format!("intended {n}"),
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
    }
    who.sort_by(|a, b| {
        b.blocked
            .cmp(&a.blocked)
            .then(b.prompted.cmp(&a.prompted))
            .then(a.user_name.cmp(&b.user_name))
    });
    let others = report
        .users
        .iter()
        .filter(|u| u.account_enabled && !who.iter().any(|w| w.user_id == u.id))
        .count();
    let everyone_else = match others {
        0 => "Every enabled account is listed above.".to_string(),
        n => format!(
            "Everyone else ({}): no sign-in of theirs would be blocked or asked for MFA by a \
             report-only policy, or they had no sign-ins in the window. The report does not say \
             which, so they are not \"fine\"; they are unknown.",
            plural(n, "enabled account", "enabled accounts")
        ),
    };
    let (affected_people, prompted_people, cant_tell_people) = blocked_and_prompted_people(&items);
    FixesView {
        // The one verdict object: a can't-tell readiness is never shown as "nobody would lose access".
        verdict: match &r.readiness.reason {
            Some(reason) if r.readiness.verdict == Verdict::CantTell => {
                format!("Can't tell: {reason}")
            }
            _ => verdict_sentence(&items),
        },
        verdict_key: sw.key,
        symbol: sw.symbol,
        prompt: prompt_sentence(&items),
        cant_tell: cant_tell_sentence(&items),
        affected_people,
        prompted_people,
        cant_tell_people,
        fix_first_items: items
            .iter()
            .filter(|it| it.kind == "fix-first" && it.unblocks)
            .count(),
        prompt_only_items: items
            .iter()
            .filter(|it| it.kind == "fix-first" && !it.unblocks)
            .count(),
        needs_a_look_items: items.iter().filter(|it| it.kind == "needs-a-look").count(),
        notes,
        not_read: not_read_sentence(&r.not_read),
        items,
        who,
        everyone_else,
    }
}

/// The Policies tab rows: one per report-only policy, from the library's single-policy line
/// (`policies[]`) and that policy's own patterns. Nothing here adds rows together.
pub fn policy_rows(r: &RehearsalReport) -> Vec<PolicyRow> {
    r.policies
        .iter()
        .map(|p| {
            let mine: Vec<&Group> = r
                .groups
                .iter()
                .filter(|g| g.key.policy_id == p.id)
                .collect();
            let count = |word: &str| mine.iter().filter(|g| g.explanation.word() == word).count();
            let people_n = distinct_people(mine.iter().copied());
            PolicyRow {
                policy_id: p.id.clone(),
                policy_name: p.name.clone(),
                listed: p.listed,
                patterns: p.groups,
                blocked: p.blocked,
                prompted: p.prompted,
                cant_tell: p.cant_tell,
                people: people_n,
                intended: count("intended"),
                fix_first: count("fix-first"),
                needs_a_look: count("unexplained") + count("ambiguous"),
                hit_text: if p.blocked + p.prompted + p.cant_tell == 0 {
                    "nothing: no sign-in in the window would change".to_string()
                } else {
                    format!(
                        "{}, {}",
                        standing_text(p.blocked, p.prompted, p.cant_tell),
                        people(people_n)
                    )
                },
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The Before / After tab and the People tab. Both read the rehearsal's observed paths
// (`paths[]`): one row per distinct person, operating system, app and client, with today's
// ending and the with-report-only ending. The library writes every sentence, state and order;
// the page's script only shows, hides and selects the rows and tiles written here.

/// One ending of a path as the page shows it: the colour key, the symbol, the sentence, and the
/// People tile state (`green`, `yellow`, `red` or `grey`). A mixed path (its sign-ins end
/// differently) takes the worst part's colour and says "mixed" with every part's count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathEnding {
    pub key: &'static str,
    pub symbol: &'static str,
    pub state: &'static str,
    pub mixed: bool,
    pub text: String,
}

/// One row of the Before / After table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathRow {
    pub user_id: String,
    pub user_name: String,
    pub app_name: String,
    pub device_text: String,
    pub sign_ins: usize,
    pub today: PathEnding,
    pub with_on: PathEnding,
    pub changed: bool,
    /// The fix from the Details tables' matching pattern; "needs a look"; or empty.
    pub fix: String,
}

/// The Before / After tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BeforeAfter {
    pub summary: String,
    /// Changed rows first, then the rows that do not change; within each, by person, app, device.
    pub rows: Vec<PathRow>,
    pub changed_rows: usize,
    pub changed_people: usize,
    pub lock_outs: usize,
    pub no_change_rows: usize,
    pub no_change_people: usize,
    pub no_change_text: String,
    /// Every person with a row, for the filter: (id, name).
    pub people: Vec<(String, String)>,
    pub not_seen_text: String,
}

/// One tile of a person's view: one observed device and app path, today and with report-only on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonTile {
    pub title: String,
    pub sign_ins: usize,
    pub today: PathEnding,
    pub with_on: PathEnding,
    pub fix: String,
}

/// One person in the People tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersonView {
    pub user_id: String,
    pub user_name: String,
    pub tiles: Vec<PersonTile>,
    /// The sentence shown instead of tiles when the person has no sign-ins in the window.
    pub none_text: String,
}

/// The People tab: every enabled account and everyone with a sign-in, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct People {
    pub persons: Vec<PersonView>,
}

/// The state and colour of one ending part: green signs in fine (nothing asked), yellow MFA or
/// a device prompt, red blocked or cannot be met, grey can't tell. Unknown is never green.
fn part_state(p: &crate::paths::EndingPart) -> (&'static str, &'static Swatch, String) {
    let pair = PairOutcome::from(p.outcome.clone());
    let e = ending(&pair, &p.can_be_met);
    // The replay's own colour and words for this ending.
    let replay_state = if matches!(p.can_be_met, Some(CanBeMet::No { .. })) {
        "red"
    } else if matches!(p.can_be_met, Some(CanBeMet::Unknown { .. })) {
        "grey"
    } else {
        match p.outcome {
            Outcome::Blocked => "red",
            Outcome::NothingRequired => "green",
            Outcome::MfaOnly | Outcome::DeviceOnly | Outcome::MfaPlusDevice => "yellow",
            Outcome::NotEvaluated { .. } | Outcome::Partly { .. } => "grey",
        }
    };
    let replay_text = match (&p.outcome, &p.can_be_met) {
        (_, Some(CanBeMet::No { .. })) => format!("blocked in effect: {}", e.text),
        (_, Some(CanBeMet::Unknown { path })) => format!(
            "can't tell: {}, but whether this sign-in can meet it depends on {path}, which \
             the tool could not decide",
            e.text
        ),
        (Outcome::Blocked, _) => "blocked".to_string(),
        (Outcome::NothingRequired, _) => "signs in with nothing asked".to_string(),
        (Outcome::MfaOnly, _) => "asked for MFA, then signs in".to_string(),
        (Outcome::DeviceOnly, _) => "needs the device check, then signs in".to_string(),
        (Outcome::MfaPlusDevice, _) => "asked for MFA and the device check, then signs in".into(),
        (
            Outcome::NotEvaluated {
                policy_id,
                condition,
            },
            _,
        ) => {
            format!("can't tell: depends on policy {policy_id}, {condition}, which the tool could not decide")
        }
        (Outcome::Partly { .. }, _) => format!("can't tell: {}", p.outcome),
    };
    let replay_swatch = if replay_state == "grey" {
        swatch("notEvaluated")
    } else {
        swatch(e.key)
    };
    // The classifier's standing, when it has one, decides the colour, the swatch and the first
    // word; the replay alone decides only where the classifier counts nothing (today's ending,
    // or a with-on ending that passes). Where the standing and the replay's own colour differ,
    // the sentence says what each source said.
    match &p.standing {
        Some(Standing::CantTell { reason }) => (
            "grey",
            swatch("notEvaluated"),
            format!("can't tell: {reason}"),
        ),
        Some(Standing::Blocked) if replay_state == "red" => ("red", replay_swatch, replay_text),
        Some(Standing::Blocked) => (
            "red",
            swatch("blocked"),
            format!(
                "blocked: the sign-in log says this sign-in would be blocked (the replay alone \
                 says {replay_text})"
            ),
        ),
        Some(Standing::Prompted) if replay_state == "yellow" => {
            ("yellow", replay_swatch, replay_text)
        }
        Some(Standing::Prompted) => (
            "yellow",
            swatch("mfaOnly"),
            format!(
                "asked for more, then signs in: the sign-in log says so (the replay alone says \
                 {replay_text})"
            ),
        ),
        None => (replay_state, replay_swatch, replay_text),
    }
}

fn state_rank(s: &str) -> u8 {
    match s {
        "red" => 0,
        "grey" => 1,
        "yellow" => 2,
        _ => 3,
    }
}

/// The page's ending for a path's parts: one part gives its sentence; several give "mixed" with
/// the count and the deciding words of each, coloured by the worst part.
pub fn path_ending(parts: &[crate::paths::EndingPart]) -> PathEnding {
    let states: Vec<(&'static str, &'static Swatch, String)> =
        parts.iter().map(part_state).collect();
    let worst = states
        .iter()
        .min_by_key(|(s, _, _)| state_rank(s))
        .expect("a path has at least one sign-in");
    if parts.len() == 1 {
        return PathEnding {
            key: worst.1.key,
            symbol: worst.1.symbol,
            state: worst.0,
            mixed: false,
            text: worst.2.clone(),
        };
    }
    // Worst first, so the sentence leads with what matters.
    let mut order: Vec<usize> = (0..parts.len()).collect();
    order.sort_by_key(|&i| state_rank(states[i].0));
    let text = order
        .iter()
        .map(|&i| (&parts[i], &states[i]))
        .map(|(p, (_, _, t))| {
            format!(
                "{} for {} {}",
                t,
                plural(p.sign_ins, "sign-in", "sign-ins"),
                p.when
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    PathEnding {
        key: worst.1.key,
        symbol: worst.1.symbol,
        state: worst.0,
        mixed: true,
        text: format!("mixed: {text}"),
    }
}

fn path_device_text(k: &crate::paths::PathKey) -> String {
    format!(
        "{}, {}",
        k.operating_system.as_deref().unwrap_or("unknown device"),
        k.client_app_used.as_deref().unwrap_or("unknown client")
    )
}

/// The fix for a path from the Details tables' patterns (`groups[]`) with the same person,
/// app, client and operating system: the cause row's fix; "needs a look" for an unexplained or
/// ambiguous pattern; empty when no pattern would block or challenge the path.
fn path_fix(k: &crate::paths::PathKey, r: &RehearsalReport) -> String {
    let mine: Vec<&Group> = r
        .groups
        .iter()
        .filter(|g| {
            g.key.user_id == k.user_id
                && g.key.app_id == k.app_id
                && g.key.client_app_used == k.client_app_used
                && g.key.device.operating_system == k.operating_system
        })
        .collect();
    let mut fixes: Vec<String> = Vec::new();
    for g in mine {
        let f = match &g.explanation {
            Explanation::Cause(c) => c.fix.clone(),
            _ => "Needs a look: the tool cannot explain this pattern.".to_string(),
        };
        if !fixes.contains(&f) {
            fixes.push(f);
        }
    }
    fixes.join(" ")
}

/// The Before / After tab from the rehearsal's observed paths.
pub fn before_after(report: &CoverageReport, rehearsal: Option<&RehearsalReport>) -> BeforeAfter {
    let Some(r) = rehearsal else {
        return BeforeAfter {
            summary: "This report was built without sign-ins, so there are no observed paths."
                .into(),
            rows: Vec::new(),
            changed_rows: 0,
            changed_people: 0,
            lock_outs: 0,
            no_change_rows: 0,
            no_change_people: 0,
            no_change_text: String::new(),
            people: Vec::new(),
            not_seen_text: String::new(),
        };
    };
    let mut rows: Vec<PathRow> = r
        .paths
        .iter()
        .map(|p| PathRow {
            user_id: p.key.user_id.clone(),
            user_name: p.key.user_name.clone(),
            app_name: p.key.app_name.clone(),
            device_text: path_device_text(&p.key),
            sign_ins: p.sign_ins,
            today: path_ending(&p.today),
            with_on: path_ending(&p.with_on),
            changed: p.changed(),
            fix: path_fix(&p.key, r),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.changed
            .cmp(&a.changed)
            .then(a.user_name.cmp(&b.user_name))
            .then(a.app_name.cmp(&b.app_name))
            .then(a.device_text.cmp(&b.device_text))
    });
    let distinct = |rows: &[&PathRow]| -> usize {
        rows.iter()
            .map(|r| r.user_id.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    };
    let changed: Vec<&PathRow> = rows.iter().filter(|r| r.changed).collect();
    let same: Vec<&PathRow> = rows.iter().filter(|r| !r.changed).collect();
    let changed_people = distinct(&changed);
    let no_change_people = distinct(&same);
    let lock_outs = changed
        .iter()
        .filter(|r| r.with_on.state == "red" && r.today.state != "red")
        .count();
    let summary = if rows.is_empty() {
        "No sign-in in the window carried a policy evaluation, so there are no paths to compare."
            .to_string()
    } else if changed.is_empty() {
        format!(
            "Turning the report-only policies on changes nothing for the {} people seen in the \
             window ({}).",
            no_change_people,
            plural(rows.len(), "sign-in path", "sign-in paths")
        )
    } else {
        format!(
            "Turning the report-only policies on changes {} for {}; {} a lock-out.",
            plural(changed.len(), "sign-in path", "sign-in paths"),
            people(changed_people),
            match lock_outs {
                1 => "1 of them becomes".to_string(),
                n => format!("{n} of them become"),
            }
        )
    };
    let no_change_text = match same.len() {
        0 => "Every observed path changes.".to_string(),
        n => format!(
            "{} do not change: {} see no change.",
            plural(n, "path", "paths"),
            people(no_change_people)
        ),
    };
    let mut people_list: Vec<(String, String)> = rows
        .iter()
        .map(|r| (r.user_id.clone(), r.user_name.clone()))
        .collect();
    people_list.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    people_list.dedup();
    let seen: BTreeSet<&str> = rows.iter().map(|r| r.user_id.as_str()).collect();
    let not_seen = report
        .users
        .iter()
        .filter(|u| u.account_enabled && !seen.contains(u.id.as_str()))
        .count();
    let not_seen_text = match not_seen {
        0 => "Every enabled account signed in during the window.".to_string(),
        n => format!(
            "{} had no sign-ins in the window and are not in this table; nothing can be said \
             about them.",
            plural(n, "enabled account", "enabled accounts")
        ),
    };
    BeforeAfter {
        summary,
        changed_rows: changed.len(),
        changed_people,
        lock_outs,
        no_change_rows: same.len(),
        no_change_people,
        no_change_text,
        people: people_list,
        not_seen_text,
        rows,
    }
}

/// The People tab: one view per person, with one tile per observed device-and-app path.
/// Every enabled account is listed; one with no sign-ins says so and shows no tile (never green).
pub fn people_view(report: &CoverageReport, rehearsal: Option<&RehearsalReport>) -> People {
    let mut persons: BTreeMap<String, PersonView> = BTreeMap::new();
    for u in report.users.iter().filter(|u| u.account_enabled) {
        persons.insert(
            u.id.clone(),
            PersonView {
                user_id: u.id.clone(),
                user_name: u.user_principal_name.clone(),
                tiles: Vec::new(),
                none_text: String::new(),
            },
        );
    }
    if let Some(r) = rehearsal {
        for p in &r.paths {
            let v = persons
                .entry(p.key.user_id.clone())
                .or_insert_with(|| PersonView {
                    user_id: p.key.user_id.clone(),
                    user_name: p.key.user_name.clone(),
                    tiles: Vec::new(),
                    none_text: String::new(),
                });
            v.tiles.push(PersonTile {
                title: format!("{}: {}", path_device_text(&p.key), p.key.app_name),
                sign_ins: p.sign_ins,
                today: path_ending(&p.today),
                with_on: path_ending(&p.with_on),
                fix: path_fix(&p.key, r),
            });
        }
    }
    let mut list: Vec<PersonView> = persons.into_values().collect();
    for v in &mut list {
        v.tiles.sort_by(|a, b| {
            state_rank(a.with_on.state)
                .cmp(&state_rank(b.with_on.state))
                .then(a.title.cmp(&b.title))
        });
        if v.tiles.is_empty() {
            v.none_text = if rehearsal.is_some() {
                "No sign-ins in the window: nothing can be said about how this person signs in."
                    .to_string()
            } else {
                "This report was built without sign-ins.".to_string()
            };
        }
    }
    list.sort_by(|a, b| {
        a.user_name
            .cmp(&b.user_name)
            .then(a.user_id.cmp(&b.user_id))
    });
    People { persons: list }
}
