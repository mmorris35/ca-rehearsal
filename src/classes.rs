//! Account classes (report paging design v4, C1): accounts whose outcome rows are the same in
//! every case are stored once, with their member list. Nothing is lost: expanding a class gives
//! back each member's rows and traces exactly as [`crate::coverage::coverage`] computed them.
//!
//! The signature is taken from the output, not from the inputs, so it can't miss an input: per
//! row, the case, at rest or activated, the outcome, whether it can be met, the listed exception
//! and the trace. A trace states the account's own identity in two places only: `Via::User` (the
//! policy includes the account by id) and the users condition's caseValue (the account's id when
//! the users condition fails). Those two fields are swapped for [`THIS_ACCOUNT`] as typed values,
//! never by a text replace over the serialised trace, so a policy's own lists (an exclude list
//! naming the account) are never touched: an account excluded by name keeps its own class.

use crate::coverage::{trace_key, CoverageReport, OutcomeRow, PairOutcome, Trace, TraceResult};
use crate::signin::{CanBeMet, NotApplying, Via};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The account id a class's traces carry in place of each member's own id. It has braces, so it
/// can't be a directory object id (a GUID); [`account_classes`] refuses a report where one is.
pub const THIS_ACCOUNT: &str = "{this account}";

/// The users condition's member path, whose caseValue is the account's id.
const USERS_CONDITION: &str = "conditions.users";

/// One row of a class: an [`OutcomeRow`] without the account, its trace keyed after
/// normalisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassRow {
    pub case_id: String,
    pub activated: bool,
    pub outcome: PairOutcome,
    pub can_be_met: Option<CanBeMet>,
    pub listed_exception: bool,
    pub trace: String,
}

/// Accounts with identical rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountClass {
    /// c001, c002, ... in the order of each class's first member in the report.
    pub id: String,
    /// Account ids, in report order.
    pub members: Vec<String>,
    /// Whether the members' accounts are enabled: a class never mixes enabled and disabled
    /// accounts (bins and the heatmap count enabled accounts only).
    pub enabled: bool,
    pub rows: Vec<ClassRow>,
}

/// The report's outcome rows as classes, with the normalised traces they name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassedOutcomes {
    pub classes: Vec<AccountClass>,
    pub traces: BTreeMap<String, Trace>,
}

/// Why the classes could not be built, or expanded, without losing a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassesError {
    /// A report holds an account whose id is [`THIS_ACCOUNT`].
    TokenCollision,
    /// A row names a trace the report (or the classes) doesn't hold: refused, never skipped, so
    /// no row is lost without anyone noticing (review note on #17).
    MissingTrace {
        account: String,
        case_id: String,
        trace: String,
    },
}

impl std::fmt::Display for ClassesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClassesError::TokenCollision => write!(
                f,
                "an account id equals the class token {THIS_ACCOUNT:?}: refused, classes would lose it"
            ),
            ClassesError::MissingTrace {
                account,
                case_id,
                trace,
            } => write!(
                f,
                "account {account}, case {case_id}: its row names trace {trace}, which is not in the \
                 report; refused rather than drop the row"
            ),
        }
    }
}

impl std::error::Error for ClassesError {}

/// The trace with `from` swapped for `to` in the two identity fields, and nowhere else.
pub fn swap_identity(trace: &Trace, from: &str, to: &str) -> Trace {
    let mut t = trace.clone();
    for e in &mut t.policies {
        match &mut e.result {
            TraceResult::Applies {
                via: Via::User { id },
                ..
            } if id == from => *id = to.to_string(),
            TraceResult::DoesNotApply(NotApplying::Condition {
                condition,
                case_value,
                ..
            }) if condition == USERS_CONDITION && case_value == &Value::String(from.into()) => {
                *case_value = Value::String(to.into())
            }
            _ => {}
        }
    }
    t
}

/// The report's rows grouped into classes of accounts with identical (normalised) rows.
pub fn account_classes(report: &CoverageReport) -> Result<ClassedOutcomes, ClassesError> {
    if report.users.iter().any(|u| u.id == THIS_ACCOUNT) {
        return Err(ClassesError::TokenCollision);
    }
    // Each account's rows, in report order, with normalised traces.
    let mut order: Vec<&str> = Vec::new();
    let mut by_account: BTreeMap<&str, Vec<ClassRow>> = BTreeMap::new();
    let mut traces: BTreeMap<String, Trace> = BTreeMap::new();
    for r in &report.outcomes {
        let Some(trace) = report.traces.get(&r.trace) else {
            return Err(ClassesError::MissingTrace {
                account: r.user_id.clone(),
                case_id: r.case_id.clone(),
                trace: r.trace.clone(),
            });
        };
        let normal = swap_identity(trace, &r.user_id, THIS_ACCOUNT);
        let key = trace_key(&normal);
        traces.entry(key.clone()).or_insert(normal);
        let rows = by_account.entry(r.user_id.as_str()).or_insert_with(|| {
            order.push(r.user_id.as_str());
            Vec::new()
        });
        rows.push(ClassRow {
            case_id: r.case_id.clone(),
            activated: r.activated,
            outcome: r.outcome.clone(),
            can_be_met: r.can_be_met.clone(),
            listed_exception: r.listed_exception,
            trace: key,
        });
    }
    let enabled: BTreeMap<&str, bool> = report
        .users
        .iter()
        .map(|u| (u.id.as_str(), u.account_enabled))
        .collect();
    let mut classes: Vec<AccountClass> = Vec::new();
    for account in order {
        let rows = by_account.remove(account).unwrap_or_default();
        let on = enabled.get(account).copied().unwrap_or(false);
        match classes
            .iter_mut()
            .find(|c| c.enabled == on && c.rows == rows)
        {
            Some(c) => c.members.push(account.to_string()),
            None => classes.push(AccountClass {
                id: String::new(),
                members: vec![account.to_string()],
                enabled: on,
                rows,
            }),
        }
    }
    for (n, c) in classes.iter_mut().enumerate() {
        c.id = format!("c{:03}", n + 1);
    }
    Ok(ClassedOutcomes { classes, traces })
}

/// Every member's rows and traces back, keyed as [`crate::coverage::coverage`] keys them.
pub fn expand(
    c: &ClassedOutcomes,
) -> Result<(Vec<OutcomeRow>, BTreeMap<String, Trace>), ClassesError> {
    let mut rows = Vec::new();
    let mut traces = BTreeMap::new();
    for class in &c.classes {
        for member in &class.members {
            for r in &class.rows {
                let Some(normal) = c.traces.get(&r.trace) else {
                    return Err(ClassesError::MissingTrace {
                        account: member.clone(),
                        case_id: r.case_id.clone(),
                        trace: r.trace.clone(),
                    });
                };
                let trace = swap_identity(normal, THIS_ACCOUNT, member);
                let key = trace_key(&trace);
                traces.entry(key.clone()).or_insert(trace);
                rows.push(OutcomeRow {
                    user_id: member.clone(),
                    case_id: r.case_id.clone(),
                    activated: r.activated,
                    outcome: r.outcome.clone(),
                    can_be_met: r.can_be_met.clone(),
                    listed_exception: r.listed_exception,
                    trace: key,
                });
            }
        }
    }
    Ok((rows, traces))
}

/// The report with one account per class (report paging design v4, C3): the class's first member,
/// named "<name> and N more" when the class has more than one, its rows the class rows and its
/// traces the normalised ones. The heatmap and the Pachinko boards are drawn from it, so their markup
/// grows with classes and distinct traces, never with accounts. Counts (bins, header) stay the
/// full report's.
pub fn representative(report: &CoverageReport, c: &ClassedOutcomes) -> CoverageReport {
    let mut rep = report.clone();
    let by_id: BTreeMap<&str, usize> = report
        .users
        .iter()
        .enumerate()
        .map(|(i, u)| (u.id.as_str(), i))
        .collect();
    let mut users = Vec::new();
    let mut matrix = Vec::new();
    let mut outcomes = Vec::new();
    for class in &c.classes {
        let Some(&i) = class.members.first().and_then(|m| by_id.get(m.as_str())) else {
            continue;
        };
        let mut u = report.users[i].clone();
        let more = class.members.len() - 1;
        if more > 0 {
            u.display_name = format!("{} and {more} more", u.display_name);
            u.user_principal_name = format!(
                "{} accounts with the same rows ({})",
                class.members.len(),
                class.id
            );
        }
        users.push(u);
        if let Some(m) = report.matrix.iter().find(|m| m.user_id == class.members[0]) {
            matrix.push(m.clone());
        }
        for r in &class.rows {
            outcomes.push(OutcomeRow {
                user_id: class.members[0].clone(),
                case_id: r.case_id.clone(),
                activated: r.activated,
                outcome: r.outcome.clone(),
                can_be_met: r.can_be_met.clone(),
                listed_exception: r.listed_exception,
                trace: r.trace.clone(),
            });
        }
    }
    rep.users = users;
    rep.matrix = matrix;
    rep.outcomes = outcomes;
    rep.traces = c.traces.clone();
    rep
}
