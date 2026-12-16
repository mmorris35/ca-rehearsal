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
    pub rows: Vec<ClassRow>,
}

/// The report's outcome rows as classes, with the normalised traces they name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassedOutcomes {
    pub classes: Vec<AccountClass>,
    pub traces: BTreeMap<String, Trace>,
}

/// A report holds an account whose id is [`THIS_ACCOUNT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenCollision;

impl std::fmt::Display for TokenCollision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "an account id equals the class token {THIS_ACCOUNT:?}: refused, classes would lose it"
        )
    }
}

impl std::error::Error for TokenCollision {}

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
pub fn account_classes(report: &CoverageReport) -> Result<ClassedOutcomes, TokenCollision> {
    if report.users.iter().any(|u| u.id == THIS_ACCOUNT) {
        return Err(TokenCollision);
    }
    // Each account's rows, in report order, with normalised traces.
    let mut order: Vec<&str> = Vec::new();
    let mut by_account: BTreeMap<&str, Vec<ClassRow>> = BTreeMap::new();
    let mut traces: BTreeMap<String, Trace> = BTreeMap::new();
    for r in &report.outcomes {
        let Some(trace) = report.traces.get(&r.trace) else {
            continue;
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
    let mut classes: Vec<AccountClass> = Vec::new();
    for account in order {
        let rows = by_account.remove(account).unwrap_or_default();
        match classes.iter_mut().find(|c| c.rows == rows) {
            Some(c) => c.members.push(account.to_string()),
            None => classes.push(AccountClass {
                id: String::new(),
                members: vec![account.to_string()],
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
pub fn expand(c: &ClassedOutcomes) -> (Vec<OutcomeRow>, BTreeMap<String, Trace>) {
    let mut rows = Vec::new();
    let mut traces = BTreeMap::new();
    for class in &c.classes {
        for member in &class.members {
            for r in &class.rows {
                let Some(normal) = c.traces.get(&r.trace) else {
                    continue;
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
    (rows, traces)
}
