//! The cause table of the rehearsal view, read from `data/causes.toml` (or from text in the same
//! form that the caller passes). Each row is a predicate over the group key, a cause, a fix and
//! an outcome kind. The table is data: adding a cause is adding a row.
//!
//! The reader accepts the small part of TOML the file uses: comments, `[[cause]]` tables, and
//! `key = "text"` or `key = ["text", ...]` on one line, where `key` is `id`, `outcome`, `cause`,
//! `fix` or `when.<field>`. Anything else is an error that names the line, so a file is never
//! half read.

use crate::cases::{parse_value, strip_comment};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// The default cause file, compiled in.
pub const DEFAULT_CAUSES: &str = include_str!("../data/causes.toml");

/// The fields a `when.*` predicate may name. The same list drives [`crate::rehearsal::GroupKey::field`].
pub const PREDICATE_FIELDS: &[&str] = &[
    "policy",
    "clientAppUsed",
    "interactive",
    "deviceCompliant",
    "deviceManaged",
    "trustType",
    "operatingSystem",
    "compliantNetwork",
    "signInRisk",
    "userRisk",
    "namedLocation",
];

/// What a matching group means for "ready to enforce".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutcomeKind {
    /// The block is the goal.
    Intended,
    /// A real user or workload stays blocked until the fix is done.
    FixFirst,
}

/// One `when.<field>` line: the field and the values it accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Predicate {
    pub field: String,
    pub values: Vec<String>,
}

/// One row of the cause table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cause {
    pub id: String,
    pub outcome: OutcomeKind,
    pub cause: String,
    pub fix: String,
    pub when: Vec<Predicate>,
}

/// An error in a cause file, with its 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausesError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for CausesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "causes line {}: {}", self.line, self.message)
    }
}

/// The rows of the default file.
pub fn default_causes() -> Vec<Cause> {
    parse_causes(DEFAULT_CAUSES).expect("data/causes.toml is valid")
}

struct Table {
    line: usize,
    id: Option<String>,
    outcome: Option<String>,
    cause: Option<String>,
    fix: Option<String>,
    when: Vec<Predicate>,
}

/// Reads cause text in the form of `data/causes.toml`.
pub fn parse_causes(text: &str) -> Result<Vec<Cause>, CausesError> {
    let mut tables: Vec<Table> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let err = |message: String| CausesError { line, message };
        let content = strip_comment(raw).trim();
        if content.is_empty() {
            continue;
        }
        if content == "[[cause]]" {
            tables.push(Table {
                line,
                id: None,
                outcome: None,
                cause: None,
                fix: None,
                when: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = content.split_once('=') else {
            return Err(err("expected [[cause]] or key = value".into()));
        };
        let key = key.trim();
        let Some(table) = tables.last_mut() else {
            return Err(err("a key before the first [[cause]]".into()));
        };
        let values = parse_value(value.trim()).map_err(err)?;
        let one = |values: Vec<String>, slot: &mut Option<String>| -> Result<(), CausesError> {
            let [v] = values.as_slice() else {
                return Err(err(format!("{key} takes one value")));
            };
            if slot.replace(v.clone()).is_some() {
                return Err(err(format!("key {key:?} given twice")));
            }
            Ok(())
        };
        match key {
            "id" => one(values, &mut table.id)?,
            "outcome" => one(values, &mut table.outcome)?,
            "cause" => one(values, &mut table.cause)?,
            "fix" => one(values, &mut table.fix)?,
            _ => {
                let Some(field) = key.strip_prefix("when.") else {
                    return Err(err(format!("unknown key {key:?}")));
                };
                if !PREDICATE_FIELDS.contains(&field) {
                    return Err(err(format!(
                        "unknown field {field:?}; the fields are {}",
                        PREDICATE_FIELDS.join(", ")
                    )));
                }
                if table.when.iter().any(|p| p.field == field) {
                    return Err(err(format!("when.{field} given twice")));
                }
                table.when.push(Predicate {
                    field: field.to_string(),
                    values,
                });
            }
        }
    }
    let mut out = Vec::new();
    let mut ids = BTreeSet::new();
    for t in tables {
        let err = |message: String| CausesError {
            line: t.line,
            message,
        };
        let id = t.id.ok_or_else(|| err("id is required".into()))?;
        if !ids.insert(id.clone()) {
            return Err(err(format!("cause {id} given twice")));
        }
        let outcome = match t.outcome.as_deref() {
            Some("intended") => OutcomeKind::Intended,
            Some("fix-first") => OutcomeKind::FixFirst,
            Some(other) => {
                return Err(err(format!(
                    "outcome {other:?} is not intended or fix-first"
                )))
            }
            None => return Err(err("outcome is required".into())),
        };
        let cause = t.cause.ok_or_else(|| err("cause is required".into()))?;
        let fix = t.fix.ok_or_else(|| err("fix is required".into()))?;
        if t.when.is_empty() {
            return Err(err("at least one when.<field> line is required".into()));
        }
        out.push(Cause {
            id,
            outcome,
            cause,
            fix,
            when: t.when,
        });
    }
    Ok(out)
}

impl Cause {
    /// Whether every predicate of the row accepts the group's value of its field. `field` gives
    /// the group's value of a predicate field. Matching ignores ASCII case.
    pub fn matches(&self, field: impl Fn(&str) -> String) -> bool {
        self.when.iter().all(|p| {
            let have = field(&p.field);
            p.values.iter().any(|v| v.eq_ignore_ascii_case(&have))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_file_parses_and_names_its_fields() {
        let rows = default_causes();
        assert!(rows.len() >= 3);
        let legacy = rows.iter().find(|c| c.id == "legacy-client").unwrap();
        assert_eq!(legacy.outcome, OutcomeKind::Intended);
        assert_eq!(legacy.when[0].field, "clientAppUsed");
    }

    #[test]
    fn errors_name_the_line() {
        let e = parse_causes("[[cause]]\nid = \"x\"\nwhen.nothing = \"a\"\n").unwrap_err();
        assert_eq!(e.line, 3);
        assert!(e.message.contains("unknown field"));
        let e = parse_causes("[[cause]]\nid = \"x\"\noutcome = \"maybe\"\n").unwrap_err();
        assert_eq!(e.line, 1);
        assert!(e.message.contains("intended or fix-first"));
        let e = parse_causes(
            "[[cause]]\nid = \"x\"\noutcome = \"intended\"\ncause = \"c\"\nfix = \"f\"\n",
        )
        .unwrap_err();
        assert!(e.message.contains("when"));
    }
}
