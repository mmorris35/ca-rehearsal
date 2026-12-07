//! The gate: which set members the matcher does not evaluate.
//!
//! The list of evaluated condition members is data (`data/evaluated_conditions.json`) and this
//! module is its only reader. A set member of `conditions` that is not on the list (and is not a
//! parent of a listed member) makes every answer about the policy NotEvaluated. Unknown members
//! of the policy, `grantControls` and `sessionControls` (captured in their `extra` maps) do the
//! same.

use crate::policy::{is_annotation, is_set, Extra, Policy};
use serde::Deserialize;
use serde_json::Value;
use std::sync::OnceLock;

const EVALUATED_JSON: &str = include_str!("../data/evaluated_conditions.json");

#[derive(Deserialize)]
struct EvaluatedFile {
    members: Vec<String>,
}

/// The evaluated condition member paths, as listed in `data/evaluated_conditions.json`.
pub fn evaluated_members() -> &'static [String] {
    static LIST: OnceLock<Vec<String>> = OnceLock::new();
    LIST.get_or_init(|| {
        serde_json::from_str::<EvaluatedFile>(EVALUATED_JSON)
            .expect("data/evaluated_conditions.json is valid")
            .members
    })
}

/// The first set member of the policy the matcher does not evaluate, as a path from the policy
/// root (for example `conditions.insiderRiskLevels` or `grantControls.fooGrant`).
pub fn unevaluated_member(policy: &Policy) -> Option<String> {
    unevaluated_member_with(policy, evaluated_members())
}

/// [`unevaluated_member`] against a given list (the unit twins use it to remove one entry).
pub fn unevaluated_member_with(policy: &Policy, evaluated: &[String]) -> Option<String> {
    if let Some(k) = first_unknown(&policy.extra) {
        return Some(k);
    }
    let conditions = match serde_json::to_value(&policy.conditions) {
        Ok(v) => v,
        Err(_) => return Some("conditions".to_string()),
    };
    if let Some(p) = walk("conditions", &conditions, evaluated) {
        return Some(p);
    }
    if let Some(g) = &policy.grant_controls {
        if let Some(k) = first_unknown(&g.extra) {
            return Some(format!("grantControls.{k}"));
        }
    }
    if let Some(s) = &policy.session_controls {
        if let Some(k) = first_unknown(&s.extra) {
            return Some(format!("sessionControls.{k}"));
        }
    }
    None
}

fn first_unknown(extra: &Extra) -> Option<String> {
    extra
        .iter()
        .find(|(k, v)| !is_annotation(k) && is_set(v))
        .map(|(k, _)| k.clone())
}

/// Walks a set member. A path that is a parent of listed members is descended; a listed path is
/// evaluated; anything else is the answer.
fn walk(path: &str, value: &Value, evaluated: &[String]) -> Option<String> {
    let prefix = format!("{path}.");
    let is_parent = evaluated.iter().any(|e| e.starts_with(&prefix));
    if is_parent {
        if let Value::Object(map) = value {
            for (k, v) in map {
                if is_annotation(k) || !is_set(v) {
                    continue;
                }
                if let Some(p) = walk(&format!("{path}.{k}"), v, evaluated) {
                    return Some(p);
                }
            }
            return None;
        }
    }
    if evaluated.iter().any(|e| e == path) {
        None
    } else {
        Some(path.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(v: Value) -> Policy {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn the_data_list_parses_and_is_not_empty() {
        assert!(evaluated_members().len() > 10);
        assert!(evaluated_members()
            .iter()
            .all(|m| m.starts_with("conditions.")));
    }

    #[test]
    fn unknown_condition_member_is_named_and_empty_one_is_not() {
        let set = policy(json!({"conditions": {"fooConditions": ["x"]}}));
        assert_eq!(
            unevaluated_member(&set).as_deref(),
            Some("conditions.fooConditions")
        );
        let empty = policy(json!({"conditions": {"fooConditions": [], "barConditions": null}}));
        assert_eq!(unevaluated_member(&empty), None);
    }

    #[test]
    fn modelled_but_unlisted_member_is_named() {
        let set = policy(json!({"conditions": {"insiderRiskLevels": "elevated"}}));
        assert_eq!(
            unevaluated_member(&set).as_deref(),
            Some("conditions.insiderRiskLevels")
        );
        let unset = policy(json!({"conditions": {"insiderRiskLevels": null}}));
        assert_eq!(unevaluated_member(&unset), None);
    }

    #[test]
    fn listed_member_passes_and_removing_it_from_the_list_fails() {
        let p = policy(json!({"conditions": {"signInRiskLevels": ["high"]}}));
        assert_eq!(unevaluated_member(&p), None);
        let shorter: Vec<String> = evaluated_members()
            .iter()
            .filter(|m| m.as_str() != "conditions.signInRiskLevels")
            .cloned()
            .collect();
        assert_eq!(
            unevaluated_member_with(&p, &shorter).as_deref(),
            Some("conditions.signInRiskLevels")
        );
    }

    #[test]
    fn nested_unknown_members_are_named() {
        let users =
            policy(json!({"conditions": {"users": {"includeUsers": ["All"], "fooUsers": ["x"]}}}));
        assert_eq!(
            unevaluated_member(&users).as_deref(),
            Some("conditions.users.fooUsers")
        );
        let filter = policy(
            json!({"conditions": {"devices": {"deviceFilter": {"mode": "include", "rule": "r", "fooFilter": "x"}}}}),
        );
        assert_eq!(
            unevaluated_member(&filter).as_deref(),
            Some("conditions.devices.deviceFilter.fooFilter")
        );
    }

    #[test]
    fn grant_session_and_top_level_unknowns_are_named_annotations_are_not() {
        let g = policy(
            json!({"grantControls": {"operator": "OR", "fooGrant": ["x"], "authenticationStrength@odata.context": "u"}}),
        );
        assert_eq!(
            unevaluated_member(&g).as_deref(),
            Some("grantControls.fooGrant")
        );
        let s = policy(json!({"sessionControls": {"fooSession": {"isEnabled": true}}}));
        assert_eq!(
            unevaluated_member(&s).as_deref(),
            Some("sessionControls.fooSession")
        );
        let t = policy(json!({"futureTop": "x", "@odata.context": "u"}));
        assert_eq!(unevaluated_member(&t).as_deref(), Some("futureTop"));
        let a = policy(
            json!({"@odata.context": "u", "grantControls": {"authenticationStrength@odata.context": "u"}}),
        );
        assert_eq!(unevaluated_member(&a), None);
    }
}
