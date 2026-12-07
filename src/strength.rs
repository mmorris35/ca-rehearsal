//! Authentication strengths: the catalog a grant's `authenticationStrength` resolves against, and
//! the rule that says whether a strength only allows multifactor combinations.

use crate::policy::StrengthRef;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const MULTIFACTOR_JSON: &str = include_str!("../data/multifactor_single_methods.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MultifactorFile {
    single_methods: Vec<String>,
    multifactor_combinations: Vec<String>,
}

fn multifactor_data() -> &'static MultifactorFile {
    static DATA: OnceLock<MultifactorFile> = OnceLock::new();
    DATA.get_or_init(|| {
        serde_json::from_str(MULTIFACTOR_JSON)
            .expect("data/multifactor_single_methods.json is valid")
    })
}

/// One `authenticationStrengthPolicy` as Graph returns it.
// doc: /microsoftgraph/microsoft-graph-docs-contrib | authenticationStrengthPolicy allowedCombinations authenticationMethodModes built-in Multifactor authentication strength | a strength policy has id, displayName, policyType, requirementsSatisfied and allowedCombinations (each a comma-separated list of authenticationMethodModes)
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationStrengthPolicy {
    pub id: String,
    #[serde(default)]
    pub allowed_combinations: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The strengths known to the caller, by id.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(
    from = "Vec<AuthenticationStrengthPolicy>",
    into = "Vec<AuthenticationStrengthPolicy>"
)]
pub struct StrengthCatalog {
    strengths: BTreeMap<String, Vec<String>>,
}

impl From<Vec<AuthenticationStrengthPolicy>> for StrengthCatalog {
    fn from(list: Vec<AuthenticationStrengthPolicy>) -> Self {
        let mut catalog = StrengthCatalog::default();
        for p in list {
            catalog.insert(p.id, p.allowed_combinations);
        }
        catalog
    }
}

impl From<StrengthCatalog> for Vec<AuthenticationStrengthPolicy> {
    fn from(catalog: StrengthCatalog) -> Self {
        catalog
            .strengths
            .into_iter()
            .map(|(id, allowed_combinations)| AuthenticationStrengthPolicy {
                id,
                allowed_combinations,
                extra: BTreeMap::new(),
            })
            .collect()
    }
}

impl StrengthCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, id: impl Into<String>, allowed_combinations: Vec<String>) {
        self.strengths.insert(id.into(), allowed_combinations);
    }

    pub fn get(&self, id: &str) -> Option<&[String]> {
        self.strengths.get(id).map(Vec::as_slice)
    }
}

/// What a grant's authentication strength amounts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrengthStatus {
    /// Every allowed combination is multifactor.
    Multifactor,
    /// At least this allowed combination is not multifactor.
    NotMultifactor { combination: String },
    /// The strength could not be resolved to a non-empty list of combinations.
    Unknown,
}

/// Resolves a grant's strength: by id in the catalog first, then the combinations the policy
/// response carried inline. Neither gives [`StrengthStatus::Unknown`].
pub fn resolve(strength: &StrengthRef, catalog: &StrengthCatalog) -> StrengthStatus {
    let from_catalog = strength.id.as_deref().and_then(|id| catalog.get(id));
    let combos: &[String] = match from_catalog {
        Some(c) => c,
        None => strength.allowed_combinations.as_deref().unwrap_or(&[]),
    };
    if combos.is_empty() {
        return StrengthStatus::Unknown;
    }
    // doc: /microsoftgraph/microsoft-graph-docs-contrib | authenticationStrengthPolicy allowedCombinations authenticationMethodModes built-in Multifactor authentication strength | a combination is one or more methods; the user must use all methods of one allowed combination
    match combos.iter().find(|c| !is_multifactor_combination(c)) {
        Some(c) => StrengthStatus::NotMultifactor {
            combination: c.clone(),
        },
        None => StrengthStatus::Multifactor,
    }
}

/// The methods of a combination, trimmed, sorted and deduplicated, so `"password, sms"` and
/// `"sms,password"` compare equal.
fn methods(combination: &str) -> Vec<String> {
    let mut m: Vec<String> = combination
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    m.sort();
    m.dedup();
    m
}

/// Whether one allowed combination is multifactor, by the lists in
/// `data/multifactor_single_methods.json` (the built-in Multifactor authentication strength).
pub fn is_multifactor_combination(combination: &str) -> bool {
    let data = multifactor_data();
    let m = methods(combination);
    match m.len() {
        0 => false,
        1 => data.single_methods.iter().any(|s| s == &m[0]),
        _ => data
            .multifactor_combinations
            .iter()
            .any(|c| methods(c) == m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strength(id: Option<&str>, combos: Option<&[&str]>) -> StrengthRef {
        StrengthRef {
            id: id.map(str::to_string),
            allowed_combinations: combos.map(|c| c.iter().map(|s| s.to_string()).collect()),
            ..StrengthRef::default()
        }
    }

    #[test]
    fn single_method_twins() {
        assert!(is_multifactor_combination("fido2"));
        assert!(!is_multifactor_combination("password"));
        assert!(!is_multifactor_combination("sms"));
        assert!(!is_multifactor_combination(""));
    }

    #[test]
    fn combination_twins_ignore_order_and_spaces() {
        assert!(is_multifactor_combination("password, sms"));
        assert!(is_multifactor_combination("sms,password"));
        assert!(!is_multifactor_combination("password,email"));
        assert!(!is_multifactor_combination("sms,voice"));
    }

    #[test]
    fn every_combination_must_be_multifactor() {
        let cat = StrengthCatalog::new();
        let all = strength(None, Some(&["fido2", "windowsHelloForBusiness"]));
        assert_eq!(resolve(&all, &cat), StrengthStatus::Multifactor);
        let one_weak = strength(None, Some(&["fido2", "password"]));
        assert_eq!(
            resolve(&one_weak, &cat),
            StrengthStatus::NotMultifactor {
                combination: "password".into()
            }
        );
    }

    #[test]
    fn catalog_wins_over_inline_and_unresolvable_is_unknown() {
        let mut cat = StrengthCatalog::new();
        cat.insert("00000000-0000-0000-0000-000000000005", vec!["sms".into()]);
        let s = strength(
            Some("00000000-0000-0000-0000-000000000005"),
            Some(&["fido2"]),
        );
        assert!(matches!(
            resolve(&s, &cat),
            StrengthStatus::NotMultifactor { .. }
        ));
        let missing = strength(Some("00000000-0000-0000-0000-000000000006"), None);
        assert_eq!(resolve(&missing, &cat), StrengthStatus::Unknown);
        let empty = strength(Some("00000000-0000-0000-0000-000000000006"), Some(&[]));
        assert_eq!(resolve(&empty, &cat), StrengthStatus::Unknown);
    }
}
