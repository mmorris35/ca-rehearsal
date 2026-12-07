//! Runs every vector in vectors/policy (Question 1) and vectors/signin (Question 2), and fails
//! with the names of the vectors that disagree.

use ca_rehearsal::{
    evaluate, gate, requires_mfa_on_every_sign_in, Account, AuthenticationStrengthPolicy,
    MfaAnswer, Outcome, Policy, PolicyResult, SignInCase, StrengthCatalog,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyVector {
    name: String,
    policy: Value,
    #[serde(default)]
    strengths: Vec<AuthenticationStrengthPolicy>,
    expected: MfaAnswer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SignInExpected {
    outcome: Outcome,
    #[serde(default)]
    policies: BTreeMap<String, PolicyResult>,
    #[serde(default)]
    report_only: BTreeMap<String, PolicyResult>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInVector {
    name: String,
    policies: Vec<Value>,
    case: SignInCase,
    account: Account,
    #[serde(default)]
    strengths: Vec<AuthenticationStrengthPolicy>,
    expected: SignInExpected,
}

fn files(kind: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(kind);
    let mut out: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    out.sort();
    assert!(!out.is_empty(), "no vectors in {}", dir.display());
    out
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn parse_policy(v: &Value, name: &str) -> Policy {
    serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{name}: policy: {e}"))
}

/// Every set member path under `conditions` (all depths).
fn set_paths(path: &str, v: &Value, out: &mut BTreeSet<String>) {
    if let Value::Object(map) = v {
        for (k, c) in map {
            if k.contains('@') || !ca_rehearsal::policy::is_set(c) {
                continue;
            }
            let p = format!("{path}.{k}");
            out.insert(p.clone());
            set_paths(&p, c, out);
        }
    }
}

#[test]
fn policy_vectors() {
    let mut failures = Vec::new();
    let mut names = BTreeSet::new();
    for path in files("policy") {
        let v: PolicyVector = serde_json::from_str(&read(&path))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            names.insert(v.name.clone()),
            "duplicate vector name {}",
            v.name
        );
        let policy = parse_policy(&v.policy, &v.name);
        let catalog = StrengthCatalog::from(v.strengths);
        let got = requires_mfa_on_every_sign_in(&policy, &catalog);
        if got != v.expected {
            failures.push(format!(
                "{}: expected {:?}, got {:?}",
                v.name, v.expected, got
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "policy vectors failed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn signin_vectors() {
    let mut failures = Vec::new();
    let mut names = BTreeSet::new();
    for path in files("signin") {
        let v: SignInVector = serde_json::from_str(&read(&path))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            names.insert(v.name.clone()),
            "duplicate vector name {}",
            v.name
        );
        let policies: Vec<Policy> = v
            .policies
            .iter()
            .map(|p| parse_policy(p, &v.name))
            .collect();
        let catalog = StrengthCatalog::from(v.strengths);
        let got = evaluate(&policies, &v.case, &v.account, &catalog);
        if got.outcome != v.expected.outcome {
            failures.push(format!(
                "{}: outcome expected {:?}, got {:?}",
                v.name, v.expected.outcome, got.outcome
            ));
        }
        for (id, want) in &v.expected.policies {
            match got.policies.iter().find(|t| &t.id == id) {
                Some(t) if &t.result == want => {}
                other => failures.push(format!(
                    "{}: policy {id} expected {want:?}, got {:?}",
                    v.name,
                    other.map(|t| &t.result)
                )),
            }
        }
        for (id, want) in &v.expected.report_only {
            match got.report_only.iter().find(|t| &t.id == id) {
                Some(t) if &t.result == want => {}
                other => failures.push(format!(
                    "{}: report-only policy {id} expected {want:?}, got {:?}",
                    v.name,
                    other.map(|t| &t.result)
                )),
            }
        }
    }
    assert!(
        failures.is_empty(),
        "sign-in vectors failed:\n{}",
        failures.join("\n")
    );
}

/// Every evaluated member in data/evaluated_conditions.json is set in at least one vector.
#[test]
fn every_evaluated_member_has_a_vector() {
    let mut seen = BTreeSet::new();
    for kind in ["policy", "signin"] {
        for path in files(kind) {
            let v: Value = serde_json::from_str(&read(&path)).unwrap();
            let policies: Vec<Value> = match kind {
                "policy" => vec![v["policy"].clone()],
                _ => v["policies"].as_array().cloned().unwrap_or_default(),
            };
            for p in policies {
                set_paths("conditions", &p["conditions"], &mut seen);
            }
        }
    }
    let missing: Vec<&String> = gate::evaluated_members()
        .iter()
        .filter(|m| !seen.contains(*m))
        .collect();
    assert!(
        missing.is_empty(),
        "evaluated members without a vector: {missing:?}"
    );
}
