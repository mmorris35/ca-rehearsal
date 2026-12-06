//! Runs every vector in `vectors/policy_property.json` against the library.

use ca_rehearsal::mfa::{
    builtin_multifactor_single_methods, requires_mfa_on_every_sign_in, MfaAnswer, NoReason,
};
use ca_rehearsal::policy::{Policy, StrengthPolicy};
use serde_json::Value;

fn expected(e: &Value, name: &str) -> MfaAnswer {
    if e == "yes" {
        return MfaAnswer::Yes;
    }
    let field = |k: &str| {
        e[k].as_str()
            .unwrap_or_else(|| panic!("{name}: expect.{k} missing"))
            .to_string()
    };
    let reason = match field("no").as_str() {
        "not_enabled" => NoReason::NotEnabled,
        "no_mfa_grant" => NoReason::NoMfaGrant,
        "operator_or_with_other_control" => NoReason::OperatorOrWithOtherControl,
        "strength_single_factor" => NoReason::StrengthSingleFactor {
            combination: field("combination"),
        },
        "strength_unknown" => NoReason::StrengthUnknown,
        "narrowed" => NoReason::Narrowed {
            condition: field("condition"),
        },
        other => panic!("{name}: unknown reason {other}"),
    };
    MfaAnswer::No(reason)
}

#[test]
fn every_policy_property_vector_holds() {
    let doc: Value = serde_json::from_str(include_str!("../vectors/policy_property.json")).unwrap();
    let singles = builtin_multifactor_single_methods();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 16, "need at least 16 vectors");
    let mut failures = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let policy: Policy = serde_json::from_value(v["policy"].clone())
            .unwrap_or_else(|e| panic!("{name}: policy does not parse: {e}"));
        let strengths: Vec<StrengthPolicy> = serde_json::from_value(v["strengths"].clone())
            .unwrap_or_else(|e| panic!("{name}: strengths do not parse: {e}"));
        let want = expected(&v["expect"], name);
        let got = requires_mfa_on_every_sign_in(&policy, &strengths, &singles);
        if got != want {
            failures.push(format!("{name}: want {want:?}, got {got:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "failing vectors:\n{}",
        failures.join("\n")
    );
}
