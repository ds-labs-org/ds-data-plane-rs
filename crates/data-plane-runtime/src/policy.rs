//! The policy decision, by `ds-odrl-engine-rs`. This module checks that a policy can be applied as
//! it is written, tells the engine what is asked, and applies the answer.
//!
//! **Nothing is ignored.** A term that isn't known makes the whole policy unusable: dropped, it
//! would leave a wider one.

use chrono::{DateTime, SecondsFormat, Utc};
use odrl_engine::wire::{WireActionDecl, WireNodeRef};
use odrl_engine::{
    Behaviour, ClaimValue, ConflictStrategy, DutyMode, Operator, Request, RequestConfig,
    WireDecision, WirePolicy, evaluate_request,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{Policy, PolicyRequest, Refusal};

/// The actions of our ODRL profile (ADR 0011), each included in `use`.
const ACTIONS: [&str; 9] = [
    "read", "start", "complete", "create", "update", "comment", "review", "merge", "deploy",
];
const PROFILE: &str = "https://ds42.org/ontologies/ds-data-plane-rs#calls-v1";
/// The namespace of ours. `read` and `use` are ODRL's.
const ACTIONS_OF: &str = "https://contreforts.ds-labs.org/ontologies/actions#";
/// When the call is made.
const DATE_TIME: &str = "dateTime";
/// Not in the profile yet. Named here for a clear answer.
const MANDATE: &str = "mandate";

/// Decides with the policy of the access: closed by default, and a prohibition wins.
pub struct OdrlPolicy;

#[async_trait::async_trait]
impl Policy for OdrlPolicy {
    async fn decide(&self, request: PolicyRequest<'_>) -> Result<(), Refusal> {
        decide(&request.access.policy, request.action, Utc::now()).map_err(Refusal::Policy)
    }
}

impl OdrlPolicy {
    /// Why `policy` can't be applied as it is written. A source checks it before it takes it.
    pub fn check(policy: &Value) -> Result<(), String> {
        read(policy).map(drop)
    }
}

fn decide(policy: &Value, action: &str, now: DateTime<Utc>) -> Result<(), String> {
    let action = known(action)?;
    let answer = evaluate_request(&Request {
        // The access says which asset it is, not the policy.
        dataset_id: String::new(),
        action,
        config: RequestConfig {
            type_: "odrl:Profile".into(),
            id: PROFILE.into(),
            actions: ACTIONS
                .iter()
                .map(|action| WireActionDecl {
                    id: (*action).into(),
                    included_in: Some(WireNodeRef { id: "use".into() }),
                })
                // The engine only knows what is declared.
                .chain([WireActionDecl {
                    id: "use".into(),
                    included_in: None,
                }])
                .collect(),
            duty_mode: DutyMode::Deny,
            // Open, a policy without a permission would allow.
            behaviour: Behaviour::Closed,
            party_identity_claim: None,
            agreement_assignee_claim: None,
        },
        policies: vec![read(policy)?],
        claims: [(DATE_TIME.to_owned(), ClaimValue::from(utc(now)))]
            .into_iter()
            .collect(),
        asset_collections: vec![],
        party_collections: vec![],
        context: None,
    });
    match answer.decision {
        WireDecision::Allow => Ok(()),
        WireDecision::Deny | WireDecision::Error => Err(answer.reason),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    #[serde(rename = "@context")]
    _context: Option<Value>,
    #[serde(rename = "@id")]
    id: Option<String>,
    #[serde(rename = "@type")]
    kind: Option<String>,
    permission: Vec<Rule>,
    #[serde(default)]
    prohibition: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    action: String,
    #[serde(default)]
    constraint: Vec<Constraint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Constraint {
    left_operand: String,
    operator: String,
    right_operand: Value,
}

fn read(policy: &Value) -> Result<WirePolicy, String> {
    let policy = Written::deserialize(policy).map_err(|e| format!("policy: {e}"))?;
    if let Some(kind) = &policy.kind
        && term(kind) != "Set"
    {
        return Err(format!("the policy is of type {kind}, not Set"));
    }
    if policy.permission.is_empty() {
        return Err("a policy without a permission allows nothing".into());
    }
    let rules = |rules: Vec<Rule>| rules.into_iter().map(rule).collect::<Result<Vec<_>, _>>();
    Ok(WirePolicy {
        id: policy.id.unwrap_or_default(),
        kind: "Set".into(),
        assigner: String::new(),
        assignee: None,
        permissions: rules(policy.permission)?,
        prohibitions: rules(policy.prohibition)?,
        obligations: vec![],
        conflict: ConflictStrategy::Prohibit,
        inherit_from: None,
        profile: vec![],
    })
}

fn rule(rule: Rule) -> Result<odrl_engine::Rule, String> {
    let constraints = rule.constraint.into_iter().map(constraint);
    Ok(odrl_engine::Rule::new(
        known(&rule.action)?,
        constraints.collect::<Result<_, _>>()?,
    ))
}

fn constraint(constraint: Constraint) -> Result<odrl_engine::Constraint, String> {
    let Constraint {
        left_operand,
        operator,
        right_operand,
    } = constraint;
    let refused = |why: &str| Err(format!("{left_operand} {operator} {right_operand}: {why}"));
    match term(&left_operand) {
        DATE_TIME => {}
        MANDATE => return refused("no source of agreements gives a mandate yet"),
        _ => return refused("no such operand; there is dateTime"),
    }
    let compared = match term(&operator) {
        "lt" => Operator::Lt,
        "lteq" => Operator::Lteq,
        "gt" => Operator::Gt,
        "gteq" => Operator::Gteq,
        _ => return refused("a date is compared with lt, lteq, gt or gteq"),
    };
    // The engine takes a date that it can't read as a condition not met, which would undo a
    // prohibition: only the form of `utc` is given to it.
    let date = right_operand.as_str().map(DateTime::parse_from_rfc3339);
    let date = match date {
        Some(Ok(date)) => utc(date.to_utc()),
        _ => return refused("not a date and time with its offset (RFC 3339)"),
    };
    // 20 characters: the years 0 to 9999. `:60` is a leap second.
    if date.len() != 20 || date.ends_with(":60Z") {
        return refused("a date that can't be compared");
    }
    Ok(odrl_engine::Constraint::new(DATE_TIME, compared, date))
}

fn known(action: &str) -> Result<String, String> {
    let name = term(action);
    match name == "use" || ACTIONS.contains(&name) {
        true => Ok(name.into()),
        false => Err(format!("{action} isn't an action of the profile")),
    }
}

/// `name` without the namespace of ODRL.
fn term(name: &str) -> &str {
    name.strip_prefix("odrl:")
        .or_else(|| name.strip_prefix("http://www.w3.org/ns/odrl/2/"))
        .unwrap_or(name)
}

fn utc(date: DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn at(policy: Value, action: &str, now: &str) -> bool {
        OdrlPolicy::check(&policy).unwrap();
        decide(&policy, action, now.parse().unwrap()).is_ok()
    }

    fn now(policy: Value, action: &str) -> bool {
        at(policy, action, "2026-12-29T10:00:00Z")
    }

    #[test]
    fn only_what_is_permitted_is_allowed() {
        let create = || json!({ "permission": [{ "action": "create" }] });
        assert!(now(create(), "create"));
        assert!(!now(create(), "update"));
        assert!(!now(create(), "use"));
        let all = || json!({ "@type": "odrl:Set", "permission": [{ "action": "odrl:use" }] });
        for action in ACTIONS.iter().chain(&["use"]) {
            assert!(now(all(), action), "{action}");
        }
        assert!(!now(all(), "delete"));
    }

    #[test]
    fn a_prohibition_wins() {
        let policy = || {
            json!({
                "permission": [{ "action": "use" }],
                "prohibition": [{ "action": "merge" }],
            })
        };
        assert!(now(policy(), "create"));
        assert!(!now(policy(), "merge"));
        let none = json!({
            "permission": [{ "action": "create" }],
            "prohibition": [{ "action": "use" }],
        });
        assert!(!now(none, "create"));
    }

    #[test]
    fn a_date_is_compared_at_each_call() {
        let until =
            |date| json!({ "leftOperand": "dateTime", "operator": "lt", "rightOperand": date });
        let permitted = || {
            json!({ "permission": [{
                "action": "use", "constraint": [until("2026-12-29T12:00:00+01:00")],
            }] })
        };
        assert!(at(permitted(), "create", "2026-12-29T10:59:59Z"));
        assert!(!at(permitted(), "create", "2026-12-29T11:00:00Z"));
        let prohibited = || {
            json!({
                "permission": [{ "action": "use" }],
                "prohibition": [{ "action": "create", "constraint": [until("2026-12-29T11:00:00Z")] }],
            })
        };
        assert!(!at(prohibited(), "create", "2026-12-29T10:59:59Z"));
        assert!(at(prohibited(), "create", "2026-12-29T11:00:00Z"));
    }

    /// As the editor of policies (`ds-prose-rs`) can write it.
    #[test]
    fn the_other_ways_of_json_ld_say_the_same() {
        let policy = || {
            json!({
                "@context": "http://www.w3.org/ns/odrl.jsonld",
                "@type": "Set",
                "uid": "urn:policy:1",
                "odrl:permission": { "action": ["create", format!("{ACTIONS_OF}update")] },
                "prohibition": [{ "action": [{ "@id": "merge" }] }],
            })
        };
        assert!(now(policy(), "create"));
        assert!(now(policy(), "update"));
        assert!(!now(policy(), "merge"));
        assert!(!now(policy(), "read"));
    }

    #[test]
    fn a_policy_that_cannot_be_applied_as_written_is_refused() {
        let with = |constraint: Value| json!({ "permission": [{ "action": "use", "constraint": [constraint] }] });
        let date = |operator: &str, right: Value| {
            with(json!({ "leftOperand": "dateTime", "operator": operator, "rightOperand": right }))
        };
        for policy in [
            json!(null),
            json!({}),
            json!({ "permission": [] }),
            json!({ "permission": [{ "action": "delete" }] }),
            // It isn't one of ODRL's.
            json!({ "permission": [{ "action": "odrl:create" }] }),
            // They could be taken for "any".
            json!({ "permission": [{ "action": "use", "constraint": [] }] }),
            json!({ "permission": [{ "action": "use" }], "prohibition": null }),
            json!({ "permission": [{ "action": "use" }], "prohibitions": [{ "action": "merge" }] }),
            json!({ "permission": [{ "action": "use" }], "conflict": "perm" }),
            json!({ "permission": [{ "action": "use", "target": "urn:asset" }] }),
            json!({ "@context": { "create": "odrl:read" }, "permission": [{ "action": "create" }] }),
            json!({ "permission": [{ "action": "use" }], "obligation": [{ "action": "use" }] }),
            json!({ "permission": [{ "action": "use" }], "assignee": "engine" }),
            json!({ "permission": [{ "action": "use", "duty": [] }] }),
            json!({ "permission": [{ "action": "use" }], "@type": "Offer" }),
            with(json!({ "leftOperand": "mandate", "operator": "eq", "rightOperand": "x" })),
            with(json!({ "leftOperand": "spatial", "operator": "eq", "rightOperand": "x" })),
            with(json!({ "or": [] })),
            date("eq", json!("2026-12-29T11:00:00Z")),
            date("lt", json!("2026-12-29")),
            date("lt", json!("2026-12-29T11:00:00")),
            date("lt", json!("2016-12-31T23:59:60Z")),
            date("lt", json!(1)),
        ] {
            assert!(OdrlPolicy::check(&policy).is_err(), "{policy}");
            assert!(decide(&policy, "use", Utc::now()).is_err(), "{policy}");
        }
    }
}
