//! The policy decision, by `ds-odrl-engine-rs`. Its own adapter reads the policy, or refuses it. This
//! module adds what a data plane asks of one, tells the engine what is asked, and applies the answer.
//!
//! **Nothing is ignored.** A term that isn't known makes the whole policy unusable: dropped, it
//! would leave a wider one.

use chrono::{DateTime, SecondsFormat, Utc};
use dsp_odrl_adapter::{Known, ingest_policy_strict};
use odrl_engine::wire::{WireActionDecl, WireNodeRef};
use odrl_engine::{
    Behaviour, ClaimValue, ConflictStrategy, DutyMode, Operator, Request, RequestConfig,
    WireDecision, WirePolicy, evaluate_request,
};
use serde_json::{Map, Value, json};

use crate::{Policy, PolicyRequest, Refusal};

/// The actions of our ODRL profile (ADR 0011), each included in `use`. A copy: the profile itself is
/// `actions.ttl` in contreforts-deepthought-bot.
const ACTIONS: [&str; 8] = [
    "start", "complete", "create", "update", "comment", "review", "merge", "deploy",
];
/// The namespace of ours.
const ACTIONS_OF: &str = "https://contreforts.ds-labs.org/ontologies/actions#";
/// The profile, for a policy that names it.
const ACTIONS_PROFILE: &str = "https://contreforts.ds-labs.org/ontologies/actions";
/// The other two, which are ODRL's.
const READ: &str = "read";
const USE: &str = "use";
const PROFILE: &str = "https://ds42.org/ontologies/ds-data-plane-rs#calls-v1";
const ODRL: &str = "http://www.w3.org/ns/odrl/2/";
const ODRL_CONTEXT: &str = "http://www.w3.org/ns/odrl.jsonld";
/// When the call is made.
const DATE_TIME: &str = "dateTime";
/// No source of agreements gives one yet. Named here for a clear answer.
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
        read(policy, &config()).map(drop)
    }
}

fn decide(policy: &Value, action: &str, now: DateTime<Utc>) -> Result<(), String> {
    let action = known(action)?;
    let config = config();
    let policy = read(policy, &config)?;
    let now = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let answer = evaluate_request(&Request {
        // The access says which asset it is, not the policy.
        dataset_id: String::new(),
        action,
        config,
        policies: vec![policy],
        claims: [(DATE_TIME.to_owned(), ClaimValue::from(now))]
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

fn config() -> RequestConfig {
    let ours = ACTIONS.iter().map(|action| format!("{ACTIONS_OF}{action}"));
    let declared = |id: String, parent: Option<&str>| WireActionDecl {
        id,
        included_in: parent.map(|id| WireNodeRef { id: id.into() }),
    };
    RequestConfig {
        type_: "odrl:Profile".into(),
        id: PROFILE.into(),
        actions: ours
            .chain([READ.into()])
            .map(|action| declared(action, Some(USE)))
            // The engine only knows what is declared.
            .chain([declared(USE.into(), None)])
            .collect(),
        duty_mode: DutyMode::Deny,
        // Open, a policy without a permission would allow.
        behaviour: Behaviour::Closed,
        party_identity_claim: None,
        agreement_assignee_claim: None,
    }
}

/// `policy` for the engine. A policy without a `@context` has our words all the same: `create` is
/// the action of our profile.
fn read(policy: &Value, config: &RequestConfig) -> Result<WirePolicy, String> {
    let mut policy = policy.clone();
    let object = policy.as_object_mut().ok_or("a policy is an object")?;
    if !["@type", "type"].iter().any(|k| object.contains_key(*k)) {
        object.insert("@type".into(), json!("Set"));
    }
    let mut contexts = match object.remove("@context") {
        None => vec![],
        Some(Value::Array(contexts)) => contexts,
        Some(context) => vec![context],
    };
    if !contexts.iter().all(Value::is_string) {
        return Err("a @context of its own could change what its words mean".into());
    }
    contexts.extend([json!(ODRL_CONTEXT), our_words()]);
    object.insert("@context".into(), contexts.into());
    let known = Known {
        config,
        profiles: &[ACTIONS_PROFILE],
        left_operands: &[DATE_TIME],
    };
    let mut read =
        ingest_policy_strict(&policy.to_string(), &known).map_err(|refused| refused.to_string())?;
    if read.kind != "Set" {
        return Err(format!("the policy is of type {}, not Set", read.kind));
    }
    if read.permissions.is_empty() {
        return Err("a policy without a permission allows nothing".into());
    }
    if !read.assigner.is_empty() || !read.obligations.is_empty() {
        return Err("a policy has permissions and prohibitions only".into());
    }
    if read.conflict == ConflictStrategy::Perm {
        return Err("a prohibition wins over a permission".into());
    }
    read.permissions
        .iter()
        .chain(&read.prohibitions)
        .try_for_each(check_rule)?;
    // ODRL's default would make a policy that contradicts itself void.
    read.conflict = ConflictStrategy::Prohibit;
    Ok(read)
}

fn our_words() -> Value {
    let actions = ACTIONS.iter().map(|action| (action, ACTIONS_OF));
    let words = actions.chain([(&MANDATE, ODRL)]);
    let words = words.map(|(word, of)| ((*word).to_owned(), json!(format!("{of}{word}"))));
    Value::Object(words.collect::<Map<_, _>>())
}

/// What a data plane asks of a rule, besides that the engine can apply it.
fn check_rule(rule: &odrl_engine::Rule) -> Result<(), String> {
    if *rule != odrl_engine::Rule::new(&rule.action, rule.constraints.clone()) {
        return Err(
            "a rule has an action and constraints only: the agreement names the asset".into(),
        );
    }
    for constraint in &rule.constraints {
        let (operator, right) = (constraint.operator, &constraint.right_operand);
        if *constraint != odrl_engine::Constraint::new(DATE_TIME, operator, right) {
            return Err("a constraint can't be made of others".into());
        }
        let ordered = [Operator::Lt, Operator::Lteq, Operator::Gt, Operator::Gteq];
        if !ordered.contains(&operator) {
            return Err(format!(
                "{DATE_TIME} {right}: a date is compared with lt, lteq, gt or gteq"
            ));
        }
        if DateTime::parse_from_rfc3339(right).is_err() {
            return Err(format!(
                "{DATE_TIME} {right}: not a date and time with its offset (RFC 3339)"
            ));
        }
    }
    Ok(())
}

/// The name that the engine has for the `action` of an operation.
fn known(action: &str) -> Result<String, String> {
    let name = action
        .strip_prefix("odrl:")
        .or_else(|| action.strip_prefix(ODRL))
        .unwrap_or(action);
    if [READ, USE].contains(&name) {
        return Ok(name.into());
    }
    let name = action.strip_prefix(ACTIONS_OF).unwrap_or(action);
    match ACTIONS.contains(&name) {
        true => Ok(format!("{ACTIONS_OF}{name}")),
        false => Err(format!("{action} isn't an action of the profile")),
    }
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
        for action in ACTIONS.iter().chain(&[READ, USE]) {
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
                "prohibition": [{ "action": [{ "@id": format!("{ACTIONS_OF}merge") }] }],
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
            // In an `@id`, a bare name is a relative address, not a word.
            json!({ "permission": [{ "action": { "@id": "create" } }] }),
            // They could be taken for "any".
            json!({ "permission": [{ "action": "use", "constraint": [] }] }),
            json!({ "permission": [{ "action": "use" }], "prohibition": null }),
            json!({ "permission": [{ "action": "use" }], "prohibitions": [{ "action": "merge" }] }),
            json!({ "permission": [{ "action": "use" }], "conflict": "perm" }),
            json!({ "permission": [{ "action": "use", "target": "urn:asset" }] }),
            json!({ "@context": { "create": "odrl:read" }, "permission": [{ "action": "create" }] }),
            json!({ "permission": [{ "action": "use" }], "obligation": [{ "action": "use" }] }),
            json!({ "permission": [{ "action": "use" }], "assignee": "engine" }),
            json!({ "permission": [{ "action": "use", "duty": [{ "action": "use" }] }] }),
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
