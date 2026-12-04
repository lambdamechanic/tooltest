use std::sync::{Arc, Mutex};

use crate::generator::{
    draw_invocation_from_corpus, draw_invocation_plan_from_corpus, InvocationError, PreparedTool,
    ValueCorpus,
};
use crate::{StateMachineConfig, ToolPredicate};
use hegel::{Database, HealthCheck, Hegel, Phase, Settings, TestCase, Verbosity};
use rmcp::model::Tool;
use serde_json::{json, Number, Value as JsonValue};

fn number(value: f64) -> Number {
    Number::from_f64(value).expect("number")
}

fn draw_once<T: Send + 'static>(mut f: impl FnMut(&TestCase) -> T) -> T {
    let result = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&result);
    let settings = Settings::new()
        .test_cases(1)
        .seed(Some(0))
        .database(Database::Disabled)
        .print_blob(false)
        .verbosity(Verbosity::Quiet)
        .suppress_health_check(HealthCheck::all())
        .phases([Phase::Generate]);
    Hegel::new(move |tc: TestCase| {
        *slot.lock().expect("result lock") = Some(f(&tc));
    })
    .settings(settings)
    .run();
    let drawn = result
        .lock()
        .expect("result lock")
        .take()
        .expect("drawn value");
    drawn
}

fn tool_with_schema(name: &str, schema: JsonValue) -> PreparedTool {
    PreparedTool::new(Tool {
        name: name.to_string().into(),
        title: None,
        description: None,
        input_schema: Arc::new(schema.as_object().cloned().expect("schema object")),
        output_schema: None,
        annotations: None,
        icons: None,
        meta: None,
    })
}

#[test]
fn corpus_seeding_preserves_order_and_dedupes() {
    let mut corpus = ValueCorpus::default();

    corpus.seed_numbers([Number::from(1), Number::from(2), Number::from(1)]);
    corpus.seed_strings(["alpha".to_string(), "beta".to_string(), "alpha".to_string()]);

    assert_eq!(corpus.numbers().len(), 2);
    assert_eq!(corpus.numbers()[0], Number::from(1));
    assert_eq!(corpus.numbers()[1], Number::from(2));
    assert_eq!(corpus.strings(), &["alpha".to_string(), "beta".to_string()]);
    assert_eq!(corpus.integers(), &[1, 2]);
}

#[test]
fn corpus_mines_keys_values_with_deterministic_order() {
    let mut corpus = ValueCorpus::default();
    let payload = json!({
        "b": { "d": "x", "c": 2 },
        "a": ["y", { "z": 3 }]
    });

    corpus.mine_structured_content(&payload);

    assert_eq!(
        corpus.strings(),
        &[
            "a".to_string(),
            "y".to_string(),
            "z".to_string(),
            "b".to_string(),
            "c".to_string(),
            "d".to_string(),
            "x".to_string()
        ]
    );
    assert_eq!(corpus.numbers(), &[Number::from(3), Number::from(2)]);
    assert_eq!(corpus.integers(), &[3, 2]);
}

#[test]
fn corpus_only_adds_integral_numbers_to_integer_set() {
    let mut corpus = ValueCorpus::default();

    corpus.seed_numbers([number(1.0), number(2.5), Number::from(3)]);
    corpus.mine_structured_content(&JsonValue::Array(vec![
        JsonValue::Number(number(4.0)),
        JsonValue::Number(number(5.75)),
    ]));

    assert_eq!(corpus.numbers().len(), 5);
    assert_eq!(corpus.integers(), &[1, 3, 4]);
}

#[test]
fn corpus_mine_text_from_value_ignores_non_text_scalars() {
    let mut corpus = ValueCorpus::default();

    corpus.mine_text_from_value(&json!([null, true, 5]));

    assert!(corpus.strings().is_empty());
    assert!(corpus.numbers().is_empty());
}

#[test]
fn state_machine_generator_uses_integer_corpus_values() {
    let tool = tool_with_schema(
        "count",
        json!({
            "type": "object",
            "properties": {
                "count": { "type": "integer" }
            },
            "required": ["count"]
        }),
    );
    let config = StateMachineConfig::default().with_seed_numbers(vec![Number::from(7)]);
    let mut corpus = ValueCorpus::default();
    corpus.seed_numbers(config.seed_numbers.clone());
    let invocation = draw_once(|tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
            .expect("draw")
            .expect("callable")
    });
    let args = invocation.arguments.as_ref().expect("args");
    assert_eq!(args.get("count"), Some(&json!(7)));
}

#[test]
fn state_machine_generator_returns_empty_when_no_callable_tools() {
    let corpus = ValueCorpus::default();
    let invocation = draw_once(|tc| {
        draw_invocation_plan_from_corpus(tc, &[], None, &corpus, false).expect("draw")
    });
    assert!(invocation.is_none());
}

#[test]
fn state_machine_generator_returns_transitions_when_callable() {
    let tool = tool_with_schema("echo", json!({ "type": "object", "properties": {} }));
    let corpus = ValueCorpus::default();
    let plan = draw_once(|tc| {
        draw_invocation_plan_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
            .expect("draw")
    });
    assert!(plan.is_some());
}

#[test]
fn state_machine_generator_supports_kev_schema_without_seeds() {
    let schema: JsonValue = serde_json::from_str(include_str!(
        "../../tests/fixtures/kev_get_related_cves_schema.json"
    ))
    .expect("schema json");
    let tool = tool_with_schema("get_related_cves", schema);
    let config = StateMachineConfig::default();
    let corpus = ValueCorpus::default();
    let invocation = draw_once(|tc| {
        draw_invocation_from_corpus(
            tc,
            std::slice::from_ref(&tool),
            None,
            &corpus,
            config.lenient_sourcing,
        )
        .expect("invocation")
        .expect("callable")
    });
    let args = invocation.arguments.as_ref().expect("arguments");
    assert!(args.contains_key("vendor") || args.contains_key("product"));
}

#[test]
fn invocation_from_corpus_returns_error_when_predicate_rejects_all() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"]
        }),
    );
    let predicate: ToolPredicate = Arc::new(|_name, _input| false);
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);

    let error = draw_once(|tc| {
        draw_invocation_from_corpus(
            tc,
            std::slice::from_ref(&tool),
            Some(&predicate),
            &corpus,
            false,
        )
        .expect_err("error")
    });
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

#[test]
fn corpus_mines_text_tokens_into_numbers_and_strings() {
    let mut corpus = ValueCorpus::default();

    corpus.mine_text("alpha 1 -2 3.5 +4");

    assert_eq!(corpus.strings(), &["alpha".to_string()]);
    assert_eq!(
        corpus.numbers(),
        &[
            Number::from(1),
            Number::from(-2),
            number(3.5),
            Number::from(4)
        ]
    );
    assert_eq!(corpus.integers(), &[1, -2, 4]);
}

#[test]
fn corpus_mines_text_tokens_from_arrays() {
    let mut corpus = ValueCorpus::default();

    corpus.mine_text_from_value(&json!(["alpha 1", {"nested": "beta 2", "other": "gamma 3"}]));

    assert!(corpus.strings().contains(&"alpha".to_string()));
    assert!(corpus.strings().contains(&"beta".to_string()));
    assert!(corpus.strings().contains(&"gamma".to_string()));
    assert!(corpus.numbers().contains(&Number::from(1)));
    assert!(corpus.numbers().contains(&Number::from(2)));
    assert!(corpus.numbers().contains(&Number::from(3)));
}
