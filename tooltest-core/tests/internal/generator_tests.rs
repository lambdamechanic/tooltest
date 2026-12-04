use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::generator::{
    decode_pointer_segment, draw_invocation, draw_invocation_from_corpus, draw_invocation_sequence,
    path_from_pointer, schema_violations, Constraint, ConstraintKind, InvocationError, PathSegment,
    PreparedTool, SchemaRegexIndex, ValueCorpus,
};
use crate::{JsonObject, StateMachineConfig, ToolPredicate};
use hegel::generators as gs;
use hegel::{Database, HealthCheck, Hegel, Phase, Settings, TestCase, Verbosity};
use jsonschema::draft202012;
use nonempty::nonempty;
use rmcp::model::Tool;
use serde_json::json;
use serde_json::Value as JsonValue;

fn hegel_settings(cases: u64) -> Settings {
    Settings::new()
        .test_cases(cases)
        .seed(Some(0))
        .database(Database::Disabled)
        .print_blob(false)
        .verbosity(Verbosity::Quiet)
        .suppress_health_check(HealthCheck::all())
        .phases([Phase::Generate])
}

fn draw_once<T: Send + 'static>(mut f: impl FnMut(&TestCase) -> T) -> T {
    let result = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&result);
    Hegel::new(move |tc: TestCase| {
        *slot.lock().expect("result lock") = Some(f(&tc));
    })
    .settings(hegel_settings(1))
    .run();
    let drawn = result
        .lock()
        .expect("result lock")
        .take()
        .expect("drawn value");
    drawn
}

fn draw_many<T: Send + 'static>(count: usize, mut f: impl FnMut(&TestCase) -> T) -> Vec<T> {
    let values = Arc::new(Mutex::new(Vec::with_capacity(count)));
    let slot = Arc::clone(&values);
    Hegel::new(move |tc: TestCase| {
        let value = f(&tc);
        slot.lock().expect("values lock").push(value);
    })
    .settings(hegel_settings(count as u64))
    .run();
    let drawn = std::mem::take(&mut *values.lock().expect("values lock"));
    drawn
}

fn tool_with_schema(name: &str, schema: JsonObject) -> PreparedTool {
    PreparedTool::new(Tool {
        name: name.to_string().into(),
        title: None,
        description: None,
        input_schema: Arc::new(schema),
        output_schema: None,
        annotations: None,
        icons: None,
        meta: None,
    })
}

fn tool_with_schema_value(name: &str, schema: serde_json::Value) -> PreparedTool {
    tool_with_schema(name, schema.as_object().cloned().expect("schema object"))
}

fn schema_violations_for(schema: &JsonObject, value: &JsonValue) -> Vec<Constraint> {
    let patterns = SchemaRegexIndex::from_schema(schema);
    schema_violations(schema, value, &patterns)
}

fn draw_schema_key(tc: &TestCase) -> String {
    tc.draw_silent(
        gs::text()
            .min_size(1)
            .max_size(8)
            .alphabet("abcdefghijklmnopqrstuvwxyz"),
    )
}

fn draw_scalar_json_value(tc: &TestCase) -> JsonValue {
    match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(2)) {
        0 => JsonValue::Bool(tc.draw_silent(gs::booleans())),
        1 => JsonValue::from(tc.draw_silent(gs::integers::<i64>())),
        _ => JsonValue::String(draw_schema_key(tc)),
    }
}

fn draw_schema_leaf(tc: &TestCase) -> JsonValue {
    match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(9)) {
        0 => json!({ "type": "string" }),
        1 => json!({ "type": "string", "minLength": 1, "maxLength": 4 }),
        2 => json!({ "type": "string", "minLength": 1, "maxLength": 4, "pattern": "a+" }),
        3 => json!({ "type": "number" }),
        4 => json!({ "type": "number", "minimum": 0.0, "maximum": 10.0 }),
        5 => json!({ "type": "integer" }),
        6 => json!({ "type": "integer", "minimum": -3.0, "maximum": 3.0 }),
        7 => json!({ "type": "boolean" }),
        8 => json!({ "const": draw_scalar_json_value(tc) }),
        _ => {
            let count = tc.draw_silent(gs::integers::<usize>().min_value(1).max_value(4));
            let values: Vec<JsonValue> = (0..count).map(|_| draw_scalar_json_value(tc)).collect();
            json!({ "enum": values })
        }
    }
}

fn draw_schema_object_with_required(
    tc: &TestCase,
    properties: BTreeMap<String, JsonValue>,
) -> JsonValue {
    let keys: Vec<String> = properties.keys().cloned().collect();
    let mut required = Vec::new();
    for key in &keys {
        if tc.draw_silent(gs::booleans()) {
            required.push(key.clone());
        }
    }
    let mut schema = json!({ "type": "object", "properties": properties });
    if !required.is_empty() {
        schema
            .as_object_mut()
            .expect("schema object")
            .insert("required".to_string(), json!(required));
    }
    schema
}

fn draw_schema_value(tc: &TestCase, depth: usize) -> JsonValue {
    if depth == 0 || tc.draw_silent(gs::booleans()) {
        return draw_schema_leaf(tc);
    }
    if tc.draw_silent(gs::booleans()) {
        let count = tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(4));
        let mut properties = BTreeMap::new();
        for _ in 0..count {
            let key = draw_schema_key(tc);
            let value = draw_schema_value(tc, depth - 1);
            properties.insert(key, value);
        }
        draw_schema_object_with_required(tc, properties)
    } else {
        let items = draw_schema_value(tc, depth - 1);
        match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(2)) {
            0 => json!({ "type": "array", "items": items }),
            1 => json!({
                "type": "array",
                "items": items,
                "minItems": 1,
                "maxItems": 3
            }),
            _ => json!({
                "type": "array",
                "items": items,
                "minItems": 0,
                "maxItems": 0
            }),
        }
    }
}

fn draw_schema(tc: &TestCase) -> JsonValue {
    let count = tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(4));
    let mut properties = BTreeMap::new();
    for _ in 0..count {
        let key = draw_schema_key(tc);
        let value = draw_schema_value(tc, 2);
        properties.insert(key, value);
    }
    draw_schema_object_with_required(tc, properties)
}

#[test]
fn invocation_strategy_errors_on_empty_tools() {
    let error = draw_once(|tc| draw_invocation(tc, &[], None).expect_err("no tools"));
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

#[test]
fn invocation_strategy_builds_arguments_from_schema() {
    let schema = json!({
        "type": "object",
        "properties": {
            "query": { "const": "hello" },
            "required": { "const": "present" }
        }
    })
    .as_object()
    .cloned()
    .expect("schema object");
    let schema = {
        let mut schema = schema;
        schema.insert("required".to_string(), json!(["required"]));
        schema
    };
    let tool = tool_with_schema("search", schema);
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    assert_eq!(invocation.name.as_ref(), "search");
    let args = invocation.arguments.expect("arguments");
    assert_eq!(args.get("query"), Some(&json!("hello")));
    assert_eq!(args.get("required"), Some(&json!("present")));
}

#[test]
fn invocation_strategy_respects_oneof_required_properties() {
    let tool = tool_with_schema_value(
        "related",
        json!({
            "type": "object",
            "properties": {
                "vendor": { "type": "string" },
                "product": { "type": "string" }
            },
            "oneOf": [
                { "required": ["vendor"] },
                { "required": ["product"] }
            ]
        }),
    );
    let samples = draw_many(32, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    for invocation in samples {
        let args = invocation.arguments.expect("arguments");
        assert!(
            args.contains_key("vendor") || args.contains_key("product"),
            "expected vendor or product"
        );
        assert!(!args.is_empty(), "expected non-empty arguments");
    }
}

#[test]
fn state_machine_invocation_strategy_respects_oneof_required_properties() {
    let tool = tool_with_schema_value(
        "related",
        json!({
            "type": "object",
            "properties": {
                "vendor": { "type": "string" },
                "product": { "type": "string" }
            },
            "oneOf": [
                { "required": ["vendor"] },
                { "required": ["product"] }
            ]
        }),
    );
    let config = StateMachineConfig {
        seed_strings: vec!["acme".to_string(), "widget".to_string()],
        ..Default::default()
    };
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(config.seed_strings.clone());
    let invocation = draw_once(|tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
            .expect("draw")
            .expect("callable")
    });
    let args = invocation.arguments.expect("arguments");
    assert!(
        args.contains_key("vendor") || args.contains_key("product"),
        "expected vendor or product"
    );
    assert!(!args.is_empty(), "expected non-empty arguments");
}

#[test]
fn invocation_strategy_resolves_ref_in_items_schema() {
    let tool = tool_with_schema_value(
        "related",
        json!({
            "type": "object",
            "$defs": {
                "relatedField": {
                    "type": "string",
                    "enum": ["cveID", "vendorProject"]
                }
            },
            "properties": {
                "fields": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "$ref": "#/$defs/relatedField" }
                }
            },
            "required": ["fields"]
        }),
    );
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    let fields = args
        .get("fields")
        .and_then(JsonValue::as_array)
        .expect("fields array");
    assert!(!fields.is_empty());
    for field in fields {
        let value = field.as_str().expect("field string");
        assert!(matches!(value, "cveID" | "vendorProject"));
    }
}

#[test]
fn invocation_strategy_generates_for_kev_related_cves_schema() {
    let schema: JsonValue = serde_json::from_str(include_str!(
        "../../tests/fixtures/kev_get_related_cves_schema.json"
    ))
    .expect("schema json");
    let tool = tool_with_schema_value("get_related_cves", schema);
    let samples = draw_many(32, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    for invocation in samples {
        let args = invocation.arguments.expect("arguments");
        assert!(args.contains_key("vendor") || args.contains_key("product"));
    }
}

#[test]
fn invocation_strategy_applies_predicate() {
    let schema = json!({
        "type": "object",
        "properties": {
            "flag": { "const": true }
        }
    })
    .as_object()
    .cloned()
    .expect("schema object");
    let schema = {
        let mut schema = schema;
        schema.insert("required".to_string(), json!(["flag"]));
        schema
    };
    let tool = tool_with_schema("toggle", schema);
    let predicate: ToolPredicate =
        Arc::new(|name, input| name == "toggle" && input.get("flag") == Some(&json!(true)));
    let invocation = draw_once(|tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), Some(&predicate)).expect("invocation")
    });
    assert_eq!(invocation.name.as_ref(), "toggle");
    let args = invocation.arguments.expect("arguments");
    assert_eq!(args.get("flag"), Some(&json!(true)));
}

#[test]
fn invocation_strategy_respects_min_length() {
    let tool = tool_with_schema_value(
        "short",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "minLength": 5 }
            }
        }),
    );
    let samples = draw_many(64, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    let all_long_enough = samples.iter().all(|invocation| {
        invocation
            .arguments
            .as_ref()
            .and_then(|args| args.get("value"))
            .and_then(JsonValue::as_str)
            .is_some_and(|value| value.chars().count() >= 5)
    });
    assert!(all_long_enough, "expected all values to satisfy minLength");
}

#[test]
fn invocation_strategy_respects_max_length() {
    let tool = tool_with_schema_value(
        "long",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "maxLength": 3 }
            }
        }),
    );
    let samples = draw_many(64, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    let all_short_enough = samples.iter().all(|invocation| {
        invocation
            .arguments
            .as_ref()
            .and_then(|args| args.get("value"))
            .and_then(JsonValue::as_str)
            .is_some_and(|value| value.chars().count() <= 3)
    });
    assert!(all_short_enough, "expected all values to satisfy maxLength");
}

#[test]
fn invocation_strategy_respects_pattern() {
    let tool = tool_with_schema_value(
        "pattern",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "pattern": "a+" }
            }
        }),
    );
    let regex = regex::Regex::new("a+").expect("regex");
    let samples = draw_many(64, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    let all_match = samples.iter().all(|invocation| {
        invocation
            .arguments
            .as_ref()
            .and_then(|args| args.get("value"))
            .and_then(JsonValue::as_str)
            .is_some_and(|value| regex.is_match(value))
    });
    assert!(all_match, "expected all values to satisfy pattern");
}

#[test]
fn invocation_strategy_errors_on_invalid_string_length_bounds() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "minLength": 3, "maxLength": 1 }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(reason, "maxLength must be >= minLength");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_allows_anchored_pattern() {
    let tool = tool_with_schema_value(
        "anchored",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "pattern": "^a+$" }
            }
        }),
    );
    let regex = regex::Regex::new("^a+$").expect("regex");
    let samples = draw_many(32, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    let all_match = samples.iter().all(|invocation| {
        invocation
            .arguments
            .as_ref()
            .and_then(|args| args.get("value"))
            .and_then(JsonValue::as_str)
            .is_some_and(|value| regex.is_match(value))
    });
    assert!(all_match, "expected all values to satisfy anchored pattern");
}

#[test]
fn invocation_strategy_errors_on_boundary_pattern() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "pattern": "\\bfoo\\b" }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert!(reason.contains("word boundary"));
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_respects_number_bounds() {
    let tool = tool_with_schema_value(
        "bounded",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "number", "minimum": 2.0, "maximum": 3.0 }
            }
        }),
    );
    let samples = draw_many(64, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    let all_in_range = samples.iter().all(|invocation| {
        invocation
            .arguments
            .as_ref()
            .and_then(|args| args.get("value"))
            .and_then(JsonValue::as_f64)
            .is_some_and(|value| (2.0..=3.0).contains(&value))
    });
    assert!(all_in_range, "expected all values to satisfy number bounds");
}

#[test]
fn invocation_strategy_errors_on_invalid_number_bounds() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "number", "minimum": 5.0, "maximum": 1.0 }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(reason, "maximum must be >= minimum");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_invalid_integer_bounds() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "integer", "minimum": 5.0, "maximum": 1.0 }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(reason, "maximum must be >= minimum");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_respects_array_bounds() {
    let tool = tool_with_schema_value(
        "bounded",
        json!({
            "type": "object",
            "properties": {
                "value": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 2,
                    "items": { "type": "boolean" }
                }
            }
        }),
    );
    let samples = draw_many(64, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    let all_in_range = samples.iter().all(|invocation| {
        invocation
            .arguments
            .as_ref()
            .and_then(|args| args.get("value"))
            .and_then(JsonValue::as_array)
            .is_some_and(|items| !items.is_empty() && items.len() <= 2)
    });
    assert!(all_in_range, "expected all values to satisfy array bounds");
}

#[test]
fn invocation_strategy_errors_on_invalid_array_bounds() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "value": {
                    "type": "array",
                    "minItems": 2,
                    "maxItems": 1,
                    "items": { "type": "boolean" }
                }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(reason, "maxItems must be >= minItems");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_required_unknown_property() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "required": ["missing"],
            "properties": {
                "present": { "type": "string" }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(
                reason,
                "inputSchema required must reference known properties"
            );
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_required_without_properties() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "required": ["missing"]
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(
                reason,
                "inputSchema required must be empty when no properties exist"
            );
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_nested_required_unknown_property() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "nested": {
                    "type": "object",
                    "required": ["missing"],
                    "properties": { "present": { "type": "string" } }
                }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(reason, "required must reference known properties");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_nested_required_without_properties() {
    let tool = tool_with_schema_value(
        "invalid",
        json!({
            "type": "object",
            "properties": {
                "nested": {
                    "type": "object",
                    "required": ["missing"]
                }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "invalid");
            assert_eq!(reason, "required must be empty when no properties exist");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_allows_nested_empty_required_without_properties() {
    let tool = tool_with_schema_value(
        "valid",
        json!({
            "type": "object",
            "properties": {
                "nested": {
                    "type": "object",
                    "required": []
                }
            }
        }),
    );
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    assert!(matches!(args.get("nested"), Some(JsonValue::Object(_))));
}

#[test]
fn invocation_strategy_rejects_non_object_schema() {
    let tool = tool_with_schema_value("bad", json!({ "type": "string" }));
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "inputSchema type must be object, got string");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_generates_values_matching_schema() {
    Hegel::new(|tc: TestCase| {
        let schema = draw_schema(&tc);
        let schema_object = schema.as_object().cloned().expect("schema object");
        let tool = tool_with_schema("generated", schema_object);
        let validator = draft202012::new(&schema).expect("schema compile");

        let properties = schema
            .get("properties")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();

        for _ in 0..8 {
            let invocation =
                draw_invocation(&tc, std::slice::from_ref(&tool), None).expect("invocation");
            let args = invocation.arguments.expect("arguments");
            for key in properties.keys() {
                assert!(args.contains_key(key));
            }
            let instance = JsonValue::Object(args);
            assert!(validator.validate(&instance).is_ok());
        }
    })
    .settings(hegel_settings(32))
    .run();
}

#[test]
fn invocation_strategy_errors_on_missing_type() {
    let tool = tool_with_schema_value("missing", json!({ "properties": {} }));
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "missing");
            assert_eq!(reason, "inputSchema missing type");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_non_string_type() {
    let tool = tool_with_schema_value("bad", json!({ "type": 5 }));
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "inputSchema type must be a string");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_properties_not_object() {
    let tool = tool_with_schema_value("bad", json!({ "type": "object", "properties": [] }));
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "inputSchema properties must be an object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_property_schema_not_object() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": 5
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "property 'value' schema must be an object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_enum_empty() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "enum": [] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "enum must include at least one value");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_error_formats_messages() {
    let message = InvocationError::NoEligibleTools.to_string();
    assert_eq!(message, "no eligible tools to generate");

    let message = InvocationError::UnsupportedSchema {
        tool: "echo".to_string(),
        reason: "bad".to_string(),
    }
    .to_string();
    assert_eq!(message, "unsupported schema for tool 'echo': bad");
}

#[test]
fn invocation_error_exposes_no_source() {
    let error = InvocationError::NoEligibleTools;
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
fn invocation_strategy_errors_on_property_missing_type() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": {}
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "schema type must be a string or array of strings");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_array_missing_items() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "items": { "type": "array" }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "array schema must include object-valued items");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_array_items_not_object() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "items": { "type": "array", "items": [] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "array schema must include object-valued items");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_supports_scalar_types_and_structures() {
    let tool = tool_with_schema_value(
        "mixed",
        json!({
            "type": "object",
            "properties": {
                "fixed": { "const": "value" },
                "choice": { "enum": ["a", "b"] },
                "text": { "type": "string" },
                "num": { "type": "number" },
                "int": { "type": "integer" },
                "flag": { "type": "boolean" },
                "empty": { "type": "null" },
                "list": { "type": "array", "items": { "const": 2 } },
                "object": { "type": "object", "properties": { "inner": { "const": true } } },
                "map": { "type": "object" }
            }
        }),
    );
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    assert_eq!(args.get("fixed"), Some(&json!("value")));
    assert!(matches!(args.get("choice"), Some(JsonValue::String(_))));
    assert!(matches!(args.get("text"), Some(JsonValue::String(_))));
    assert!(matches!(args.get("num"), Some(JsonValue::Number(_))));
    assert!(matches!(args.get("int"), Some(JsonValue::Number(_))));
    assert!(matches!(args.get("flag"), Some(JsonValue::Bool(_))));
    assert!(matches!(args.get("empty"), Some(JsonValue::Null)));
    assert!(matches!(args.get("list"), Some(JsonValue::Array(_))));
    assert!(matches!(args.get("object"), Some(JsonValue::Object(_))));
    assert!(matches!(args.get("map"), Some(JsonValue::Object(_))));
}

#[test]
fn invocation_strategy_supports_anyof_union() {
    let tool = tool_with_schema_value(
        "union",
        json!({
            "type": "object",
            "properties": {
                "value": {
                    "anyOf": [
                        { "type": "string", "minLength": 2 },
                        { "type": "number", "minimum": 2.0 }
                    ]
                }
            }
        }),
    );
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    let value = args.get("value").expect("value");
    let schema = json!({
        "anyOf": [
            { "type": "string", "minLength": 2 },
            { "type": "number", "minimum": 2.0 }
        ]
    });
    let validator = draft202012::new(&schema).expect("schema compile");
    assert!(validator.validate(value).is_ok());
}

#[test]
fn invocation_strategy_supports_oneof_union() {
    let tool = tool_with_schema_value(
        "union",
        json!({
            "type": "object",
            "properties": {
                "value": {
                    "oneOf": [
                        { "type": "string", "minLength": 2 },
                        { "type": "number", "minimum": 2.0 }
                    ]
                }
            }
        }),
    );
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    let value = args.get("value").expect("value");
    let schema = json!({
        "oneOf": [
            { "type": "string", "minLength": 2 },
            { "type": "number", "minimum": 2.0 }
        ]
    });
    let validator = draft202012::new(&schema).expect("schema compile");
    assert!(validator.validate(value).is_ok());
}

#[test]
fn invocation_strategy_supports_nullable_type_union() {
    let tool = tool_with_schema_value(
        "nullable",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": ["string", "null"], "minLength": 1 }
            }
        }),
    );
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    let value = args.get("value").expect("value");
    let schema = json!({ "type": ["string", "null"], "minLength": 1 });
    let validator = draft202012::new(&schema).expect("schema compile");
    assert!(validator.validate(value).is_ok());
}

#[test]
fn invocation_strategy_defaults_to_empty_object_when_no_properties() {
    let tool = tool_with_schema_value("empty", json!({ "type": "object" }));
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    assert!(args.is_empty());
}

#[test]
fn invocation_strategy_allows_empty_required_without_properties() {
    let tool = tool_with_schema_value("empty", json!({ "type": "object", "required": [] }));
    let invocation =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation"));
    let args = invocation.arguments.expect("arguments");
    assert!(args.is_empty());
}

#[test]
fn invocation_sequence_strategy_generates_in_range() {
    let tool = tool_with_schema_value(
        "echo",
        json!({
            "type": "object",
            "properties": { "value": { "const": "ok" } }
        }),
    );
    let sequence = draw_once(|tc| {
        draw_invocation_sequence(tc, std::slice::from_ref(&tool), None, 1..=3).expect("sequence")
    });
    assert!((1..=3).contains(&sequence.len()));
}

#[test]
fn invocation_sequence_strategy_errors_on_empty_tools() {
    let error = draw_once(|tc| draw_invocation_sequence(tc, &[], None, 1..=1).expect_err("error"));
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

#[test]
fn invocation_strategy_errors_on_nested_property_schema_not_object() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "nested": {
                    "type": "object",
                    "properties": {
                        "bad": 3
                    }
                }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "property 'bad' schema must be an object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_nested_property_missing_type() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "nested": {
                    "type": "object",
                    "properties": {
                        "value": {}
                    }
                }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "schema type must be a string or array of strings");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_unsupported_schema_type() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "unknown" }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "unsupported schema type 'unknown'");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_anyof_empty() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "anyOf": [] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "anyOf must include at least one schema object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_oneof_empty() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "oneOf": [] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "oneOf must include at least one schema object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_anyof_non_object_branch() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "anyOf": ["nope"] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "anyOf[0] schema must be an object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_oneof_non_object_branch() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "oneOf": ["nope"] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "oneOf[0] schema must be an object");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_anyof_branch_invalid_type() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": {
                    "anyOf": [
                        { "type": "string" },
                        { "type": "unknown" }
                    ]
                }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "unsupported schema type 'unknown'");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_empty_type_union() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": [] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "schema type array must include at least one string");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_array_items_missing_type() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "list": { "type": "array", "items": {} }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(reason, "schema type must be a string or array of strings");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_errors_on_type_union_non_string() {
    let tool = tool_with_schema_value(
        "bad",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": ["string", 5] }
            }
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "bad");
            assert_eq!(
                reason,
                "schema type array must contain strings; found 5 at 1"
            );
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn invocation_strategy_rejects_inputs_when_predicate_fails() {
    let tool = tool_with_schema_value(
        "reject",
        json!({
            "type": "object",
            "properties": {
                "value": { "const": "nope" }
            }
        }),
    );
    let predicate: ToolPredicate = Arc::new(|_, _| false);
    let error = draw_once(|tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), Some(&predicate)).expect_err("error")
    });
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

#[test]
fn draw_invocation_uses_ascii_regex_semantics_for_digit_and_word() {
    let schema = json!({
        "type": "object",
        "properties": {
            "cve": { "type": "string", "pattern": "^CVE-\\d{4}-\\d{4,}$", "maxLength": 20 },
            "word": { "type": "string", "pattern": "^\\w{3,6}$" }
        },
        "required": ["cve", "word"]
    });
    let validator = draft202012::new(&schema).expect("schema compile");
    let tool = tool_with_schema_value("cve_tool", schema);
    let samples = draw_many(32, move |tc| {
        draw_invocation(tc, std::slice::from_ref(&tool), None).expect("invocation")
    });
    for invocation in samples {
        let args = invocation.arguments.expect("arguments");
        let cve = args.get("cve").and_then(JsonValue::as_str).expect("cve");
        let word = args.get("word").and_then(JsonValue::as_str).expect("word");
        assert!(cve.is_ascii(), "expected ASCII CVE string, got {cve:?}");
        assert!(word.is_ascii(), "expected ASCII word string, got {word:?}");
        assert!(validator.validate(&JsonValue::Object(args)).is_ok());
    }
}

#[test]
fn draw_invocation_errors_when_pattern_cannot_satisfy_length_bounds() {
    let tool = tool_with_schema_value(
        "impossible",
        json!({
            "type": "object",
            "properties": {
                "value": { "type": "string", "pattern": "^a$", "minLength": 5, "maxLength": 5 }
            },
            "required": ["value"]
        }),
    );
    let error =
        draw_once(|tc| draw_invocation(tc, std::slice::from_ref(&tool), None).expect_err("error"));
    match error {
        InvocationError::UnsupportedSchema { tool, reason } => {
            assert_eq!(tool, "impossible");
            assert_eq!(reason, "pattern could not satisfy string length bounds");
        }
        _ => panic!("expected UnsupportedSchema"),
    }
}

#[test]
fn schema_violations_detect_constraints() {
    let schema = json!({
        "type": "object",
        "required": ["required"],
        "properties": {
            "const": { "const": "fixed" },
            "enum": { "enum": ["one", "two"] },
            "text": { "type": "string", "minLength": 2, "maxLength": 0, "pattern": "^a+$" },
            "number": { "type": "number", "minimum": 6.0, "maximum": 4.0 },
            "list": { "type": "array", "minItems": 2, "maxItems": 0, "items": { "type": "string", "minLength": 2 } }
        }
    });

    let value = json!({
        "const": "bad",
        "enum": "three",
        "text": "b",
        "number": 5,
        "list": ["x"]
    });

    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Const(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Enum(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MinLength(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MaxLength(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Pattern(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Minimum(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Maximum(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MinItems(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MaxItems(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Required(_))));
}

#[test]
fn schema_violations_reports_enum_bounds_and_required() {
    let schema = json!({
        "type": "object",
        "required": ["required"],
        "properties": {
            "required": { "type": "string" },
            "enum": { "enum": ["one", "two"] },
            "min": { "type": "number", "minimum": 2.0 },
            "max": { "type": "number", "maximum": 2.0 }
        }
    });
    let value = json!({
        "enum": "three",
        "min": 1.0,
        "max": 3.0
    });

    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Enum(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Minimum(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Maximum(_))));
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Required(_))));
}

#[test]
fn schema_violations_accepts_matching_string_constraints() {
    let schema = json!({
        "type": "object",
        "properties": {
            "text": { "type": "string", "minLength": 1, "maxLength": 3, "pattern": "^a+$" }
        }
    });
    let value = json!({ "text": "aa" });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MinLength(_))));
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MaxLength(_))));
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Pattern(_))));
}

#[test]
fn schema_violations_accepts_number_bounds() {
    let schema = json!({
        "type": "object",
        "properties": {
            "number": { "type": "number", "minimum": 1.0, "maximum": 10.0 }
        }
    });
    let value = json!({ "number": 5.0 });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Minimum(_))));
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Maximum(_))));
}

#[test]
fn schema_violations_accepts_array_bounds() {
    let schema = json!({
        "type": "object",
        "properties": {
            "list": { "type": "array", "minItems": 1, "maxItems": 3 }
        }
    });
    let value = json!({ "list": [1, 2] });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MinItems(_))));
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MaxItems(_))));
}

#[test]
fn schema_violations_accepts_required_present() {
    let schema = json!({
        "type": "object",
        "required": ["required"],
        "properties": {
            "required": { "type": "string" }
        }
    });
    let value = json!({ "required": "ok" });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Required(_))));
}

#[test]
fn schema_violations_accepts_anyof_branch() {
    let schema = json!({
        "anyOf": [
            { "type": "string", "minLength": 2 },
            { "type": "number", "minimum": 5.0 }
        ]
    });
    let string_ok = json!("ok");
    let number_ok = json!(6.0);
    assert!(
        schema_violations_for(schema.as_object().expect("schema object"), &string_ok).is_empty()
    );
    assert!(
        schema_violations_for(schema.as_object().expect("schema object"), &number_ok).is_empty()
    );
}

#[test]
fn schema_violations_accepts_oneof_branch() {
    let schema = json!({
        "oneOf": [
            { "type": "string", "minLength": 2 },
            { "type": "number", "minimum": 5.0 }
        ]
    });
    let string_ok = json!("ok");
    let number_ok = json!(6.0);
    assert!(
        schema_violations_for(schema.as_object().expect("schema object"), &string_ok).is_empty()
    );
    assert!(
        schema_violations_for(schema.as_object().expect("schema object"), &number_ok).is_empty()
    );
}

#[test]
fn schema_violations_reports_anyof_base_constraints() {
    let schema = json!({
        "anyOf": [
            { "type": "string" },
            { "type": "number" }
        ],
        "maxLength": 2
    });
    let value = json!("toolong");
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MaxLength(2))));
}

#[test]
fn schema_violations_reports_oneof_base_constraints() {
    let schema = json!({
        "oneOf": [
            { "type": "string" },
            { "type": "number" }
        ],
        "maxLength": 1
    });
    let value = json!("toolong");
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::MaxLength(1))));
}

#[test]
fn schema_violations_reports_type_union_miss() {
    let schema = json!({ "type": ["string", "number"], "minLength": 2 });
    let value = json!(true);
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations.is_empty());
}

#[test]
fn schema_violations_rejects_anyof_miss() {
    let schema = json!({
        "anyOf": [
            { "type": "string", "minLength": 4 },
            { "type": "number", "minimum": 10.0 }
        ]
    });
    let value = json!("no");
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations.is_empty());
}

#[test]
fn schema_violations_rejects_oneof_miss() {
    let schema = json!({
        "oneOf": [
            { "type": "string", "minLength": 2 },
            { "type": "number", "minimum": 3.0 }
        ]
    });
    let value = json!(true);
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Type(_))));
}

#[test]
fn schema_violations_rejects_oneof_multiple_matches() {
    let schema = json!({
        "oneOf": [
            { "type": "string", "minLength": 2 },
            { "type": "string", "pattern": "^a+$" }
        ]
    });
    let value = json!("aa");
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::OneOfMatches(2))));
}

#[test]
fn schema_violations_accepts_nullable_type_union() {
    let schema = json!({ "type": ["string", "null"], "minLength": 2 });
    let value = json!(null);
    assert!(schema_violations_for(schema.as_object().expect("schema object"), &value).is_empty());
}

#[test]
fn schema_violations_accepts_const_and_enum() {
    let schema = json!({
        "type": "object",
        "properties": {
            "const": { "const": "fixed" },
            "enum": { "enum": ["a", "b"] }
        }
    });
    let value = json!({
        "const": "fixed",
        "enum": "a"
    });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Const(_))));
    assert!(!violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Enum(_))));
}

#[test]
fn schema_violations_skips_non_object_property_schema() {
    let schema = json!({
        "type": "object",
        "properties": {
            "bad": 3
        }
    });
    let value = json!({ "bad": "x" });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(!violations
        .iter()
        .any(|violation| { violation.path == nonempty![PathSegment::Key("bad".to_string())] }));
}

#[test]
fn schema_violations_covers_type_matching() {
    let cases = vec![
        ("string", json!("text")),
        ("number", json!(1.2)),
        ("integer", json!(1)),
        ("integer", json!(u64::MAX)),
        ("boolean", json!(true)),
        ("array", json!([1])),
        ("object", json!({})),
        ("null", json!(null)),
        ("unknown", json!(null)),
    ];

    for (schema_type, value) in cases {
        let schema = json!({ "type": schema_type });
        let _ = schema_violations_for(schema.as_object().expect("schema object"), &value);
    }
}

#[test]
fn schema_violations_handles_invalid_pattern() {
    let schema = json!({
        "type": "object",
        "properties": { "value": { "type": "string", "pattern": "[" } }
    });
    let value = json!({ "value": "text" });
    let violations = schema_violations_for(schema.as_object().expect("schema object"), &value);
    assert!(violations
        .iter()
        .any(|violation| matches!(violation.kind, ConstraintKind::Pattern(_))));
}

#[test]
fn decode_pointer_segment_handles_escapes() {
    let input = std::hint::black_box("a~1b");
    assert_eq!(decode_pointer_segment(input), "a/b");
    let input = std::hint::black_box("a~0b");
    assert_eq!(decode_pointer_segment(input), "a~b");
    let input = std::hint::black_box("a~2b");
    assert_eq!(decode_pointer_segment(input), "a~2b");
    let input = std::hint::black_box("a~");
    assert_eq!(decode_pointer_segment(input), "a~");
}

#[test]
fn path_from_pointer_decodes_indices_and_keys() {
    let path = path_from_pointer("/items/0/a~1b/a~0b");
    assert_eq!(
        path,
        vec![
            PathSegment::Key("items".to_string()),
            PathSegment::Index(0),
            PathSegment::Key("a/b".to_string()),
            PathSegment::Key("a~b".to_string())
        ]
    );
}

#[test]
fn path_from_pointer_empty_returns_empty_vec() {
    let path = path_from_pointer("");
    assert!(path.is_empty());
}

#[test]
fn schema_violations_skips_missing_property_values() {
    let schema = json!({
        "type": "object",
        "properties": {
            "present": { "type": "string", "minLength": 2 },
            "missing": { "type": "string", "minLength": 2 }
        }
    });
    let value = json!({ "present": "ok" });
    let _ = schema_violations_for(schema.as_object().expect("schema object"), &value);
}
