use super::*;
use regex_syntax::hir::{Class, ClassUnicode, Hir, Repetition};
use regex_syntax::ParserBuilder;
use rmcp::model::Tool;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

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

fn draw_with_seed<T: Send + 'static>(
    seed: u64,
    f: impl Fn(&TestCase) -> T + Send + Sync + 'static,
) -> T {
    let slot = Arc::new(std::sync::Mutex::new(None));
    let out = Arc::clone(&slot);
    let settings = hegel::Settings::new()
        .test_cases(1)
        .seed(Some(seed))
        .database(hegel::Database::Disabled)
        .print_blob(false)
        .verbosity(hegel::Verbosity::Quiet)
        .suppress_health_check(hegel::HealthCheck::all())
        .phases([hegel::Phase::Generate]);
    hegel::Hegel::new(move |tc: TestCase| {
        *out.lock().expect("draw lock") = Some(f(&tc));
    })
    .settings(settings)
    .run();
    let drawn = slot.lock().expect("draw lock").take().expect("drawn value");
    drawn
}

fn draw_once<T: Send + 'static>(f: impl Fn(&TestCase) -> T + Send + Sync + 'static) -> T {
    draw_with_seed(0, f)
}

#[test]
fn draw_invocation_plan_from_corpus_returns_none_without_tools() {
    let corpus = ValueCorpus::default();
    let plan = draw_once(move |tc| draw_invocation_plan_from_corpus(tc, &[], None, &corpus, false))
        .expect("plan result");
    assert!(plan.is_none());
}

#[test]
fn draw_invocation_from_corpus_returns_some_for_accepted_values() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": {}
        }),
    );
    let corpus = ValueCorpus::default();
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    assert_eq!(invocation.name.as_ref(), "echo");
}

#[test]
fn draw_invocation_plan_from_corpus_returns_no_eligible_when_predicate_rejects_all() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": {}
        }),
    );
    let predicate: ToolPredicate = Arc::new(|_name, _input| false);
    let corpus = ValueCorpus::default();
    let error = draw_once(move |tc| {
        draw_invocation_plan_from_corpus(
            tc,
            std::slice::from_ref(&tool),
            Some(&predicate),
            &corpus,
            false,
        )
    })
    .expect_err("no eligible tools");
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

fn outcome_is_missing_required(outcome: &PropertyOutcome) -> bool {
    matches!(outcome, PropertyOutcome::MissingRequired)
}

fn outcome_is_omit(outcome: &PropertyOutcome) -> bool {
    matches!(outcome, PropertyOutcome::Omit)
}

fn outcome_is_include(outcome: &PropertyOutcome) -> bool {
    matches!(outcome, PropertyOutcome::Include(_))
}

fn assert_unsupported(schema: JsonValue, expected: &str) {
    let tool = tool_with_schema("bad", schema);
    let error = validate_state_machine_tools(&[tool]).expect_err("unsupported schema");
    let message = error.to_string();
    assert!(message.contains(expected));
}

#[test]
fn corpus_walk_value_handles_null_and_bool() {
    let mut corpus = ValueCorpus::default();
    corpus.mine_structured_content(&json!({
        "flag": true,
        "empty": null,
        "values": [false, null]
    }));
    assert!(corpus.strings().contains(&"flag".to_string()));
}

#[test]
fn number_to_i64_handles_u64_and_float_edges() {
    assert_eq!(number_to_i64(&Number::from(5)), Some(5));
    let too_large_u64 = Number::from(i64::MAX as u64 + 1);
    assert_eq!(number_to_i64(&too_large_u64), None);
    let fractional = Number::from_f64(2.5).expect("fractional");
    assert_eq!(number_to_i64(&fractional), None);
    let too_large = Number::from_f64((i64::MAX as f64) * 2.0).expect("large");
    assert_eq!(number_to_i64(&too_large), None);
    let integral = Number::from_f64(3.0).expect("integral");
    assert_eq!(number_to_i64(&integral), Some(3));
}

#[test]
fn validate_state_machine_tools_rejects_invalid_schemas() {
    assert_unsupported(
        json!({ "type": "string" }),
        "inputSchema type must be object",
    );
    assert_unsupported(json!({ "type": 5 }), "inputSchema type must be a string");
    assert_unsupported(json!({}), "inputSchema missing type");
    assert_unsupported(
        json!({
            "type": "object",
            "properties": { "known": { "type": "string" } },
            "required": ["missing"]
        }),
        "inputSchema required must reference known properties",
    );
    assert_unsupported(
        json!({ "type": "object", "required": ["missing"] }),
        "inputSchema required must be empty when no properties exist",
    );
    assert_unsupported(
        json!({
            "type": "object",
            "properties": { "value": "nope" }
        }),
        "property 'value' schema must be an object",
    );
    assert_unsupported(
        json!({
            "type": "object",
            "properties": { "value": { "type": "string", "minLength": 2, "maxLength": 1 } }
        }),
        "property 'value' schema unsupported: maxLength must be >= minLength",
    );
}

#[test]
fn validate_state_machine_tools_handles_empty_properties() {
    let tool = tool_with_schema("empty", json!({ "type": "object", "properties": {} }));
    assert!(validate_state_machine_tools(&[tool]).is_ok());
}

#[test]
fn validate_state_machine_tools_accepts_supported_properties() {
    let tool = tool_with_schema(
        "ok",
        json!({
            "type": "object",
            "properties": { "value": { "type": "string" } }
        }),
    );
    assert!(validate_state_machine_tools(&[tool]).is_ok());
}

#[test]
fn validate_state_machine_tools_accepts_required_properties() {
    let tool = tool_with_schema(
        "ok",
        json!({
            "type": "object",
            "properties": { "value": { "type": "string" } },
            "required": ["value"]
        }),
    );
    assert!(validate_state_machine_tools(&[tool]).is_ok());
}

#[test]
fn validate_state_machine_tools_accepts_empty_required() {
    let tool = tool_with_schema("ok", json!({ "type": "object", "required": [] }));
    assert!(validate_state_machine_tools(&[tool]).is_ok());
}

#[test]
fn validate_state_machine_tools_rejects_missing_required_property() {
    let tool = tool_with_schema(
        "bad",
        json!({
            "type": "object",
            "properties": { "value": { "type": "string" } },
            "required": ["missing"]
        }),
    );
    let error = validate_state_machine_tools(&[tool]).expect_err("error");
    assert!(matches!(
        error,
        InvocationError::UnsupportedSchema { reason, .. }
            if reason.contains("inputSchema required must reference known properties")
    ));
}

#[test]
fn validate_state_machine_tools_rejects_required_without_properties() {
    let tool = tool_with_schema("bad", json!({ "type": "object", "required": ["missing"] }));
    assert!(validate_state_machine_tools(&[tool]).is_err());
}

#[test]
fn validate_state_machine_tools_rejects_invalid_tools() {
    let tool = tool_with_schema(
        "bad",
        json!({
            "type": "object",
            "properties": { "value": "nope" }
        }),
    );
    let result = validate_state_machine_tools(&[tool]);
    assert!(result.is_err());
}

#[test]
fn draw_invocation_plan_from_corpus_returns_none_for_empty_tools_with_predicate() {
    let corpus = ValueCorpus::default();
    let predicate: ToolPredicate = Arc::new(|_name, _input| false);
    let result = draw_once(move |tc| {
        draw_invocation_plan_from_corpus(tc, &[], Some(&predicate), &corpus, false)
    })
    .expect("plan result");
    assert!(result.is_none());
}

#[test]
fn callable_branches_handles_missing_properties() {
    let tool = tool_with_schema("alpha", json!({ "type": "object", "properties": "nope" }));
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());

    let tool = tool_with_schema("beta", json!({ "type": "object", "required": ["missing"] }));
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());

    let tool = tool_with_schema("gamma", json!({ "type": "object" }));
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_some());
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    assert_eq!(invocation.name.as_ref(), "gamma");
    assert_eq!(invocation.arguments, Some(JsonObject::new()));
}

#[test]
fn callable_branches_rejects_required_without_properties() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "required": ["text"]
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());
}

#[test]
fn draw_invocation_from_corpus_accepts_predicate() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"]
        }),
    );
    let predicate: ToolPredicate = Arc::new(|_name, _input| true);
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(
            tc,
            std::slice::from_ref(&tool),
            Some(&predicate),
            &corpus,
            false,
        )
    })
    .expect("invocation result")
    .expect("invocation");
    let args = invocation.arguments.expect("arguments");
    assert_eq!(args.get("text"), Some(&json!("alpha")));
}

#[test]
fn generator_should_hit_valid_paths_with_enough_seeds_but_can_miss() {
    let pdf_tool = tool_with_schema(
        "pdf_tool",
        json!({
            "type": "object",
            "properties": {
                "operation": { "type": "string", "enum": ["extract_text"] },
                "path": { "type": "string" }
            },
            "required": ["operation", "path"]
        }),
    );
    let xlsx_tool = tool_with_schema(
        "xlsx_tool",
        json!({
            "type": "object",
            "properties": {
                "operation": { "type": "string", "enum": ["read_cells"] },
                "path": { "type": "string" }
            },
            "required": ["operation", "path"]
        }),
    );
    let mut corpus = ValueCorpus::default();
    let mut strings: Vec<String> = (0..10).map(|idx| format!("junk-{idx}")).collect();
    strings.push("/tmp/sample.pdf".to_string());
    strings.push("/tmp/FinancialSample.xlsx".to_string());
    strings.push("/tmp/sample.docx".to_string());
    corpus.seed_strings(strings);

    let mut attempts = Vec::new();
    let mut pdf_hits = 0usize;
    let mut xlsx_hits = 0usize;
    for seed in 0..128 {
        let tools = vec![pdf_tool.clone(), xlsx_tool.clone()];
        let corpus_clone = corpus.clone();
        let invocation = draw_with_seed(seed, move |tc| {
            draw_invocation_from_corpus(tc, &tools, None, &corpus_clone, false)
        })
        .expect("invocation")
        .expect("tool invocation");
        let args = invocation.arguments.expect("arguments");
        let path = args.get("path").and_then(JsonValue::as_str).expect("path");
        attempts.push(format!("seed={seed} tool={} path={path}", invocation.name));
        match invocation.name.as_ref() {
            "pdf_tool" if path.ends_with(".pdf") => pdf_hits += 1,
            "xlsx_tool" if path.ends_with(".xlsx") => xlsx_hits += 1,
            "pdf_tool" | "xlsx_tool" => {}
            other => panic!("unexpected tool: {other}"),
        }
    }

    assert!(
        pdf_hits > 0 && xlsx_hits > 0,
        "expected at least one valid path per tool with enough seeds; pdf_hits={pdf_hits} xlsx_hits={xlsx_hits}; attempts={attempts:?}"
    );
}

#[test]
fn callable_branches_rejects_non_object_property_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "count": 5 }
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());
}

#[test]
fn draw_invocation_from_corpus_omits_optional_missing_values() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } }
        }),
    );
    let corpus = ValueCorpus::default();
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    assert_eq!(invocation.arguments, Some(JsonObject::new()));
}

#[test]
fn draw_invocation_from_corpus_falls_back_for_missing_required_values() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"]
        }),
    );
    let corpus = ValueCorpus::default();
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, true)
    })
    .expect("invocation result")
    .expect("invocation");
    let args = invocation.arguments.expect("arguments");
    assert!(args.contains_key("text"));
}

#[test]
fn draw_invocation_from_corpus_rejects_predicate() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": {}
        }),
    );
    let predicate: ToolPredicate = Arc::new(|_name, _input| false);
    let corpus = ValueCorpus::default();
    let error = draw_once(move |tc| {
        draw_invocation_from_corpus(
            tc,
            std::slice::from_ref(&tool),
            Some(&predicate),
            &corpus,
            false,
        )
    })
    .expect_err("no eligible tools");
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

#[test]
fn schema_error_detail_handles_no_eligible_tools() {
    let detail = schema_error_detail(InvocationError::NoEligibleTools);
    assert_eq!(detail, "no eligible tools to generate");
}

#[test]
fn validate_schema_value_rejects_invalid_pattern() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string", "pattern": "(" } }
        }),
    );
    let schema = json!({ "type": "string", "pattern": "(" })
        .as_object()
        .cloned()
        .expect("schema");
    let error = validate_schema_value(&schema, &tool).expect_err("invalid pattern");
    assert!(matches!(
        error,
        InvocationError::UnsupportedSchema { reason, .. }
            if reason.contains("pattern must be a valid regex")
    ));
}

#[test]
fn compile_generation_pattern_rejects_unsupported_repetition() {
    let error = compile_generation_pattern("a{4294967295}").expect_err("unsupported repetition");
    assert!(matches!(
        error,
        PatternGenerationError::Parse(reason) if reason.contains("u32::MAX")
    ));
}

#[test]
fn hir_has_max_repetition_checks_all_hir_variants_and_debug() {
    let max_rep = Hir::repetition(Repetition {
        min: 0,
        max: Some(u32::MAX),
        greedy: true,
        sub: Box::new(Hir::literal(*b"a")),
    });
    assert!(hir_has_max_repetition(&max_rep));
    let nested_alt = Hir::alternation(vec![Hir::literal(*b"b"), max_rep.clone()]);
    assert!(hir_has_max_repetition(&nested_alt));
    let nested_capture = Hir::capture(regex_syntax::hir::Capture {
        index: 1,
        name: None,
        sub: Box::new(max_rep.clone()),
    });
    assert!(hir_has_max_repetition(&nested_capture));
    let nested_concat = Hir::concat(vec![Hir::literal(*b"c"), max_rep]);
    assert!(hir_has_max_repetition(&nested_concat));
    let class_hir = Hir::class(Class::Unicode(ClassUnicode::empty()));
    assert!(!hir_has_max_repetition(&class_hir));

    let bounded_hir = ParserBuilder::new().build().parse("a{1,3}").expect("hir");
    assert!(!hir_has_max_repetition(&bounded_hir));

    let compiled = compile_generation_pattern("[a-z]").expect("compiled");
    let debug = format!("{compiled:?}");
    assert!(debug.contains("CompiledGenerationPattern"));
}

#[test]
fn validate_schema_value_reports_regex_compilation_and_missing_pattern_errors() {
    let pattern = "a";
    let schema = json!({ "type": "string", "pattern": pattern })
        .as_object()
        .cloned()
        .expect("schema");
    let mut patterns = HashMap::new();
    patterns.insert(
        pattern.to_string(),
        CompiledPattern {
            generation: Err(PatternGenerationError::Parse("synthetic error".to_string())),
            validation: Regex::new(pattern),
        },
    );
    let tool = Tool {
        name: "echo".to_string().into(),
        title: None,
        description: None,
        input_schema: Arc::new(
            json!({
                "type": "object",
                "properties": { "text": schema }
            })
            .as_object()
            .cloned()
            .expect("input schema"),
        ),
        output_schema: None,
        annotations: None,
        icons: None,
        meta: None,
    };
    let prepared = PreparedTool {
        tool: tool.clone(),
        patterns: SchemaRegexIndex { patterns },
    };
    let error = validate_schema_value(
        json!({ "type": "string", "pattern": pattern })
            .as_object()
            .expect("schema"),
        &prepared,
    )
    .expect_err("regex failure");
    assert!(matches!(
        error,
        InvocationError::UnsupportedSchema { reason, .. }
            if reason.contains("pattern must be a valid regex")
    ));

    let uncompiled = PreparedTool {
        tool,
        patterns: SchemaRegexIndex::default(),
    };
    let missing_error = validate_schema_value(
        json!({ "type": "string", "pattern": pattern })
            .as_object()
            .expect("schema"),
        &uncompiled,
    )
    .expect_err("uncompiled pattern");
    assert!(matches!(
        missing_error,
        InvocationError::UnsupportedSchema { reason, .. }
            if reason.contains("pattern was not compiled")
    ));
}

#[test]
fn property_source_from_corpus_lenient_invalid_string_pattern_reports_missing_required() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let schema = json!({ "type": "string", "pattern": "(" })
        .as_object()
        .cloned()
        .expect("schema");

    let outcome = property_source_from_corpus(&schema, true, &corpus, &tool, true);
    assert!(outcome_is_missing_required(&outcome));
}

#[test]
fn validate_schema_value_rejects_invalid_ref() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "$ref": "#/missing" })
        .as_object()
        .cloned()
        .expect("schema");
    let error = validate_schema_value(&schema, &tool).expect_err("invalid ref");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn validate_schema_value_rejects_invalid_allof_entry() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "type": "string", "allOf": [true] })
        .as_object()
        .cloned()
        .expect("schema");
    let error = validate_schema_value(&schema, &tool).expect_err("invalid allOf");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn draw_schema_value_resolves_ref_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$defs": { "payload": { "type": "string", "const": "value" } }
        }),
    );
    let schema = json!({ "$ref": "#/$defs/payload" })
        .as_object()
        .cloned()
        .expect("schema");
    let value = draw_once(move |tc| draw_schema_value(tc, &schema, &tool)).expect("value");
    assert_eq!(value, json!("value"));
}

#[test]
fn normalize_pattern_for_generation_handles_empty_pattern() {
    let normalized = normalize_pattern_for_generation("").expect("empty");
    assert_eq!(normalized, "");
}

#[test]
fn normalize_pattern_for_generation_rejects_word_boundary() {
    let error = normalize_pattern_for_generation(r"\b").expect_err("boundary");
    assert!(error.contains("word boundary"));
}

#[test]
fn contains_boundary_escape_handles_trailing_escape() {
    assert!(!contains_boundary_escape("\\"));
}

#[test]
fn contains_boundary_escape_skips_non_boundary_escapes() {
    assert!(!contains_boundary_escape(r"\d"));
}

#[test]
fn is_escaped_handles_edge_cases() {
    assert!(!is_escaped(b"\\", 0));
    assert!(is_escaped(br"\\a", 1));
    assert!(!is_escaped(br"\\\\a", 2));
}

#[test]
fn property_source_from_corpus_reports_missing_required() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "type": "string" })
        .as_object()
        .cloned()
        .expect("schema");
    let corpus = ValueCorpus::default();
    let missing = property_source_from_corpus(&schema, true, &corpus, &tool, true);
    assert!(outcome_is_include(&missing));
    assert!(!outcome_is_missing_required(&missing));

    let omitted = property_source_from_corpus(&schema, false, &corpus, &tool, false);
    assert!(!outcome_is_missing_required(&omitted));
    assert!(outcome_is_omit(&omitted));
}

#[test]
fn property_source_from_corpus_handles_integer_and_number() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let integer_schema = json!({ "type": "integer" })
        .as_object()
        .cloned()
        .expect("schema");
    let number_schema = json!({ "type": "number" })
        .as_object()
        .cloned()
        .expect("schema");
    let integer_required = property_source_from_corpus(&integer_schema, true, &corpus, &tool, true);
    assert!(outcome_is_include(&integer_required));
    assert!(!outcome_is_missing_required(&integer_required));

    let integer_optional =
        property_source_from_corpus(&integer_schema, false, &corpus, &tool, false);
    assert!(!outcome_is_missing_required(&integer_optional));
    assert!(outcome_is_omit(&integer_optional));

    let number_required = property_source_from_corpus(&number_schema, true, &corpus, &tool, true);
    assert!(outcome_is_include(&number_required));
    assert!(!outcome_is_missing_required(&number_required));

    let number_optional = property_source_from_corpus(&number_schema, false, &corpus, &tool, false);
    assert!(!outcome_is_missing_required(&number_optional));
    assert!(outcome_is_omit(&number_optional));
}

#[test]
fn property_source_from_corpus_includes_string_values() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);
    let string_schema = json!({ "type": "string" })
        .as_object()
        .cloned()
        .expect("schema");
    let outcome = property_source_from_corpus(&string_schema, true, &corpus, &tool, false);
    assert!(outcome_is_include(&outcome));
    assert!(!outcome_is_omit(&outcome));
}

#[test]
fn seed_strings_accepts_vec_input() {
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(vec!["alpha".to_string()]);
    assert!(corpus.string_set.contains("alpha"));
}

#[test]
fn property_source_from_corpus_includes_number_values() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let mut corpus = ValueCorpus::default();
    corpus.seed_numbers([Number::from(3)]);
    let number_schema = json!({ "type": "number" })
        .as_object()
        .cloned()
        .expect("schema");
    let outcome = property_source_from_corpus(&number_schema, true, &corpus, &tool, false);
    assert!(outcome_is_include(&outcome));
    assert!(!outcome_is_missing_required(&outcome));
}

#[test]
fn property_source_from_corpus_handles_invalid_schema() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let schema = json!({ "enum": [] }).as_object().cloned().expect("schema");
    let outcome = property_source_from_corpus(&schema, true, &corpus, &tool, false);
    assert!(outcome_is_missing_required(&outcome));
    assert!(!outcome_is_include(&outcome));
}

#[test]
fn property_source_from_corpus_omits_optional_empty_enum() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let schema = json!({ "enum": [] }).as_object().cloned().expect("schema");
    let outcome = property_source_from_corpus(&schema, false, &corpus, &tool, false);
    assert!(outcome_is_omit(&outcome));
    assert!(!outcome_is_include(&outcome));
}

#[test]
fn property_source_from_corpus_reports_invalid_numeric_bounds() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let integer_schema = json!({ "type": "integer", "minimum": 5, "maximum": 3 })
        .as_object()
        .cloned()
        .expect("schema");
    let number_schema = json!({ "type": "number", "minimum": 5, "maximum": 3 })
        .as_object()
        .cloned()
        .expect("schema");
    let integer_outcome = property_source_from_corpus(&integer_schema, true, &corpus, &tool, false);
    assert!(outcome_is_missing_required(&integer_outcome));
    let number_outcome = property_source_from_corpus(&number_schema, true, &corpus, &tool, false);
    assert!(outcome_is_missing_required(&number_outcome));
}

#[test]
fn property_source_from_corpus_lenient_invalid_numeric_schema_reports_missing_required() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let integer_schema = json!({ "type": "integer", "minimum": 5, "maximum": 3 })
        .as_object()
        .cloned()
        .expect("schema");
    let number_schema = json!({ "type": "number", "minimum": 5.0, "maximum": 3.0 })
        .as_object()
        .cloned()
        .expect("schema");

    let integer_outcome = property_source_from_corpus(&integer_schema, true, &corpus, &tool, true);
    assert!(outcome_is_missing_required(&integer_outcome));

    let number_outcome = property_source_from_corpus(&number_schema, true, &corpus, &tool, true);
    assert!(outcome_is_missing_required(&number_outcome));
}

#[test]
fn property_source_from_corpus_handles_schema_value_results() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let corpus = ValueCorpus::default();
    let const_schema = json!({ "const": true })
        .as_object()
        .cloned()
        .expect("schema");
    let outcome = property_source_from_corpus(&const_schema, true, &corpus, &tool, false);
    assert!(outcome_is_include(&outcome));
    assert!(!outcome_is_missing_required(&outcome));

    let bad_schema = json!({ "minLength": 2 })
        .as_object()
        .cloned()
        .expect("schema");
    let outcome = property_source_from_corpus(&bad_schema, true, &corpus, &tool, false);
    assert!(outcome_is_missing_required(&outcome));
    assert!(!outcome_is_include(&outcome));
}

#[test]
fn schema_type_hint_detects_const_and_enum() {
    let schema = json!({ "const": "hello" })
        .as_object()
        .cloned()
        .expect("schema");
    assert_eq!(schema_type_hint(&schema), Some(SchemaType::String));

    let schema = json!({ "const": 5 }).as_object().cloned().expect("schema");
    assert_eq!(schema_type_hint(&schema), Some(SchemaType::Number));

    let schema = json!({ "enum": ["a", "b"] })
        .as_object()
        .cloned()
        .expect("schema");
    assert_eq!(schema_type_hint(&schema), Some(SchemaType::String));

    let schema = json!({ "enum": [1, 2] })
        .as_object()
        .cloned()
        .expect("schema");
    assert_eq!(schema_type_hint(&schema), Some(SchemaType::Number));
}

#[test]
fn schema_type_hint_returns_none_for_unknown_type_or_mixed_enum() {
    let schema = json!({ "type": "object" })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(schema_type_hint(&schema).is_none());

    let schema = json!({ "enum": ["a", 1] })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(schema_type_hint(&schema).is_none());
}

#[test]
fn uncallable_reason_reports_missing_variants() {
    let string_tool = tool_with_schema(
        "stringy",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"]
        }),
    );
    let number_tool = tool_with_schema(
        "numbery",
        json!({
            "type": "object",
            "properties": { "value": { "type": "number" } },
            "required": ["value"]
        }),
    );
    let integer_tool = tool_with_schema(
        "inty",
        json!({
            "type": "object",
            "properties": { "value": { "type": "integer" } },
            "required": ["value"]
        }),
    );
    let required_tool = tool_with_schema(
        "req",
        json!({
            "type": "object",
            "properties": { "value": { "type": "string" } },
            "required": ["missing"]
        }),
    );
    let corpus = ValueCorpus::default();
    assert_eq!(
        uncallable_reason(&string_tool, &corpus, false),
        Some(UncallableReason::String)
    );
    assert_eq!(
        uncallable_reason(&integer_tool, &corpus, false),
        Some(UncallableReason::Integer)
    );
    assert_eq!(
        uncallable_reason(&number_tool, &corpus, false),
        Some(UncallableReason::Number)
    );
    assert_eq!(
        uncallable_reason(&required_tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_accepts_enum_required_values() {
    let enum_tool = tool_with_schema(
        "enumy",
        json!({
            "type": "object",
            "properties": {
                "language": {
                    "type": "string",
                    "enum": ["shell", "ruby", "powershell", "batch"]
                }
            },
            "required": ["language"]
        }),
    );
    let corpus = ValueCorpus::default();

    assert_eq!(uncallable_reason(&enum_tool, &corpus, false), None);
}

#[test]
fn uncallable_reason_rejects_empty_enum_required_values() {
    let enum_tool = tool_with_schema(
        "enumy",
        json!({
            "type": "object",
            "properties": {
                "language": { "enum": [] }
            },
            "required": ["language"]
        }),
    );
    let corpus = ValueCorpus::default();

    assert_eq!(
        uncallable_reason(&enum_tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_rejects_invalid_enum_schema() {
    let enum_tool = tool_with_schema(
        "enumy",
        json!({
            "type": "object",
            "properties": {
                "language": { "enum": "shell" }
            },
            "required": ["language"]
        }),
    );
    let corpus = ValueCorpus::default();

    assert_eq!(
        uncallable_reason(&enum_tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_ignores_optional_empty_enum() {
    let enum_tool = tool_with_schema(
        "enumy",
        json!({
            "type": "object",
            "properties": {
                "language": { "enum": [] }
            }
        }),
    );
    let corpus = ValueCorpus::default();

    assert_eq!(uncallable_reason(&enum_tool, &corpus, false), None);
}

#[test]
fn uncallable_reason_lenient_schema_error_reports_required_value() {
    let string_tool = tool_with_schema(
        "stringy",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string", "pattern": "(" } },
            "required": ["text"]
        }),
    );
    let integer_tool = tool_with_schema(
        "inty",
        json!({
            "type": "object",
            "properties": { "value": { "type": "integer", "minimum": 5, "maximum": 3 } },
            "required": ["value"]
        }),
    );
    let number_tool = tool_with_schema(
        "numbery",
        json!({
            "type": "object",
            "properties": { "value": { "type": "number", "minimum": 5.0, "maximum": 3.0 } },
            "required": ["value"]
        }),
    );
    let corpus = ValueCorpus::default();

    assert_eq!(
        uncallable_reason(&string_tool, &corpus, true),
        Some(UncallableReason::RequiredValue)
    );
    assert_eq!(
        uncallable_reason(&integer_tool, &corpus, true),
        Some(UncallableReason::RequiredValue)
    );
    assert_eq!(
        uncallable_reason(&number_tool, &corpus, true),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_strict_invalid_numeric_schema_reports_required_value() {
    let integer_tool = tool_with_schema(
        "inty",
        json!({
            "type": "object",
            "properties": { "value": { "type": "integer", "minimum": 5, "maximum": 3 } },
            "required": ["value"]
        }),
    );
    let number_tool = tool_with_schema(
        "numbery",
        json!({
            "type": "object",
            "properties": { "value": { "type": "number", "minimum": 5.0, "maximum": 3.0 } },
            "required": ["value"]
        }),
    );
    let corpus = ValueCorpus::default();

    assert_eq!(
        uncallable_reason(&integer_tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
    assert_eq!(
        uncallable_reason(&number_tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_accepts_corpus_matches() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "count": { "type": "integer" },
                "ratio": { "type": "number" }
            },
            "required": ["count", "name", "ratio"]
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);
    corpus.seed_numbers([Number::from(7)]);
    assert_eq!(uncallable_reason(&tool, &corpus, false), None);
}

#[test]
fn uncallable_reason_handles_non_object_properties() {
    let tool = tool_with_schema("bad", json!({ "type": "object", "properties": "nope" }));
    let corpus = ValueCorpus::default();
    assert_eq!(
        uncallable_reason(&tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_handles_empty_required_without_properties() {
    let tool = tool_with_schema("empty", json!({ "type": "object", "required": [] }));
    let corpus = ValueCorpus::default();
    assert_eq!(uncallable_reason(&tool, &corpus, false), None);
}

#[test]
fn uncallable_reason_handles_required_without_properties() {
    let tool = tool_with_schema(
        "missing",
        json!({ "type": "object", "required": ["value"] }),
    );
    let corpus = ValueCorpus::default();
    assert_eq!(
        uncallable_reason(&tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn uncallable_reason_reports_missing_string_and_number() {
    let string_tool = tool_with_schema(
        "stringy",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"]
        }),
    );
    let number_tool = tool_with_schema(
        "numbery",
        json!({
            "type": "object",
            "properties": { "value": { "type": "number" } },
            "required": ["value"]
        }),
    );
    let corpus = ValueCorpus::default();
    assert_eq!(
        uncallable_reason(&string_tool, &corpus, false),
        Some(UncallableReason::String)
    );
    assert_eq!(
        uncallable_reason(&number_tool, &corpus, false),
        Some(UncallableReason::Number)
    );
}

#[test]
fn uncallable_reason_handles_non_object_schema_value() {
    let tool = tool_with_schema(
        "bad",
        json!({
            "type": "object",
            "properties": { "value": "nope" },
            "required": ["value"]
        }),
    );
    let corpus = ValueCorpus::default();
    assert_eq!(
        uncallable_reason(&tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn draw_invocation_from_corpus_rejects_union_when_predicate_filters_all() {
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
    let error = draw_once(move |tc| {
        draw_invocation_from_corpus(
            tc,
            std::slice::from_ref(&tool),
            Some(&predicate),
            &corpus,
            false,
        )
    })
    .expect_err("no eligible tools");
    assert!(matches!(error, InvocationError::NoEligibleTools));
}

#[test]
fn draw_invocation_from_corpus_skips_unavailable_tools() {
    let invalid = tool_with_schema("bad", json!({ "type": "object", "properties": "nope" }));
    let valid = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } }
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, &[invalid.clone(), valid.clone()], None, &corpus, false)
    })
    .expect("invocation result");
    assert!(invocation.is_some());
}

#[test]
fn callable_branches_generates_for_required_oneof_branches() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "oneOf": [
                { "required": ["text"] }
            ]
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, true).is_some());
}

#[test]
fn callable_branches_generates_for_required_anyof_branches() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "anyOf": [
                { "required": ["text"] }
            ]
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, true).is_some());
}

#[test]
fn callable_branches_returns_none_for_empty_oneof() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "oneOf": []
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());
}

#[test]
fn callable_branches_returns_none_for_empty_union_branches() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "value": { "enum": [] } },
            "oneOf": [
                { "required": ["value"] }
            ]
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());
}

#[test]
fn callable_branch_for_schema_returns_none_for_missing_required_property() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "value": { "enum": [] } },
            "required": ["value"]
        }),
    );
    let corpus = ValueCorpus::default();
    let schema = tool.input_schema.as_ref();
    let omit_keys = HashSet::new();
    assert!(callable_branch_for_schema(&tool, schema, &corpus, false, &omit_keys, false).is_none());
}

#[test]
fn draw_invocation_from_corpus_resolves_ref_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$defs": {
                "payload": {
                    "type": "object",
                    "properties": { "text": { "type": "string" } },
                    "required": ["text"]
                }
            },
            "$ref": "#/$defs/payload"
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["hello".to_string()]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    let args = invocation.arguments.expect("arguments");
    assert_eq!(args.get("text"), Some(&json!("hello")));
}

#[test]
fn callable_branches_returns_none_for_invalid_ref() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$ref": "#/missing"
        }),
    );
    let corpus = ValueCorpus::default();
    assert!(callable_branches_for_tool(&tool, &corpus, false).is_none());
}

#[test]
fn draw_invocation_from_corpus_resolves_allof_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "allOf": [
                {
                    "type": "object",
                    "properties": { "text": { "type": "string" } },
                    "required": ["text"]
                },
                {
                    "type": "object",
                    "properties": { "count": { "type": "integer" } },
                    "required": ["count"]
                }
            ]
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["hello".to_string()]);
    corpus.seed_numbers([Number::from(3)]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    let args = invocation.arguments.expect("arguments");
    assert!(args.contains_key("text"));
    assert!(args.contains_key("count"));
}

#[test]
fn draw_callable_branch_omits_optional_when_key_is_forbidden() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } }
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["hello".to_string()]);
    let mut omit_keys = HashSet::new();
    omit_keys.insert("text".to_string());
    let args = draw_once(move |tc| {
        let branch = callable_branch_for_schema(
            &tool,
            tool.input_schema.as_ref(),
            &corpus,
            false,
            &omit_keys,
            false,
        )
        .expect("branch");
        draw_from_callable_branch(tc, &branch, &tool).expect("object")
    });
    assert!(args.is_empty());
}

#[test]
fn draw_input_object_resolves_ref_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$defs": {
                "payload": {
                    "type": "object",
                    "properties": { "text": { "type": "string" } },
                    "required": ["text"]
                }
            },
            "$ref": "#/$defs/payload"
        }),
    );
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    assert!(object.contains_key("text"));
}

#[test]
fn draw_input_object_rejects_invalid_ref() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$ref": "#/missing"
        }),
    );
    let error = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect_err("error");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn draw_input_object_rejects_empty_oneof() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "oneOf": []
        }),
    );
    let error = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect_err("error");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn draw_input_object_resolves_allof_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "allOf": [
                {
                    "type": "object",
                    "properties": { "text": { "type": "string" } },
                    "required": ["text"]
                },
                {
                    "type": "object",
                    "properties": { "count": { "type": "integer" } },
                    "required": ["count"]
                }
            ]
        }),
    );
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    assert!(object.contains_key("text"));
    assert!(object.contains_key("count"));
}

#[test]
fn draw_input_object_omits_optional_when_key_is_forbidden() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } }
        }),
    );
    let mut omit_keys = HashSet::new();
    omit_keys.insert("text".to_string());
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(tc, tool.input_schema.as_ref(), &tool, false, &omit_keys)
    })
    .expect("object");
    assert!(object.is_empty());
}

#[test]
fn draw_input_object_accepts_duplicate_oneof_branches() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"],
            "oneOf": [
                { "required": ["text"] },
                { "required": ["text"] }
            ]
        }),
    );
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    assert!(object.contains_key("text"));
}

#[test]
fn draw_schema_value_resolves_allof_schema() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({
        "allOf": [
            { "type": "string", "minLength": 1 },
            { "maxLength": 2 }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let value = draw_once(move |tc| draw_schema_value(tc, &schema, &tool)).expect("value");
    let text = value.as_str().expect("string");
    assert!((1..=2).contains(&text.chars().count()));
}

#[test]
fn draw_schema_value_accepts_duplicate_oneof_branches() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({
        "oneOf": [
            { "const": "dup" },
            { "const": "dup" }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let value = draw_once(move |tc| draw_schema_value(tc, &schema, &tool)).expect("value");
    assert_eq!(value, json!("dup"));
}

#[test]
fn validate_schema_value_rejects_invalid_oneof_branch() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "oneOf": [ { "$ref": "#/missing" } ] })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());
}

#[test]
fn validate_schema_value_rejects_invalid_anyof_branch() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "anyOf": [ { "$ref": "#/missing" } ] })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());
}

#[test]
fn draw_schema_value_supports_anyof_union() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({
        "anyOf": [
            { "const": "alpha" },
            { "const": "beta" }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let value = draw_once(move |tc| draw_schema_value(tc, &schema, &tool)).expect("value");
    assert!(value == json!("alpha") || value == json!("beta"));
}

#[test]
fn resolve_schema_ref_rejects_non_local_reference() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "$ref": "http://example.com" })
        .as_object()
        .cloned()
        .expect("schema");
    let error = resolve_schema_ref(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("local reference"))
    );
}

#[test]
fn resolve_schema_ref_rejects_missing_target() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$defs": {}
        }),
    );
    let schema = json!({ "$ref": "#/$defs/missing" })
        .as_object()
        .cloned()
        .expect("schema");
    let error = resolve_schema_ref(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("must point to a schema object"))
    );
}

#[test]
fn resolve_schema_ref_rejects_non_object_target() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$defs": { "target": "nope" }
        }),
    );
    let schema = json!({ "$ref": "#/$defs/target" })
        .as_object()
        .cloned()
        .expect("schema");
    let error = resolve_schema_ref(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("must point to a schema object"))
    );
}

#[test]
fn resolve_object_schema_rejects_empty_allof() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "allOf": [] }).as_object().cloned().expect("schema");
    let error = resolve_object_schema(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("allOf must include at least one schema object"))
    );
}

#[test]
fn resolve_object_schema_rejects_non_object_allof_entry() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "allOf": [false] })
        .as_object()
        .cloned()
        .expect("schema");
    let error = resolve_object_schema(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("allOf[0] schema must be an object"))
    );
}

#[test]
fn resolve_object_schema_rejects_invalid_ref() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "$ref": "#/missing" })
        .as_object()
        .cloned()
        .expect("schema");
    let error = resolve_object_schema(&schema, &tool).expect_err("error");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn resolve_object_schema_rejects_nested_invalid_ref() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "allOf": [ { "$ref": "#/missing" } ] })
        .as_object()
        .cloned()
        .expect("schema");
    let error = resolve_object_schema(&schema, &tool).expect_err("error");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn resolve_object_schema_resolves_ref_schema() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$defs": {
                "payload": {
                    "type": "object",
                    "properties": { "text": { "type": "string" } }
                }
            },
            "$ref": "#/$defs/payload"
        }),
    );
    let schema = json!({ "$ref": "#/$defs/payload" })
        .as_object()
        .cloned()
        .expect("schema");
    let resolved = resolve_object_schema(&schema, &tool).expect("resolved");
    assert!(resolved.get("properties").is_some());
}

#[test]
fn resolve_object_schema_handles_allof_schema() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({
        "type": "object",
        "allOf": [
            { "properties": { "text": { "type": "string" } }, "required": ["text"] },
            { "properties": { "count": { "type": "integer" } }, "required": ["count"] }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let resolved = resolve_object_schema(&schema, &tool).expect("resolved");
    let required = resolved
        .get("required")
        .and_then(JsonValue::as_array)
        .expect("required");
    assert!(required.contains(&json!("text")));
    assert!(required.contains(&json!("count")));
}

#[test]
fn resolve_pointer_value_handles_root_and_array_index() {
    let root = json!([{"name": "alpha"}]);
    assert_eq!(resolve_pointer_value(&root, "#").unwrap(), &root);
    let found = resolve_pointer_value(&root, "#/0/name").expect("value");
    assert_eq!(found, "alpha");
    assert!(resolve_pointer_value(&root, "#/9").is_none());
    assert!(resolve_pointer_value(&root, "#/nope").is_none());
    assert!(resolve_pointer_value(&JsonValue::String("nope".to_string()), "#/0").is_none());
}

#[test]
fn resolve_schema_for_validation_handles_refs_and_allof() {
    let schema = json!({
        "$defs": {
            "payload": {
                "type": "string"
            }
        },
        "$ref": "#/$defs/payload",
        "minLength": 1
    })
    .as_object()
    .cloned()
    .expect("schema");
    let resolved = resolve_schema_for_validation(&schema, &schema).expect("resolved");
    assert_eq!(resolved.get("minLength"), Some(&json!(1)));
    assert_eq!(resolved.get("type"), Some(&json!("string")));
}

#[test]
fn resolve_schema_for_validation_handles_allof_objects() {
    let schema = json!({
        "type": "object",
        "allOf": [
            { "properties": { "text": { "type": "string" } }, "required": ["text"] },
            { "properties": { "count": { "type": "integer" } }, "required": ["count"] }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let resolved = resolve_schema_for_validation(&schema, &schema).expect("resolved");
    let required = resolved
        .get("required")
        .and_then(JsonValue::as_array)
        .expect("required");
    assert!(required.contains(&json!("text")));
    assert!(required.contains(&json!("count")));
}

#[test]
fn resolve_schema_for_validation_returns_none_for_invalid_ref() {
    let schema = json!({ "$ref": "http://example.com" })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(resolve_schema_for_validation(&schema, &schema).is_none());
}

#[test]
fn resolve_schema_for_validation_returns_none_for_missing_target() {
    let schema = json!({ "$ref": "#/missing" })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(resolve_schema_for_validation(&schema, &schema).is_none());
}

#[test]
fn resolve_schema_for_validation_returns_none_for_non_object_target() {
    let schema = json!({ "$ref": "#/value" })
        .as_object()
        .cloned()
        .expect("schema");
    let root = json!({ "value": 1 }).as_object().cloned().expect("root");
    assert!(resolve_schema_for_validation(&schema, &root).is_none());
}

#[test]
fn resolve_schema_for_validation_returns_none_for_non_object_allof_entry() {
    let schema = json!({ "allOf": [true] })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(resolve_schema_for_validation(&schema, &schema).is_none());
}

#[test]
fn resolve_schema_for_validation_returns_none_without_allof_or_ref() {
    let schema = json!({ "type": "string" })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(resolve_schema_for_validation(&schema, &schema).is_none());
}

#[test]
fn schema_branch_helpers_return_none_for_missing_arrays() {
    let schema = json!({ "type": "object" })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(schema_anyof_branches(&schema).unwrap().is_none());
    assert!(schema_oneof_branches(&schema).unwrap().is_none());
    assert!(schema_type_union_branches(&schema).unwrap().is_none());
}

#[test]
fn schema_branch_helpers_return_errors_for_empty_arrays() {
    let schema = json!({ "anyOf": [] }).as_object().cloned().expect("schema");
    let err = schema_anyof_branches(&schema).expect_err("anyOf error");
    assert_eq!(err, "anyOf must include at least one schema object");
    let schema = json!({ "oneOf": [] }).as_object().cloned().expect("schema");
    let err = schema_oneof_branches(&schema).expect_err("oneOf error");
    assert_eq!(err, "oneOf must include at least one schema object");
    let schema = json!({ "type": [] }).as_object().cloned().expect("schema");
    let err = schema_type_union_branches(&schema).expect_err("type union error");
    assert_eq!(err, "schema type array must include at least one string");
}

#[test]
fn schema_branch_helpers_return_errors_for_non_object_entries() {
    let schema = json!({ "anyOf": [true] })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_anyof_branches(&schema).expect_err("anyOf error");
    assert_eq!(err, "anyOf[0] schema must be an object");
    let schema = json!({ "oneOf": [1] })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_oneof_branches(&schema).expect_err("oneOf error");
    assert_eq!(err, "oneOf[0] schema must be an object");
}

#[test]
fn schema_branch_helpers_return_errors_for_non_object_tail_entries() {
    let schema = json!({ "anyOf": [ { "type": "string" }, true ] })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_anyof_branches(&schema).expect_err("anyOf error");
    assert_eq!(err, "anyOf[1] schema must be an object");

    let schema = json!({ "oneOf": [ { "type": "string" }, 1 ] })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_oneof_branches(&schema).expect_err("oneOf error");
    assert_eq!(err, "oneOf[1] schema must be an object");
}

#[test]
fn schema_branch_helpers_return_none_for_non_string_type_entries() {
    let schema = json!({ "type": ["string", 4] })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_type_union_branches(&schema).expect_err("type union error");
    assert_eq!(err, "schema type array must contain strings; found 4 at 1");
}

#[test]
fn schema_branch_helpers_return_errors_for_non_string_type_head_entry() {
    let schema = json!({ "type": [4, "string"] })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_type_union_branches(&schema).expect_err("type union error");
    assert_eq!(err, "schema type array must contain strings; found 4 at 0");
}

#[test]
fn schema_branch_helpers_return_branches_for_valid_entries() {
    let schema = json!({ "anyOf": [ { "type": "string" } ] })
        .as_object()
        .cloned()
        .expect("schema");
    assert_eq!(schema_anyof_branches(&schema).unwrap().unwrap().len(), 1);

    let schema = json!({ "oneOf": [ { "type": "number" } ] })
        .as_object()
        .cloned()
        .expect("schema");
    assert_eq!(schema_oneof_branches(&schema).unwrap().unwrap().len(), 1);

    let schema = json!({ "type": ["string", "number"] })
        .as_object()
        .cloned()
        .expect("schema");
    assert_eq!(
        schema_type_union_branches(&schema).unwrap().unwrap().len(),
        2
    );
}

#[test]
fn merge_object_schema_combines_properties_and_required() {
    let base = json!({
        "type": "object",
        "properties": { "a": { "type": "string" } },
        "required": ["a"]
    })
    .as_object()
    .cloned()
    .expect("base");
    let mut branch_props = JsonObject::new();
    let mut b_schema = JsonObject::new();
    b_schema.insert("type".to_string(), JsonValue::String("number".to_string()));
    branch_props.insert("b".to_string(), JsonValue::Object(b_schema));
    let mut branch = JsonObject::new();
    branch.insert("properties".to_string(), JsonValue::Object(branch_props));
    branch.insert(
        "required".to_string(),
        JsonValue::Array(vec![
            JsonValue::String("b".to_string()),
            JsonValue::String("a".to_string()),
        ]),
    );
    let merged = merge_object_schema(&base, &branch);
    let props = merged
        .get("properties")
        .and_then(JsonValue::as_object)
        .expect("properties");
    assert!(props.contains_key("a"));
    assert!(props.contains_key("b"));
    let required = merged
        .get("required")
        .and_then(JsonValue::as_array)
        .expect("required");
    assert_eq!(required.len(), 2);
}

#[test]
fn schema_object_union_branches_rejects_empty_or_invalid_oneof_anyof() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));

    let schema = json!({ "oneOf": [] }).as_object().cloned().expect("schema");
    let error = schema_object_union_branches(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("oneOf must include at least one schema object"))
    );

    let schema = json!({ "oneOf": [true] })
        .as_object()
        .cloned()
        .expect("schema");
    let error = schema_object_union_branches(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("oneOf[0] schema must be an object"))
    );

    let schema = json!({ "anyOf": [] }).as_object().cloned().expect("schema");
    let error = schema_object_union_branches(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("anyOf must include at least one schema object"))
    );

    let schema = json!({ "anyOf": [false] })
        .as_object()
        .cloned()
        .expect("schema");
    let error = schema_object_union_branches(&schema, &tool).expect_err("error");
    assert!(
        matches!(error, InvocationError::UnsupportedSchema { reason, .. }
        if reason.contains("anyOf[0] schema must be an object"))
    );
}

#[test]
fn draw_invocation_from_corpus_handles_oneof_branches() {
    let tool = tool_with_schema(
        "echo",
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
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["acme".to_string()]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    let args = invocation.arguments.expect("arguments");
    assert!(args.contains_key("vendor") || args.contains_key("product"));
}

#[test]
fn draw_invocation_from_corpus_accepts_duplicate_oneof_branches() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"],
            "oneOf": [
                { "required": ["text"] },
                { "required": ["text"] }
            ]
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    assert_eq!(
        invocation.arguments.expect("arguments").get("text"),
        Some(&json!("alpha"))
    );
}

#[test]
fn draw_invocation_from_corpus_ignores_non_string_ref() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$ref": 5,
            "properties": { "text": { "type": "string" } }
        }),
    );
    let mut corpus = ValueCorpus::default();
    corpus.seed_strings(["alpha".to_string()]);
    let invocation = draw_once(move |tc| {
        draw_invocation_from_corpus(tc, std::slice::from_ref(&tool), None, &corpus, false)
    })
    .expect("invocation result")
    .expect("invocation");
    let args = invocation.arguments.expect("arguments");
    assert_eq!(args.get("text"), Some(&json!("alpha")));
}

#[test]
fn draw_input_object_ignores_non_string_ref() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "$ref": 5,
            "properties": { "text": { "type": "string" } }
        }),
    );
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    assert!(object.contains_key("text"));
}

#[test]
fn draw_input_object_supports_oneof_branches() {
    let tool = tool_with_schema(
        "echo",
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
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    let has_vendor = object.contains_key("vendor");
    let has_product = object.contains_key("product");
    assert!(has_vendor || has_product);
}

#[test]
fn draw_input_object_supports_ref_items_with_oneof_required() {
    let tool = tool_with_schema(
        "get_related_cves",
        json!({
            "type": "object",
            "properties": {
                "vendor": { "type": "string" },
                "product": { "type": "string" },
                "limit": { "type": "number" },
                "fields": {
                    "type": "array",
                    "items": { "$ref": "#/$defs/relatedCvesFieldItem" }
                }
            },
            "required": ["fields"],
            "oneOf": [
                { "required": ["vendor"] },
                { "required": ["product"] }
            ],
            "$defs": {
                "relatedCvesFieldItem": {
                    "enum": [
                        "cveID",
                        "vendorProject",
                        "product",
                        "vulnerabilityName",
                        "dateAdded",
                        "shortDescription",
                        "requiredAction",
                        "dueDate",
                        "knownRansomwareCampaignUse",
                        "cwes",
                        "notes"
                    ]
                }
            }
        }),
    );
    let schema = tool.input_schema.as_ref().clone();
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    let has_vendor = object.contains_key("vendor");
    let has_product = object.contains_key("product");
    assert!(has_vendor || has_product);
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &JsonValue::Object(object.clone()), &patterns);
    assert!(violations.is_empty());
    let items = object
        .get("fields")
        .expect("fields")
        .as_array()
        .expect("fields array");
    for item in items {
        assert!(item.as_str().is_some());
    }
}

#[test]
fn draw_input_object_supports_anyof_branches() {
    let mut schema = JsonObject::new();
    schema.insert("type".to_string(), JsonValue::String("object".to_string()));
    let mut properties = JsonObject::new();
    let mut vendor_schema = JsonObject::new();
    vendor_schema.insert("type".to_string(), JsonValue::String("string".to_string()));
    properties.insert("vendor".to_string(), JsonValue::Object(vendor_schema));
    let mut product_schema = JsonObject::new();
    product_schema.insert("type".to_string(), JsonValue::String("string".to_string()));
    properties.insert("product".to_string(), JsonValue::Object(product_schema));
    schema.insert("properties".to_string(), JsonValue::Object(properties));
    let mut vendor_required = JsonObject::new();
    let vendor_required_values = vec![JsonValue::String("vendor".to_string())];
    vendor_required.insert(
        "required".to_string(),
        JsonValue::Array(vendor_required_values),
    );
    let mut product_required = JsonObject::new();
    let product_required_values = vec![JsonValue::String("product".to_string())];
    product_required.insert(
        "required".to_string(),
        JsonValue::Array(product_required_values),
    );
    let any_of = vec![
        JsonValue::Object(vendor_required),
        JsonValue::Object(product_required),
    ];
    schema.insert("anyOf".to_string(), JsonValue::Array(any_of));
    let tool = tool_with_schema("echo", JsonValue::Object(schema));
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    let has_vendor = object.contains_key("vendor");
    let has_product = object.contains_key("product");
    assert!(has_vendor || has_product);
}

#[test]
fn draw_input_object_anyof_exercises_union_path() {
    let mut schema = JsonObject::new();
    schema.insert("type".to_string(), JsonValue::String("object".to_string()));
    let mut properties = JsonObject::new();
    let mut vendor_schema = JsonObject::new();
    vendor_schema.insert("type".to_string(), JsonValue::String("string".to_string()));
    properties.insert("vendor".to_string(), JsonValue::Object(vendor_schema));
    schema.insert("properties".to_string(), JsonValue::Object(properties));
    let mut required_vendor = JsonObject::new();
    let required_values = vec![JsonValue::String("vendor".to_string())];
    required_vendor.insert("required".to_string(), JsonValue::Array(required_values));
    let any_of = vec![JsonValue::Object(required_vendor)];
    schema.insert("anyOf".to_string(), JsonValue::Array(any_of));
    let tool = tool_with_schema("echo", JsonValue::Object(schema));
    let object = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect("object");
    assert!(object.contains_key("vendor"));
}

#[test]
fn draw_input_object_rejects_invalid_union_branch() {
    let mut schema = JsonObject::new();
    schema.insert("type".to_string(), JsonValue::String("object".to_string()));
    let mut properties = JsonObject::new();
    let mut text_schema = JsonObject::new();
    text_schema.insert("type".to_string(), JsonValue::String("string".to_string()));
    properties.insert("text".to_string(), JsonValue::Object(text_schema));
    schema.insert("properties".to_string(), JsonValue::Object(properties));
    let mut required_text = JsonObject::new();
    required_text.insert(
        "required".to_string(),
        JsonValue::Array(vec![JsonValue::String("text".to_string())]),
    );
    let mut required_missing = JsonObject::new();
    required_missing.insert(
        "required".to_string(),
        JsonValue::Array(vec![JsonValue::String("missing".to_string())]),
    );
    schema.insert(
        "oneOf".to_string(),
        JsonValue::Array(vec![
            JsonValue::Object(required_text),
            JsonValue::Object(required_missing),
        ]),
    );
    let tool = tool_with_schema("echo", JsonValue::Object(schema));
    let error = draw_once(move |tc| {
        draw_input_object_for_schema(
            tc,
            tool.input_schema.as_ref(),
            &tool,
            false,
            &HashSet::new(),
        )
    })
    .expect_err("error");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn draw_schema_value_ignores_non_array_allof() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "allOf": true, "type": "string" })
        .as_object()
        .cloned()
        .expect("schema");
    let value = draw_once(move |tc| draw_schema_value(tc, &schema, &tool)).expect("value");
    assert!(value.is_string());
}

#[test]
fn resolve_schema_for_validation_returns_none_for_non_array_allof() {
    let schema = json!({ "allOf": true })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(resolve_schema_for_validation(&schema, &schema).is_none());
}

#[test]
fn schema_branch_helpers_return_none_for_non_array_values() {
    let schema = json!({ "anyOf": true })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_anyof_branches(&schema).expect_err("anyOf error");
    assert_eq!(err, "anyOf must be an array");

    let schema = json!({ "oneOf": "nope" })
        .as_object()
        .cloned()
        .expect("schema");
    let err = schema_oneof_branches(&schema).expect_err("oneOf error");
    assert_eq!(err, "oneOf must be an array");
}

#[test]
fn schema_violations_include_schema_error_for_invalid_anyof() {
    let schema = json!({ "anyOf": [] }).as_object().cloned().expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!(true), &patterns);
    assert!(violations.iter().any(|constraint| {
        matches!(
            &constraint.kind,
            ConstraintKind::Schema(reason)
                if reason == "anyOf must include at least one schema object"
        )
    }));
}

#[test]
fn schema_violations_include_schema_error_for_invalid_oneof() {
    let schema = json!({ "oneOf": [] }).as_object().cloned().expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!(true), &patterns);
    assert!(violations.iter().any(|constraint| {
        matches!(
            &constraint.kind,
            ConstraintKind::Schema(reason)
                if reason == "oneOf must include at least one schema object"
        )
    }));
}

#[test]
fn schema_violations_include_schema_error_for_invalid_type_union_empty_array() {
    let schema = json!({ "type": [] }).as_object().cloned().expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!(true), &patterns);
    assert!(violations.iter().any(|constraint| {
        matches!(
            &constraint.kind,
            ConstraintKind::Schema(reason)
                if reason == "schema type array must include at least one string"
        )
    }));
}

#[test]
fn schema_violations_include_schema_error_for_invalid_type_union_non_string_entry() {
    let schema = json!({ "type": ["string", 4] })
        .as_object()
        .cloned()
        .expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!(true), &patterns);
    assert!(violations.iter().any(|constraint| {
        matches!(
            &constraint.kind,
            ConstraintKind::Schema(reason)
                if reason == "schema type array must contain strings; found 4 at 1"
        )
    }));
}

#[test]
fn schema_violations_anyof_prefers_branch_with_fewer_violations() {
    // Head branch yields two violations (const mismatch + type mismatch). Tail yields one (minimum).
    // This exercises the "best violation set" selection logic for anyOf.
    let schema = json!({
        "anyOf": [
            { "const": "abc", "type": "string" },
            { "type": "number", "minimum": 10 }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!(5), &patterns);
    assert_eq!(violations.len(), 1);
    assert!(matches!(
        violations[0].kind,
        ConstraintKind::Minimum(minimum) if minimum == 10.0
    ));
}

#[test]
fn schema_violations_oneof_prefers_branch_with_fewer_violations_when_no_matches() {
    // Head branch yields two violations (const mismatch + type mismatch). Tail yields one (minimum).
    // This exercises the "best violation set" selection logic for oneOf when no branches match.
    let schema = json!({
        "oneOf": [
            { "const": "abc", "type": "string" },
            { "type": "number", "minimum": 10 }
        ]
    })
    .as_object()
    .cloned()
    .expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!(5), &patterns);
    assert_eq!(violations.len(), 1);
    assert!(matches!(
        violations[0].kind,
        ConstraintKind::Minimum(minimum) if minimum == 10.0
    ));
}

#[test]
fn schema_violations_accepts_type_union_when_head_branch_matches() {
    let schema = json!({ "type": ["string", "number"] })
        .as_object()
        .cloned()
        .expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!("ok"), &patterns);
    assert!(violations.is_empty());
}

#[test]
fn schema_violations_type_union_prefers_smaller_violation_set() {
    // Head (string) yields multiple violations (minLength + pattern), tail (number) yields a single
    // type mismatch. This exercises the "best violation set" selection for type unions.
    let schema = json!({
        "type": ["string", "number"],
        "minLength": 5,
        "pattern": "^[A-Z]+$"
    })
    .as_object()
    .cloned()
    .expect("schema");
    let patterns = SchemaRegexIndex::from_schema(&schema);
    let violations = schema_violations(&schema, &json!("a"), &patterns);
    assert_eq!(violations.len(), 1);
    assert!(matches!(
        &violations[0].kind,
        ConstraintKind::Type(schema_type) if schema_type == "number"
    ));
}

#[test]
fn merge_object_schema_skips_non_string_required_entries() {
    let base = json!({
        "type": "object",
        "properties": {},
        "required": ["a", 1]
    })
    .as_object()
    .cloned()
    .expect("base");
    let branch = json!({
        "required": ["b", true]
    })
    .as_object()
    .cloned()
    .expect("branch");
    let merged = merge_object_schema(&base, &branch);
    let required = merged
        .get("required")
        .and_then(JsonValue::as_array)
        .expect("required");
    assert!(required.contains(&JsonValue::String("a".to_string())));
    assert!(required.contains(&JsonValue::String("b".to_string())));
}

#[test]
fn schema_object_union_branches_supports_anyof() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let mut schema = JsonObject::new();
    let mut branch_empty = JsonObject::new();
    branch_empty.insert("type".to_string(), JsonValue::String("object".to_string()));
    branch_empty.insert(
        "properties".to_string(),
        JsonValue::Object(JsonObject::new()),
    );
    let mut branch_text = JsonObject::new();
    branch_text.insert("type".to_string(), JsonValue::String("object".to_string()));
    let mut text_props = JsonObject::new();
    let mut text_schema = JsonObject::new();
    let text_key = "type".to_string();
    let text_value = JsonValue::String("string".to_string());
    text_schema.insert(text_key, text_value);
    text_props.insert("text".to_string(), JsonValue::Object(text_schema));
    branch_text.insert("properties".to_string(), JsonValue::Object(text_props));
    let any_of = vec![
        JsonValue::Object(branch_empty),
        JsonValue::Object(branch_text),
    ];
    let insert_any_of = |schema: &mut JsonObject, any_of: Vec<JsonValue>| {
        schema.insert("anyOf".to_string(), JsonValue::Array(any_of));
    };
    insert_any_of(&mut schema, any_of.clone());
    insert_any_of(&mut schema, any_of);
    let result = schema_object_union_branches(&schema, &tool);
    let (kind, branches, base) = result.expect("result").expect("anyOf");
    assert!(matches!(kind, ObjectUnionKind::AnyOf));
    assert_eq!(branches.len(), 2);
    assert!(base.get("anyOf").is_none());
}

#[test]
fn uncallable_reason_handles_invalid_schema_value() {
    let tool = tool_with_schema(
        "bad",
        json!({
            "type": "object",
            "properties": { "value": { "minLength": 2 } },
            "required": ["value"]
        }),
    );
    let corpus = ValueCorpus::default();
    assert_eq!(
        uncallable_reason(&tool, &corpus, false),
        Some(UncallableReason::RequiredValue)
    );
}

#[test]
fn validate_input_object_reports_invalid_schemas() {
    let tool = tool_with_schema("alpha", json!({ "type": "string" }));
    assert!(validate_input_object_schema(tool.input_schema.as_ref(), &tool).is_err());
    let tool = tool_with_schema("beta", json!({ "type": 5 }));
    assert!(validate_input_object_schema(tool.input_schema.as_ref(), &tool).is_err());
    let tool = tool_with_schema("gamma", json!({}));
    assert!(validate_input_object_schema(tool.input_schema.as_ref(), &tool).is_err());
    let tool = tool_with_schema("delta", json!({ "type": "object", "properties": "nope" }));
    assert!(validate_input_object_schema(tool.input_schema.as_ref(), &tool).is_err());
    let mut epsilon_schema = JsonObject::new();
    epsilon_schema.insert("type".to_string(), JsonValue::String("object".to_string()));
    let epsilon_required = vec![JsonValue::String("missing".to_string())];
    epsilon_schema.insert("required".to_string(), JsonValue::Array(epsilon_required));
    let tool = tool_with_schema("epsilon", JsonValue::Object(epsilon_schema));
    assert!(validate_input_object_schema(tool.input_schema.as_ref(), &tool).is_err());
    let tool = tool_with_schema(
        "zeta",
        json!({
            "type": "object",
            "properties": { "value": "nope" }
        }),
    );
    assert!(validate_input_object_schema(tool.input_schema.as_ref(), &tool).is_err());
}

#[cfg(not(coverage))]
#[test]
fn validate_input_object_rejects_non_object_properties() {
    let tool = tool_with_schema(
        "echo",
        json!({
            "type": "object",
            "properties": "nope"
        }),
    );
    let error = validate_input_object_schema(tool.input_schema.as_ref(), &tool).expect_err("error");
    assert!(matches!(error, InvocationError::UnsupportedSchema { .. }));
}

#[test]
fn validate_schema_value_reports_errors() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema = json!({ "enum": [] }).as_object().cloned().expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());

    let schema = json!({ "maxLength": 1 })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());

    let schema = json!({ "type": "string", "minLength": 2, "maxLength": 1 })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());

    let schema = json!({ "type": "number", "minimum": 2.0, "maximum": 1.0 })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());

    let schema = json!({ "type": "integer", "minimum": 2.0, "maximum": 1.0 })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());

    let schema = json!({ "type": "array", "minItems": 2, "maxItems": 1, "items": {} })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_err());

    let schema = json!({ "allOf": [{ "type": "string" }] })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&schema, &tool).is_ok());

    let ref_tool = tool_with_schema(
        "ref_tool",
        json!({
            "type": "object",
            "$defs": { "payload": { "type": "object", "properties": {} } },
            "$ref": "#/$defs/payload"
        }),
    );
    assert!(validate_input_object_schema(ref_tool.input_schema.as_ref(), &ref_tool).is_ok());

    let non_string_ref_tool = tool_with_schema(
        "non_string_ref",
        json!({
            "type": "object",
            "$ref": 5,
            "properties": { "text": { "type": "string" } }
        }),
    );
    assert!(validate_input_object_schema(
        non_string_ref_tool.input_schema.as_ref(),
        &non_string_ref_tool
    )
    .is_ok());

    let non_array_allof = json!({ "allOf": true, "type": "string" })
        .as_object()
        .cloned()
        .expect("schema");
    assert!(validate_schema_value(&non_array_allof, &tool).is_ok());

    let invalid_ref_tool =
        tool_with_schema("bad_ref", json!({ "type": "object", "$ref": "#/missing" }));
    assert!(validate_input_object_schema(
        invalid_ref_tool.input_schema.as_ref(),
        &invalid_ref_tool
    )
    .is_err());

    let empty_oneof_tool =
        tool_with_schema("empty_oneof", json!({ "type": "object", "oneOf": [] }));
    assert!(validate_input_object_schema(
        empty_oneof_tool.input_schema.as_ref(),
        &empty_oneof_tool
    )
    .is_err());

    let invalid_branch_tool = tool_with_schema(
        "bad_branch",
        json!({
            "type": "object",
            "oneOf": [{ "type": "string" }]
        }),
    );
    assert!(validate_input_object_schema(
        invalid_branch_tool.input_schema.as_ref(),
        &invalid_branch_tool
    )
    .is_err());
}

#[test]
fn draw_paths_report_errors_directly() {
    let impossible_pattern_tool = tool_with_schema(
        "impossible",
        json!({
            "type": "object",
            "properties": {
                "code": { "type": "string", "pattern": "^a$", "minLength": 5 }
            },
            "required": ["code"]
        }),
    );
    let predicate: ToolPredicate = Arc::new(|_name, _input| true);
    let pred_a = Arc::clone(&predicate);
    let tool_a = impossible_pattern_tool.clone();
    let direct_err =
        draw_once(move |tc| draw_invocation(tc, std::slice::from_ref(&tool_a), Some(&pred_a)))
            .expect_err("impossible pattern");
    assert!(matches!(
        direct_err,
        InvocationError::UnsupportedSchema { .. }
    ));

    let bad_tool = tool_with_schema("bad_seq", json!({ "type": "string" }));
    let seq_err_validate = draw_once(move |tc| {
        draw_invocation_sequence(tc, std::slice::from_ref(&bad_tool), None, 1..=1)
    })
    .expect_err("invalid sequence tool");
    assert!(matches!(
        seq_err_validate,
        InvocationError::UnsupportedSchema { .. }
    ));

    let tool_seq = impossible_pattern_tool.clone();
    let seq_err_draw = draw_once(move |tc| {
        draw_invocation_sequence(tc, std::slice::from_ref(&tool_seq), None, 1..=1)
    })
    .expect_err("invalid sequence draw");
    assert!(matches!(
        seq_err_draw,
        InvocationError::UnsupportedSchema { .. }
    ));

    let wrong_type_tool = tool_with_schema("wrong_type", json!({ "type": "string" }));
    assert!(draw_once(move |tc| draw_input_object(tc, &wrong_type_tool)).is_err());

    let bad_prop_tool = tool_with_schema(
        "bad_prop",
        json!({
            "type": "object",
            "properties": { "x": { "type": "bogus" } }
        }),
    );
    assert!(draw_once(move |tc| draw_input_object(tc, &bad_prop_tool)).is_err());

    let corpus = ValueCorpus::default();
    let pred_b = Arc::clone(&predicate);
    let tool_b = impossible_pattern_tool;
    let corpus_err = draw_once(move |tc| {
        draw_invocation_plan_from_corpus(
            tc,
            std::slice::from_ref(&tool_b),
            Some(&pred_b),
            &corpus,
            true,
        )
    })
    .expect_err("impossible pattern in corpus mode");
    assert!(matches!(
        corpus_err,
        InvocationError::UnsupportedSchema { .. }
    ));

    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let invalid_draw_schemas = [
        json!({ "$ref": "#/missing" }),
        json!({ "allOf": [] }),
        json!({ "oneOf": [] }),
        json!({ "enum": [] }),
        json!({ "type": "bogus" }),
        json!({ "type": "string", "minLength": 3, "maxLength": 1 }),
        json!({ "type": "string", "pattern": "(" }),
        json!({ "type": "number", "minimum": 3.0, "maximum": 1.0 }),
        json!({ "type": "integer", "minimum": 3, "maximum": 1 }),
        json!({ "type": "array", "minItems": 3, "maxItems": 1, "items": { "type": "string" } }),
        json!({ "type": "array", "minItems": 1, "maxItems": 1, "items": { "type": "bogus" } }),
        json!({ "type": "object", "required": ["missing"] }),
        json!({ "type": "object", "properties": { "a": 5 } }),
        json!({ "type": "object", "properties": { "a": { "type": "bogus" } } }),
    ];
    for raw in invalid_draw_schemas {
        let schema = raw.as_object().cloned().expect("schema object");
        let tool_clone = tool.clone();
        assert!(draw_once(move |tc| draw_schema_value(tc, &schema, &tool_clone)).is_err());
    }
}

#[test]
fn compile_generation_pattern_rejects_python_re_incompatible_patterns_eagerly() {
    for pattern in [r"\p{L}+", "(?u)abc"] {
        let err = compile_generation_pattern(pattern).expect_err("python-re unsupported pattern");
        assert!(matches!(err, PatternGenerationError::Parse(_)));

        let tool = tool_with_schema(
            "echo",
            json!({
                "type": "object",
                "properties": { "text": { "type": "string", "pattern": pattern } },
                "required": ["text"]
            }),
        );
        let schema = json!({ "type": "string", "pattern": pattern })
            .as_object()
            .cloned()
            .expect("schema");
        let schema_err = validate_schema_value(&schema, &tool).expect_err("unsupported schema");
        assert!(matches!(
            schema_err,
            InvocationError::UnsupportedSchema { reason, .. }
                if reason.contains("pattern must be a valid regex")
        ));
    }
}

#[test]
fn draw_schema_value_normalizes_negative_zero_number_bounds() {
    let tool = tool_with_schema("echo", json!({ "type": "object" }));
    let schema: JsonObject =
        serde_json::from_str(r#"{"type":"number","minimum":0.0,"maximum":-0.0}"#)
            .expect("schema object");
    let value = draw_once(move |tc| draw_schema_value(tc, &schema, &tool)).expect("drawn value");
    assert_eq!(value.as_f64(), Some(0.0));
}
