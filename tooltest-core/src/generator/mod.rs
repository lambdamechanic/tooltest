//! Hegel-based tool invocation generation driven by MCP schemas.
#![cfg_attr(not(test), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use hegel::generators::{self as gs, Collection, RegexGenerator};
use hegel::{Database, HealthCheck, Hegel, Phase, Settings, TestCase, Verbosity};
use nonempty::NonEmpty;
use regex::Regex;
use regex_syntax::hir::{Hir, HirKind};
use regex_syntax::ParserBuilder;
use rmcp::model::{JsonObject, Tool};
use serde_json::{Number, Value as JsonValue};

use crate::{ToolInvocation, ToolPredicate};

mod corpus;
mod schema;

pub(crate) use corpus::ValueCorpus;
use schema::value_matches_type;
#[allow(unused_imports)]
pub(crate) use schema::{
    decode_pointer_segment, path_from_pointer, Constraint, ConstraintKind, PathSegment,
};

#[cfg(test)]
#[path = "../../tests/internal/generator_unit_tests.rs"]
mod tests;

#[cfg(test)]
use corpus::number_to_i64;

const PREDICATE_ATTEMPT_SPAN_LABEL: u64 = 0x7001_0001;
const PATTERN_ATTEMPT_SPAN_LABEL: u64 = 0x7001_0002;
const MAX_PATTERN_LENGTH_ATTEMPTS: usize = 64;

#[derive(Clone, Debug)]
pub(crate) struct PreparedTool {
    tool: Tool,
    patterns: SchemaRegexIndex,
}

impl PreparedTool {
    pub(crate) fn new(tool: Tool) -> Self {
        let patterns = SchemaRegexIndex::from_schema(tool.input_schema.as_ref());
        Self { tool, patterns }
    }

    pub(crate) fn patterns(&self) -> &SchemaRegexIndex {
        &self.patterns
    }
}

impl From<Tool> for PreparedTool {
    fn from(tool: Tool) -> Self {
        Self::new(tool)
    }
}

pub(crate) fn prepare_tools(tools: Vec<Tool>) -> Vec<PreparedTool> {
    tools.into_iter().map(PreparedTool::from).collect()
}

impl Deref for PreparedTool {
    type Target = Tool;

    fn deref(&self) -> &Self::Target {
        &self.tool
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SchemaRegexIndex {
    patterns: HashMap<String, CompiledPattern>,
}

impl SchemaRegexIndex {
    pub(crate) fn from_schema(schema: &JsonObject) -> Self {
        let mut pattern_set = HashSet::new();
        collect_pattern_strings_from_object(schema, &mut pattern_set);
        let patterns = pattern_set
            .into_iter()
            .map(|pattern| {
                let compiled = CompiledPattern::new(&pattern);
                (pattern, compiled)
            })
            .collect();
        Self { patterns }
    }

    fn pattern(&self, pattern: &str) -> Option<&CompiledPattern> {
        self.patterns.get(pattern)
    }
}

#[derive(Clone, Debug)]
struct CompiledPattern {
    generation: Result<CompiledGenerationPattern, PatternGenerationError>,
    validation: Result<Regex, regex::Error>,
}

impl CompiledPattern {
    fn new(pattern: &str) -> Self {
        let validation = Regex::new(pattern);
        let generation = compile_generation_pattern(pattern);
        Self {
            generation,
            validation,
        }
    }
}

#[derive(Clone)]
struct CompiledGenerationPattern {
    pattern: String,
    generator: Arc<RegexGenerator>,
}

impl fmt::Debug for CompiledGenerationPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledGenerationPattern")
            .field("pattern", &self.pattern)
            .finish()
    }
}

#[derive(Clone, Debug)]
enum PatternGenerationError {
    Unsupported(String),
    Parse(String),
}

impl PatternGenerationError {
    fn reason(&self) -> String {
        match self {
            PatternGenerationError::Unsupported(reason) => reason.clone(),
            PatternGenerationError::Parse(error) => {
                format!("pattern must be a valid regex: {error}")
            }
        }
    }
}

/// Errors emitted while generating tool invocations from schema data.
#[derive(Debug)]
pub(crate) enum InvocationError {
    /// No tools are eligible for invocation generation.
    NoEligibleTools,
    /// Schema data could not be interpreted for generation.
    UnsupportedSchema { tool: String, reason: String },
}

impl fmt::Display for InvocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InvocationError::NoEligibleTools => write!(f, "no eligible tools to generate"),
            InvocationError::UnsupportedSchema { tool, reason } => {
                write!(f, "unsupported schema for tool '{tool}': {reason}")
            }
        }
    }
}

impl std::error::Error for InvocationError {}

fn draw_index(tc: &TestCase, len: usize) -> usize {
    debug_assert!(len > 0);
    if len <= 1 {
        0
    } else {
        tc.draw_silent(gs::integers::<usize>().min_value(0).max_value(len - 1))
    }
}

/// Draws a tool invocation from MCP tool schemas using Hegel.
pub(crate) fn draw_invocation(
    tc: &TestCase,
    tools: &[PreparedTool],
    predicate: Option<&ToolPredicate>,
) -> Result<ToolInvocation, InvocationError> {
    if tools.is_empty() {
        return Err(InvocationError::NoEligibleTools);
    }
    for tool in tools {
        validate_input_object_schema(tool.input_schema.as_ref(), tool)?;
    }

    let Some(predicate) = predicate else {
        let idx = draw_index(tc, tools.len());
        let tool = &tools[idx];
        let arguments = draw_input_object(tc, tool)?;
        return Ok(ToolInvocation {
            name: tool.name.clone(),
            arguments: Some(arguments),
        });
    };

    let max_attempts = 64.max(tools.len() * 4);
    for _ in 0..max_attempts {
        tc.start_span(PREDICATE_ATTEMPT_SPAN_LABEL);
        let idx = draw_index(tc, tools.len());
        let tool = &tools[idx];
        let arguments = match draw_input_object(tc, tool) {
            Ok(args) => args,
            Err(error) => {
                tc.stop_span(true);
                return Err(error);
            }
        };
        let input = JsonValue::Object(arguments.clone());
        if predicate(tool.name.as_ref(), &input) {
            tc.stop_span(false);
            return Ok(ToolInvocation {
                name: tool.name.clone(),
                arguments: Some(arguments),
            });
        }
        tc.stop_span(true);
    }
    Err(InvocationError::NoEligibleTools)
}

/// Draws a sequence of tool invocations with length in `len_range`.
pub(crate) fn draw_invocation_sequence(
    tc: &TestCase,
    tools: &[PreparedTool],
    predicate: Option<&ToolPredicate>,
    len_range: std::ops::RangeInclusive<usize>,
) -> Result<Vec<ToolInvocation>, InvocationError> {
    if tools.is_empty() {
        return Err(InvocationError::NoEligibleTools);
    }
    for tool in tools {
        validate_input_object_schema(tool.input_schema.as_ref(), tool)?;
    }

    let mut collection = Collection::new(tc, *len_range.start(), Some(*len_range.end()));
    let mut invocations = Vec::new();
    while collection.more() {
        invocations.push(draw_invocation(tc, tools, predicate)?);
    }
    Ok(invocations)
}

pub(crate) fn draw_invocation_from_corpus(
    tc: &TestCase,
    tools: &[PreparedTool],
    predicate: Option<&ToolPredicate>,
    corpus: &ValueCorpus,
    lenient_sourcing: bool,
) -> Result<Option<ToolInvocation>, InvocationError> {
    Ok(
        draw_invocation_plan_from_corpus(tc, tools, predicate, corpus, lenient_sourcing)?
            .map(|(_tool_index, invocation)| invocation),
    )
}

pub(crate) fn draw_invocation_plan_from_corpus(
    tc: &TestCase,
    tools: &[PreparedTool],
    predicate: Option<&ToolPredicate>,
    corpus: &ValueCorpus,
    lenient_sourcing: bool,
) -> Result<Option<(usize, ToolInvocation)>, InvocationError> {
    validate_state_machine_tools(tools)?;
    let mut callable_tools: Vec<(usize, &PreparedTool, Vec<CallableBranch>)> = Vec::new();
    for (tool_index, tool) in tools.iter().enumerate() {
        if let Some(branches) = callable_branches_for_tool(tool, corpus, lenient_sourcing) {
            callable_tools.push((tool_index, tool, branches));
        }
    }

    if callable_tools.is_empty() {
        return Ok(None);
    }

    let Some(predicate) = predicate else {
        return draw_from_callable_tools(tc, &callable_tools).map(Some);
    };

    let max_attempts = 64.max(callable_tools.len() * 4);
    for _ in 0..max_attempts {
        tc.start_span(PREDICATE_ATTEMPT_SPAN_LABEL);
        let (tool_index, invocation) = match draw_from_callable_tools(tc, &callable_tools) {
            Ok(plan) => plan,
            Err(error) => {
                tc.stop_span(true);
                return Err(error);
            }
        };
        let input = invocation
            .arguments
            .clone()
            .map(JsonValue::Object)
            .unwrap_or(JsonValue::Null);
        if predicate(invocation.name.as_ref(), &input) {
            tc.stop_span(false);
            return Ok(Some((tool_index, invocation)));
        }
        tc.stop_span(true);
    }
    Err(InvocationError::NoEligibleTools)
}

fn draw_from_callable_branch(
    tc: &TestCase,
    branch: &CallableBranch,
    tool: &PreparedTool,
) -> Result<JsonObject, InvocationError> {
    let mut map = JsonObject::new();
    for prop in &branch.properties {
        if prop.optional_toggle && !tc.draw_silent(gs::booleans()) {
            continue;
        }
        let value = match &prop.source {
            PropertySource::CorpusValues(values) => values[draw_index(tc, values.len())].clone(),
            PropertySource::Schema(schema) => draw_schema_value(tc, schema, tool)?,
        };
        map.insert(prop.name.clone(), value);
    }
    Ok(map)
}

fn draw_from_callable_tools(
    tc: &TestCase,
    callable_tools: &[(usize, &PreparedTool, Vec<CallableBranch>)],
) -> Result<(usize, ToolInvocation), InvocationError> {
    let tool_choice = draw_index(tc, callable_tools.len());
    let (tool_index, tool, branches) = &callable_tools[tool_choice];
    let branch_choice = draw_index(tc, branches.len());
    let branch = &branches[branch_choice];
    let map = draw_from_callable_branch(tc, branch, tool)?;

    Ok((
        *tool_index,
        ToolInvocation {
            name: tool.name.clone(),
            arguments: Some(map),
        },
    ))
}

pub(crate) fn validate_state_machine_tools(tools: &[PreparedTool]) -> Result<(), InvocationError> {
    for tool in tools {
        let schema = tool.input_schema.as_ref();
        ensure_object_schema_type(schema, tool)?;

        let required_error = match schema.get("required") {
            Some(JsonValue::Array(required)) => match schema.get("properties") {
                Some(JsonValue::Object(properties)) => {
                    let required_keys = required
                        .iter()
                        .filter_map(JsonValue::as_str)
                        .collect::<Vec<_>>();
                    if required_keys
                        .iter()
                        .all(|key| properties.contains_key(*key))
                    {
                        None
                    } else {
                        Some(InvocationError::UnsupportedSchema {
                            tool: tool.name.to_string(),
                            reason: "inputSchema required must reference known properties"
                                .to_string(),
                        })
                    }
                }
                _ => {
                    if required.is_empty() {
                        None
                    } else {
                        Some(missing_properties_required_error(tool))
                    }
                }
            },
            _ => None,
        };
        if let Some(error) = required_error {
            return Err(error);
        }

        for (name, schema_value) in schema
            .get("properties")
            .and_then(JsonValue::as_object)
            .into_iter()
            .flat_map(|properties| properties.iter())
        {
            let schema_object =
                schema_value
                    .as_object()
                    .ok_or_else(|| InvocationError::UnsupportedSchema {
                        tool: tool.name.to_string(),
                        reason: format!("property '{name}' schema must be an object"),
                    })?;
            if let Err(error) = validate_schema_value(schema_object, tool) {
                let detail = schema_error_detail(error);
                let schema_json = JsonValue::Object(schema_object.clone()).to_string();
                return Err(InvocationError::UnsupportedSchema {
                    tool: tool.name.to_string(),
                    reason: format!(
                        "property '{name}' schema unsupported: {detail}; schema={schema_json}"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn ensure_object_schema_type(schema: &JsonObject, tool: &Tool) -> Result<(), InvocationError> {
    match schema.get("type") {
        Some(JsonValue::String(schema_type)) if schema_type == "object" => Ok(()),
        Some(JsonValue::String(other)) => Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("inputSchema type must be object, got {other}"),
        }),
        Some(_) => Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "inputSchema type must be a string".to_string(),
        }),
        None => Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "inputSchema missing type".to_string(),
        }),
    }
}

fn schema_error_detail(error: InvocationError) -> String {
    match error {
        InvocationError::UnsupportedSchema { reason, .. } => reason,
        InvocationError::NoEligibleTools => "no eligible tools to generate".to_string(),
    }
}

fn missing_properties_required_error(tool: &PreparedTool) -> InvocationError {
    InvocationError::UnsupportedSchema {
        tool: tool.name.to_string(),
        reason: "inputSchema required must be empty when no properties exist".to_string(),
    }
}

#[derive(Clone, Debug)]
enum PropertySource {
    CorpusValues(Vec<JsonValue>),
    Schema(JsonObject),
}

#[derive(Clone, Debug)]
struct CallableProperty {
    name: String,
    source: PropertySource,
    optional_toggle: bool,
}

#[derive(Clone, Debug)]
struct CallableBranch {
    properties: Vec<CallableProperty>,
}

fn callable_branches_for_tool(
    tool: &PreparedTool,
    corpus: &ValueCorpus,
    lenient_sourcing: bool,
) -> Option<Vec<CallableBranch>> {
    let schema = tool.input_schema.as_ref();
    match schema_object_union_branches(schema, tool) {
        Ok(Some((kind, branches, base))) => {
            let omit_optional = matches!(kind, ObjectUnionKind::OneOf);
            let mut required_sets = Vec::with_capacity(branches.len());
            let mut merged_branches = Vec::with_capacity(branches.len());
            for branch in branches {
                let merged = merge_object_schema(&base, &branch);
                required_sets.push(required_key_set(&merged));
                merged_branches.push(merged);
            }
            let mut callable = Vec::new();
            for (idx, merged) in merged_branches.into_iter().enumerate() {
                let forbidden = forbidden_keys_for_oneof(kind, &required_sets, idx);
                if let Some(branch) = callable_branch_for_schema(
                    tool,
                    &merged,
                    corpus,
                    omit_optional,
                    &forbidden,
                    lenient_sourcing,
                ) {
                    callable.push(branch);
                }
            }
            if callable.is_empty() {
                return None;
            }
            return Some(callable);
        }
        Ok(None) => {}
        Err(_) => return None,
    }

    let omit_keys = HashSet::new();
    callable_branch_for_schema(tool, schema, corpus, false, &omit_keys, lenient_sourcing)
        .map(|branch| vec![branch])
}

fn callable_branch_for_schema(
    tool: &PreparedTool,
    schema: &JsonObject,
    corpus: &ValueCorpus,
    omit_optional: bool,
    omit_keys: &HashSet<String>,
    lenient_sourcing: bool,
) -> Option<CallableBranch> {
    if schema.get("$ref").is_some() || schema.get("allOf").is_some() {
        let resolved = resolve_object_schema(schema, tool).ok()?;
        if &resolved != schema {
            return callable_branch_for_schema(
                tool,
                &resolved,
                corpus,
                omit_optional,
                omit_keys,
                lenient_sourcing,
            );
        }
    }

    let properties = match schema.get("properties") {
        Some(JsonValue::Object(map)) => map,
        Some(_) => return None,
        None => {
            let missing_required = schema
                .get("required")
                .and_then(JsonValue::as_array)
                .map(|required| !required.is_empty())
                .unwrap_or(false);
            if missing_required {
                return None;
            }
            return Some(CallableBranch {
                properties: Vec::new(),
            });
        }
    };

    let required_keys = required_key_set(schema);
    let mut callable_props = Vec::with_capacity(properties.len());
    for (name, schema_value) in properties {
        let schema_object = schema_value.as_object()?;
        let required = required_keys.contains(name);
        let allow_schema_fallback = lenient_sourcing || omit_optional;
        match property_source_from_corpus(
            schema_object,
            required,
            corpus,
            tool,
            allow_schema_fallback,
        ) {
            PropertyOutcome::Include(source) => {
                if omit_optional && !required {
                    callable_props.push(CallableProperty {
                        name: name.clone(),
                        source,
                        optional_toggle: true,
                    });
                } else if omit_keys.contains(name) && !required {
                    continue;
                } else {
                    callable_props.push(CallableProperty {
                        name: name.clone(),
                        source,
                        optional_toggle: false,
                    });
                }
            }
            PropertyOutcome::Omit => {}
            PropertyOutcome::MissingRequired => return None,
        }
    }

    Some(CallableBranch {
        properties: callable_props,
    })
}

enum PropertyOutcome {
    Include(PropertySource),
    Omit,
    MissingRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SchemaType {
    String,
    Integer,
    Number,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UncallableReason {
    String,
    Integer,
    Number,
    RequiredValue,
}

fn corpus_fallback_or_missing(
    schema: &JsonObject,
    required: bool,
    tool: &PreparedTool,
    lenient_sourcing: bool,
) -> PropertyOutcome {
    if !required {
        return PropertyOutcome::Omit;
    }
    if lenient_sourcing && validate_schema_value(schema, tool).is_ok() {
        PropertyOutcome::Include(PropertySource::Schema(schema.clone()))
    } else {
        PropertyOutcome::MissingRequired
    }
}

fn property_source_from_corpus(
    schema: &JsonObject,
    required: bool,
    corpus: &ValueCorpus,
    tool: &PreparedTool,
    lenient_sourcing: bool,
) -> PropertyOutcome {
    if schema.get("enum").is_some() {
        return match validate_schema_value(schema, tool) {
            Ok(()) => PropertyOutcome::Include(PropertySource::Schema(schema.clone())),
            Err(_) => {
                if required {
                    PropertyOutcome::MissingRequired
                } else {
                    PropertyOutcome::Omit
                }
            }
        };
    }
    match schema_type_hint(schema) {
        Some(SchemaType::String) => {
            let values = corpus
                .strings()
                .iter()
                .map(|value| JsonValue::String(value.clone()))
                .filter(|value| schema_violations(schema, value, tool.patterns()).is_empty())
                .collect::<Vec<_>>();
            if values.is_empty() {
                corpus_fallback_or_missing(schema, required, tool, lenient_sourcing)
            } else {
                PropertyOutcome::Include(PropertySource::CorpusValues(values))
            }
        }
        Some(SchemaType::Integer) => {
            let values = corpus
                .integers()
                .iter()
                .map(|value| JsonValue::Number(Number::from(*value)))
                .filter(|value| schema_violations(schema, value, tool.patterns()).is_empty())
                .collect::<Vec<_>>();
            if values.is_empty() {
                corpus_fallback_or_missing(schema, required, tool, lenient_sourcing)
            } else {
                PropertyOutcome::Include(PropertySource::CorpusValues(values))
            }
        }
        Some(SchemaType::Number) => {
            let values = corpus
                .numbers()
                .iter()
                .map(|value| JsonValue::Number(value.clone()))
                .filter(|value| schema_violations(schema, value, tool.patterns()).is_empty())
                .collect::<Vec<_>>();
            if values.is_empty() {
                corpus_fallback_or_missing(schema, required, tool, lenient_sourcing)
            } else {
                PropertyOutcome::Include(PropertySource::CorpusValues(values))
            }
        }
        None => match validate_schema_value(schema, tool) {
            Ok(()) => PropertyOutcome::Include(PropertySource::Schema(schema.clone())),
            Err(_) => PropertyOutcome::MissingRequired,
        },
    }
}

fn schema_type_hint(schema: &JsonObject) -> Option<SchemaType> {
    if let Some(schema_type) = schema.get("type").and_then(JsonValue::as_str) {
        return match schema_type {
            "string" => Some(SchemaType::String),
            "integer" => Some(SchemaType::Integer),
            "number" => Some(SchemaType::Number),
            _ => None,
        };
    }
    if let Some(JsonValue::String(_)) = schema.get("const") {
        return Some(SchemaType::String);
    }
    if let Some(JsonValue::Number(_)) = schema.get("const") {
        return Some(SchemaType::Number);
    }
    if let Some(JsonValue::Array(values)) = schema.get("enum") {
        if values
            .iter()
            .all(|value| matches!(value, JsonValue::String(_)))
        {
            return Some(SchemaType::String);
        }
        if values
            .iter()
            .all(|value| matches!(value, JsonValue::Number(_)))
        {
            return Some(SchemaType::Number);
        }
    }
    None
}

fn uncallable_scalar_reason(
    has_match: bool,
    schema_object: &JsonObject,
    tool: &PreparedTool,
    lenient_sourcing: bool,
    missing_reason: UncallableReason,
) -> Option<UncallableReason> {
    if has_match {
        None
    } else if lenient_sourcing {
        validate_schema_value(schema_object, tool)
            .err()
            .map(|_| UncallableReason::RequiredValue)
    } else if validate_schema_value(schema_object, tool).is_err() {
        Some(UncallableReason::RequiredValue)
    } else {
        Some(missing_reason)
    }
}

pub(crate) fn uncallable_reason(
    tool: &PreparedTool,
    corpus: &ValueCorpus,
    lenient_sourcing: bool,
) -> Option<UncallableReason> {
    let schema = tool.input_schema.as_ref();
    let properties = match schema.get("properties") {
        Some(JsonValue::Object(map)) => map,
        Some(_) => return Some(UncallableReason::RequiredValue),
        None => {
            return match schema.get("required") {
                Some(JsonValue::Array(required)) if !required.is_empty() => {
                    Some(UncallableReason::RequiredValue)
                }
                _ => None,
            };
        }
    };

    let mut required_keys = schema
        .get("required")
        .and_then(JsonValue::as_array)
        .map(|required| {
            required
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    required_keys.sort();

    for name in required_keys {
        let Some(schema_value) = properties.get(&name) else {
            return Some(UncallableReason::RequiredValue);
        };
        let Some(schema_object) = schema_value.as_object() else {
            return Some(UncallableReason::RequiredValue);
        };
        if schema_object.get("enum").is_some() {
            if validate_schema_value(schema_object, tool).is_err() {
                return Some(UncallableReason::RequiredValue);
            }
            continue;
        }
        let reason = match schema_type_hint(schema_object) {
            Some(SchemaType::String) => {
                let has_match = corpus
                    .strings()
                    .iter()
                    .map(|value| JsonValue::String(value.clone()))
                    .any(|value| {
                        schema_violations(schema_object, &value, tool.patterns()).is_empty()
                    });
                uncallable_scalar_reason(
                    has_match,
                    schema_object,
                    tool,
                    lenient_sourcing,
                    UncallableReason::String,
                )
            }
            Some(SchemaType::Integer) => {
                let has_match = corpus
                    .integers()
                    .iter()
                    .map(|value| JsonValue::Number(Number::from(*value)))
                    .any(|value| {
                        schema_violations(schema_object, &value, tool.patterns()).is_empty()
                    });
                uncallable_scalar_reason(
                    has_match,
                    schema_object,
                    tool,
                    lenient_sourcing,
                    UncallableReason::Integer,
                )
            }
            Some(SchemaType::Number) => {
                let has_match = corpus
                    .numbers()
                    .iter()
                    .map(|value| JsonValue::Number(value.clone()))
                    .any(|value| {
                        schema_violations(schema_object, &value, tool.patterns()).is_empty()
                    });
                uncallable_scalar_reason(
                    has_match,
                    schema_object,
                    tool,
                    lenient_sourcing,
                    UncallableReason::Number,
                )
            }
            None => validate_schema_value(schema_object, tool)
                .err()
                .map(|_| UncallableReason::RequiredValue),
        };
        if let Some(reason) = reason {
            return Some(reason);
        }
    }

    None
}

fn property_schema_object<'a>(
    name: &str,
    schema_value: &'a JsonValue,
    tool: &Tool,
) -> Result<&'a JsonObject, InvocationError> {
    schema_value
        .as_object()
        .ok_or_else(|| InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("property '{name}' schema must be an object"),
        })
}

fn input_object_properties<'a>(
    schema: &'a JsonObject,
    tool: &PreparedTool,
) -> Result<Option<&'a JsonObject>, InvocationError> {
    let Some(properties_value) = schema.get("properties") else {
        if let Some(JsonValue::Array(required)) = schema.get("required") {
            if !required.is_empty() {
                return Err(missing_properties_required_error(tool));
            }
        }
        return Ok(None);
    };
    let Some(properties) = properties_value.as_object() else {
        return Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "inputSchema properties must be an object".to_string(),
        });
    };
    let required_keys = required_key_set(schema);
    if !required_keys.iter().all(|key| properties.contains_key(key)) {
        return Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "inputSchema required must reference known properties".to_string(),
        });
    }
    Ok(Some(properties))
}

fn validate_input_object_schema(
    schema: &JsonObject,
    tool: &PreparedTool,
) -> Result<(), InvocationError> {
    if schema.get("$ref").is_some() || schema.get("allOf").is_some() {
        let resolved = resolve_object_schema(schema, tool)?;
        if &resolved != schema {
            return validate_input_object_schema(&resolved, tool);
        }
    }

    ensure_object_schema_type(schema, tool)?;

    if let Some((_kind, branches, base)) = schema_object_union_branches(schema, tool)? {
        for branch in branches {
            let merged = merge_object_schema(&base, &branch);
            validate_input_object_schema(&merged, tool)?;
        }
        return Ok(());
    }

    let Some(properties) = input_object_properties(schema, tool)? else {
        return Ok(());
    };

    for (name, schema_value) in properties {
        let schema_object = property_schema_object(name, schema_value, tool)?;
        validate_schema_value(schema_object, tool)?;
    }

    Ok(())
}

fn draw_input_object(tc: &TestCase, tool: &PreparedTool) -> Result<JsonObject, InvocationError> {
    let omit_keys = HashSet::new();
    draw_input_object_for_schema(tc, tool.input_schema.as_ref(), tool, false, &omit_keys)
}

fn draw_input_object_for_schema(
    tc: &TestCase,
    schema: &JsonObject,
    tool: &PreparedTool,
    omit_optional: bool,
    omit_keys: &HashSet<String>,
) -> Result<JsonObject, InvocationError> {
    if schema.get("$ref").is_some() || schema.get("allOf").is_some() {
        let resolved = resolve_object_schema(schema, tool)?;
        if &resolved != schema {
            return draw_input_object_for_schema(tc, &resolved, tool, omit_optional, omit_keys);
        }
    }

    ensure_object_schema_type(schema, tool)?;

    if let Some((kind, branches, base)) = schema_object_union_branches(schema, tool)? {
        let omit_optional = matches!(kind, ObjectUnionKind::OneOf);
        let mut required_sets = Vec::with_capacity(branches.len());
        let mut merged_branches = Vec::with_capacity(branches.len());
        for branch in branches {
            let merged = merge_object_schema(&base, &branch);
            required_sets.push(required_key_set(&merged));
            merged_branches.push(merged);
        }
        let idx = draw_index(tc, merged_branches.len());
        let forbidden = forbidden_keys_for_oneof(kind, &required_sets, idx);
        return draw_input_object_for_schema(
            tc,
            &merged_branches[idx],
            tool,
            omit_optional,
            &forbidden,
        );
    }

    let Some(properties) = input_object_properties(schema, tool)? else {
        return Ok(JsonObject::new());
    };

    let required_keys = required_key_set(schema);
    let mut map = JsonObject::new();
    for (name, schema_value) in properties {
        let schema_object = property_schema_object(name, schema_value, tool)?;
        let required = required_keys.contains(name);
        if omit_optional && !required && !tc.draw_silent(gs::booleans()) {
            continue;
        }
        if !omit_optional && omit_keys.contains(name) && !required {
            continue;
        }
        let value = draw_schema_value(tc, schema_object, tool)?;
        map.insert(name.clone(), value);
    }
    Ok(map)
}

fn string_length_bounds(
    schema: &JsonObject,
    tool: &PreparedTool,
) -> Result<(usize, usize), InvocationError> {
    let min_length = schema
        .get("minLength")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0) as usize;
    let max_length = schema
        .get("maxLength")
        .and_then(JsonValue::as_u64)
        .unwrap_or(16) as usize;
    if max_length < min_length {
        return Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "maxLength must be >= minLength".to_string(),
        });
    }
    Ok((min_length, max_length))
}

fn compiled_generation_pattern<'a>(
    pattern: &str,
    tool: &'a PreparedTool,
) -> Result<&'a CompiledGenerationPattern, InvocationError> {
    let compiled =
        tool.patterns()
            .pattern(pattern)
            .ok_or_else(|| InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "pattern was not compiled".to_string(),
            })?;
    compiled
        .generation
        .as_ref()
        .map_err(|error| InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: error.reason(),
        })
}

fn number_bounds(
    schema: &JsonObject,
    tool: &PreparedTool,
) -> Result<(Option<f64>, Option<f64>), InvocationError> {
    let normalize_zero = |value: f64| if value == 0.0 { 0.0 } else { value };
    let minimum = schema
        .get("minimum")
        .and_then(JsonValue::as_f64)
        .map(normalize_zero);
    let maximum = schema
        .get("maximum")
        .and_then(JsonValue::as_f64)
        .map(normalize_zero);
    if let (Some(minimum), Some(maximum)) = (minimum, maximum) {
        if maximum < minimum {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "maximum must be >= minimum".to_string(),
            });
        }
    }
    Ok((minimum, maximum))
}

fn integer_bounds(schema: &JsonObject, tool: &PreparedTool) -> Result<(i64, i64), InvocationError> {
    let minimum = schema.get("minimum").and_then(JsonValue::as_f64);
    let maximum = schema.get("maximum").and_then(JsonValue::as_f64);
    let min_bound = minimum.map(|value| value.ceil() as i64).unwrap_or(i64::MIN);
    let max_bound = maximum
        .map(|value| value.floor() as i64)
        .unwrap_or(i64::MAX);
    if max_bound < min_bound {
        return Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "maximum must be >= minimum".to_string(),
        });
    }
    Ok((min_bound, max_bound))
}

fn array_bounds_and_items<'a>(
    schema: &'a JsonObject,
    tool: &PreparedTool,
) -> Result<(usize, usize, &'a JsonObject), InvocationError> {
    let min_items = schema
        .get("minItems")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0) as usize;
    let max_items = schema
        .get("maxItems")
        .and_then(JsonValue::as_u64)
        .unwrap_or(4) as usize;
    if max_items < min_items {
        return Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "maxItems must be >= minItems".to_string(),
        });
    }
    let item_schema = schema
        .get("items")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "array schema must include object-valued items".to_string(),
        })?;
    Ok((min_items, max_items, item_schema))
}

fn schema_type_str<'a>(
    schema: &'a JsonObject,
    tool: &PreparedTool,
) -> Result<&'a str, InvocationError> {
    schema
        .get("type")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: "schema type must be a string or array of strings".to_string(),
        })
}

fn nested_object_properties<'a>(
    schema: &'a JsonObject,
    tool: &Tool,
) -> Result<Option<&'a JsonObject>, InvocationError> {
    if let Some(properties) = schema.get("properties").and_then(JsonValue::as_object) {
        if let Some(JsonValue::Array(required)) = schema.get("required") {
            let required_keys = required
                .iter()
                .filter_map(JsonValue::as_str)
                .collect::<Vec<_>>();
            if !required_keys
                .iter()
                .all(|key| properties.contains_key(*key))
            {
                return Err(InvocationError::UnsupportedSchema {
                    tool: tool.name.to_string(),
                    reason: "required must reference known properties".to_string(),
                });
            }
        }
        return Ok(Some(properties));
    }
    if let Some(JsonValue::Array(required)) = schema.get("required") {
        if !required.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "required must be empty when no properties exist".to_string(),
            });
        }
    }
    Ok(None)
}

fn validate_schema_value(schema: &JsonObject, tool: &PreparedTool) -> Result<(), InvocationError> {
    if let Some(resolved) = resolve_schema_ref(schema, tool)? {
        return validate_schema_value(&resolved, tool);
    }
    if schema.get("allOf").is_some() {
        let resolved = resolve_object_schema(schema, tool)?;
        if &resolved != schema {
            return validate_schema_value(&resolved, tool);
        }
    }

    if schema.get("const").is_some() {
        return Ok(());
    }

    if let Some(JsonValue::Array(values)) = schema.get("enum") {
        if values.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "enum must include at least one value".to_string(),
            });
        }
        return Ok(());
    }

    if let Some(branches) = schema_union_branches_for_generation(schema, tool)? {
        for branch in branches {
            validate_schema_value(&branch, tool)?;
        }
        return Ok(());
    }

    match schema_type_str(schema, tool)? {
        "string" => {
            let _ = string_length_bounds(schema, tool)?;
            if let Some(pattern) = schema.get("pattern").and_then(JsonValue::as_str) {
                let _ = compiled_generation_pattern(pattern, tool)?;
            }
            Ok(())
        }
        "number" => {
            let _ = number_bounds(schema, tool)?;
            Ok(())
        }
        "integer" => {
            let _ = integer_bounds(schema, tool)?;
            Ok(())
        }
        "boolean" | "null" => Ok(()),
        "array" => {
            let (_min_items, _max_items, item_schema) = array_bounds_and_items(schema, tool)?;
            validate_schema_value(item_schema, tool)
        }
        "object" => {
            if let Some(properties) = nested_object_properties(schema, tool)? {
                for (name, schema_value) in properties {
                    let schema_object = property_schema_object(name, schema_value, tool)?;
                    validate_schema_value(schema_object, tool)?;
                }
            }
            Ok(())
        }
        other => Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("unsupported schema type '{other}'"),
        }),
    }
}

fn draw_schema_value(
    tc: &TestCase,
    schema: &JsonObject,
    tool: &PreparedTool,
) -> Result<JsonValue, InvocationError> {
    if let Some(resolved) = resolve_schema_ref(schema, tool)? {
        return draw_schema_value(tc, &resolved, tool);
    }
    if schema.get("allOf").is_some() {
        let resolved = resolve_object_schema(schema, tool)?;
        if &resolved != schema {
            return draw_schema_value(tc, &resolved, tool);
        }
    }

    if let Some(value) = schema.get("const") {
        return Ok(value.clone());
    }

    if let Some(JsonValue::Array(values)) = schema.get("enum") {
        if values.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "enum must include at least one value".to_string(),
            });
        }
        return Ok(values[draw_index(tc, values.len())].clone());
    }

    if let Some(branches) = schema_union_branches_for_generation(schema, tool)? {
        let idx = draw_index(tc, branches.len());
        return draw_schema_value(tc, &branches[idx], tool);
    }

    match schema_type_str(schema, tool)? {
        "string" => {
            let (min_length, max_length) = string_length_bounds(schema, tool)?;
            if let Some(pattern) = schema.get("pattern").and_then(JsonValue::as_str) {
                let generation = compiled_generation_pattern(pattern, tool)?;
                for _ in 0..MAX_PATTERN_LENGTH_ATTEMPTS {
                    tc.start_span(PATTERN_ATTEMPT_SPAN_LABEL);
                    let candidate = tc.draw_silent(&*generation.generator);
                    let len = candidate.chars().count();
                    if len >= min_length && len <= max_length {
                        tc.stop_span(false);
                        return Ok(JsonValue::String(candidate));
                    }
                    tc.stop_span(true);
                }
                Err(InvocationError::UnsupportedSchema {
                    tool: tool.name.to_string(),
                    reason: "pattern could not satisfy string length bounds".to_string(),
                })
            } else {
                let value = tc.draw_silent(gs::text().min_size(min_length).max_size(max_length));
                Ok(JsonValue::String(value))
            }
        }
        "number" => {
            let (minimum, maximum) = number_bounds(schema, tool)?;
            let mut generator = gs::floats::<f64>().allow_nan(false).allow_infinity(false);
            if let Some(minimum) = minimum {
                generator = generator.min_value(minimum);
            }
            if let Some(maximum) = maximum {
                generator = generator.max_value(maximum);
            }
            Ok(JsonValue::from(tc.draw_silent(generator)))
        }
        "integer" => {
            let (min_bound, max_bound) = integer_bounds(schema, tool)?;
            let value = tc.draw_silent(
                gs::integers::<i64>()
                    .min_value(min_bound)
                    .max_value(max_bound),
            );
            Ok(JsonValue::from(value))
        }
        "boolean" => Ok(JsonValue::Bool(tc.draw_silent(gs::booleans()))),
        "null" => Ok(JsonValue::Null),
        "array" => {
            let (min_items, max_items, item_schema) = array_bounds_and_items(schema, tool)?;
            let mut collection = Collection::new(tc, min_items, Some(max_items));
            let mut items = Vec::new();
            while collection.more() {
                items.push(draw_schema_value(tc, item_schema, tool)?);
            }
            Ok(JsonValue::Array(items))
        }
        "object" => {
            let Some(properties) = nested_object_properties(schema, tool)? else {
                return Ok(JsonValue::Object(JsonObject::new()));
            };
            let mut map = JsonObject::new();
            for (name, schema_value) in properties {
                let schema_object = property_schema_object(name, schema_value, tool)?;
                let value = draw_schema_value(tc, schema_object, tool)?;
                map.insert(name.clone(), value);
            }
            Ok(JsonValue::Object(map))
        }
        other => Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("unsupported schema type '{other}'"),
        }),
    }
}

fn resolve_schema_ref(
    schema: &JsonObject,
    tool: &Tool,
) -> Result<Option<JsonObject>, InvocationError> {
    let Some(JsonValue::String(reference)) = schema.get("$ref") else {
        return Ok(None);
    };
    if !reference.starts_with("#/") && reference != "#" {
        return Err(InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("schema $ref must be a local reference, got '{reference}'"),
        });
    }
    let root = JsonValue::Object(tool.input_schema.as_ref().clone());
    let target = resolve_pointer_value(&root, reference).ok_or_else(|| {
        InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("schema $ref '{reference}' must point to a schema object"),
        }
    })?;
    let target_object = target
        .as_object()
        .ok_or_else(|| InvocationError::UnsupportedSchema {
            tool: tool.name.to_string(),
            reason: format!("schema $ref '{reference}' must point to a schema object"),
        })?;
    let mut merged = target_object.clone();
    for (key, value) in schema {
        if key != "$ref" {
            merged.insert(key.clone(), value.clone());
        }
    }
    Ok(Some(merged))
}

fn resolve_object_schema(schema: &JsonObject, tool: &Tool) -> Result<JsonObject, InvocationError> {
    if let Some(resolved) = resolve_schema_ref(schema, tool)? {
        return resolve_object_schema(&resolved, tool);
    }

    if let Some(JsonValue::Array(all_of)) = schema.get("allOf") {
        if all_of.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "allOf must include at least one schema object".to_string(),
            });
        }
        let mut merged = schema.clone();
        merged.remove("allOf");
        for (idx, value) in all_of.iter().enumerate() {
            let schema_object =
                value
                    .as_object()
                    .ok_or_else(|| InvocationError::UnsupportedSchema {
                        tool: tool.name.to_string(),
                        reason: format!("allOf[{idx}] schema must be an object"),
                    })?;
            let resolved = resolve_object_schema(schema_object, tool)?;
            merged = merge_object_schema(&merged, &resolved);
        }
        return Ok(merged);
    }

    Ok(schema.clone())
}

fn resolve_pointer_value<'a>(root: &'a JsonValue, pointer: &str) -> Option<&'a JsonValue> {
    if pointer == "#" {
        return Some(root);
    }
    let mut current = root;
    for segment in pointer.split('/').skip(1) {
        let decoded = decode_pointer_segment(segment);
        match current {
            JsonValue::Object(map) => {
                current = map.get(&decoded)?;
            }
            JsonValue::Array(items) => {
                let index = decoded.parse::<usize>().ok()?;
                current = items.get(index)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn resolve_schema_for_validation(schema: &JsonObject, root: &JsonObject) -> Option<JsonObject> {
    if let Some(JsonValue::String(reference)) = schema.get("$ref") {
        if !reference.starts_with("#/") && reference != "#" {
            return None;
        }
        let root_value = JsonValue::Object(root.clone());
        let target = resolve_pointer_value(&root_value, reference)?;
        let target_object = target.as_object()?;
        let mut merged = target_object.clone();
        for (key, value) in schema {
            if key != "$ref" {
                merged.insert(key.clone(), value.clone());
            }
        }
        return Some(merged);
    }

    let JsonValue::Array(all_of) = schema.get("allOf")? else {
        return None;
    };
    let mut merged = schema.clone();
    merged.remove("allOf");
    for value in all_of {
        let schema_object = value.as_object()?;
        let resolved = resolve_schema_for_validation(schema_object, root)
            .unwrap_or_else(|| schema_object.clone());
        merged = merge_object_schema(&merged, &resolved);
    }
    Some(merged)
}

fn schema_union_branches_for_generation(
    schema: &JsonObject,
    tool: &Tool,
) -> Result<Option<Vec<JsonObject>>, InvocationError> {
    if let Some(JsonValue::Array(one_of)) = schema.get("oneOf") {
        if one_of.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "oneOf must include at least one schema object".to_string(),
            });
        }
        let base = schema_without_oneof(schema);
        let mut branches = Vec::with_capacity(one_of.len());
        for (idx, value) in one_of.iter().enumerate() {
            let schema_object =
                value
                    .as_object()
                    .ok_or_else(|| InvocationError::UnsupportedSchema {
                        tool: tool.name.to_string(),
                        reason: format!("oneOf[{idx}] schema must be an object"),
                    })?;
            let resolved = resolve_object_schema(schema_object, tool)?;
            branches.push(merge_object_schema(&base, &resolved));
        }
        return Ok(Some(branches));
    }

    if let Some(JsonValue::Array(any_of)) = schema.get("anyOf") {
        if any_of.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "anyOf must include at least one schema object".to_string(),
            });
        }
        let base = schema_without_anyof(schema);
        let mut branches = Vec::with_capacity(any_of.len());
        for (idx, value) in any_of.iter().enumerate() {
            let schema_object =
                value
                    .as_object()
                    .ok_or_else(|| InvocationError::UnsupportedSchema {
                        tool: tool.name.to_string(),
                        reason: format!("anyOf[{idx}] schema must be an object"),
                    })?;
            let resolved = resolve_object_schema(schema_object, tool)?;
            branches.push(merge_object_schema(&base, &resolved));
        }
        return Ok(Some(branches));
    }

    if let Some(JsonValue::Array(types)) = schema.get("type") {
        if types.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "schema type array must include at least one string".to_string(),
            });
        }
        let mut branches = Vec::with_capacity(types.len());
        for (idx, value) in types.iter().enumerate() {
            let schema_type = value
                .as_str()
                .ok_or_else(|| InvocationError::UnsupportedSchema {
                    tool: tool.name.to_string(),
                    reason: format!(
                        "schema type array must contain strings; found {value} at {idx}"
                    ),
                })?;
            let mut branch = schema.clone();
            branch.insert(
                "type".to_string(),
                JsonValue::String(schema_type.to_string()),
            );
            branches.push(branch);
        }
        return Ok(Some(branches));
    }

    Ok(None)
}

fn normalize_pattern_for_generation(pattern: &str) -> Result<String, String> {
    if pattern.is_empty() {
        return Ok(String::new());
    }
    if contains_boundary_escape(pattern) {
        return Err(
            "pattern uses word boundary escapes which are unsupported for string generation"
                .to_string(),
        );
    }
    let bytes = pattern.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    if bytes.first() == Some(&b'^') {
        start = 1;
    }
    if end > start && bytes[end - 1] == b'$' && !is_escaped(bytes, end - 1) {
        end -= 1;
    }
    Ok(pattern[start..end].to_string())
}

fn contains_boundary_escape(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            if let Some(next) = bytes.get(idx + 1) {
                match *next {
                    b'b' | b'B' | b'A' | b'Z' | b'z' | b'G' => return true,
                    _ => {
                        idx += 2;
                        continue;
                    }
                }
            } else {
                break;
            }
        }
        idx += 1;
    }
    false
}

fn is_escaped(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return false;
    }
    let mut count = 0;
    let mut pos = idx;
    while pos > 0 {
        pos -= 1;
        if bytes[pos] == b'\\' {
            count += 1;
        } else {
            break;
        }
    }
    count % 2 == 1
}

fn collect_pattern_strings_from_object(schema: &JsonObject, patterns: &mut HashSet<String>) {
    if let Some(JsonValue::String(pattern)) = schema.get("pattern") {
        patterns.insert(pattern.clone());
    }
    for value in schema.values() {
        collect_pattern_strings(value, patterns);
    }
}

fn collect_pattern_strings(value: &JsonValue, patterns: &mut HashSet<String>) {
    match value {
        JsonValue::Object(map) => collect_pattern_strings_from_object(map, patterns),
        JsonValue::Array(values) => {
            for value in values {
                collect_pattern_strings(value, patterns);
            }
        }
        _ => {}
    }
}

fn hir_has_max_repetition(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Repetition(rep) => {
            rep.min == u32::MAX || rep.max == Some(u32::MAX) || hir_has_max_repetition(&rep.sub)
        }
        HirKind::Capture(cap) => hir_has_max_repetition(&cap.sub),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => {
            subs.iter().any(hir_has_max_repetition)
        }
        _ => false,
    }
}

fn probe_regex_generator(generator: &Arc<RegexGenerator>) -> Result<(), String> {
    let probe = Arc::clone(generator);
    let settings = Settings::new()
        .test_cases(1)
        .seed(Some(0))
        .database(Database::Disabled)
        .print_blob(false)
        .verbosity(Verbosity::Quiet)
        .suppress_health_check(HealthCheck::all())
        .phases([Phase::Generate]);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        Hegel::new(move |tc: TestCase| {
            let _ = tc.draw_silent(&*probe);
        })
        .settings(settings)
        .run();
    }))
    .map_err(crate::runner::panic_message)
}

fn compile_generation_pattern(
    pattern: &str,
) -> Result<CompiledGenerationPattern, PatternGenerationError> {
    let normalized =
        normalize_pattern_for_generation(pattern).map_err(PatternGenerationError::Unsupported)?;
    let hir = ParserBuilder::new()
        .build()
        .parse(&normalized)
        .map_err(|error| PatternGenerationError::Parse(error.to_string()))?;
    if hir_has_max_repetition(&hir) {
        return Err(PatternGenerationError::Parse(
            "repetition bound cannot be u32::MAX".to_string(),
        ));
    }
    let ascii_pattern = format!("(?a)(?:{normalized})");
    let generator = Arc::new(gs::from_regex(&ascii_pattern));
    probe_regex_generator(&generator).map_err(PatternGenerationError::Parse)?;
    Ok(CompiledGenerationPattern {
        pattern: ascii_pattern,
        generator,
    })
}

fn nonempty_path(path: &[PathSegment]) -> NonEmpty<PathSegment> {
    match path.split_first() {
        Some((head, tail)) => NonEmpty {
            head: head.clone(),
            tail: tail.to_vec(),
        },
        None => NonEmpty::new(PathSegment::Root),
    }
}

pub(crate) fn schema_violations(
    schema: &JsonObject,
    value: &JsonValue,
    patterns: &SchemaRegexIndex,
) -> Vec<Constraint> {
    let mut violations = Vec::new();
    let mut path = Vec::new();
    collect_violations(schema, value, &mut path, &mut violations, patterns);
    violations
}

fn collect_violations(
    schema: &JsonObject,
    value: &JsonValue,
    path: &mut Vec<PathSegment>,
    violations: &mut Vec<Constraint>,
    patterns: &SchemaRegexIndex,
) {
    collect_violations_inner(schema, value, path, violations, patterns, schema);
}

fn collect_violations_inner(
    schema: &JsonObject,
    value: &JsonValue,
    path: &mut Vec<PathSegment>,
    violations: &mut Vec<Constraint>,
    patterns: &SchemaRegexIndex,
    root: &JsonObject,
) {
    if let Some(resolved) = resolve_schema_for_validation(schema, root) {
        collect_violations_inner(&resolved, value, path, violations, patterns, root);
        return;
    }

    match schema_oneof_branches(schema) {
        Ok(Some(one_of)) => {
            let base = schema_without_oneof(schema);
            let mut base_violations = schema_violations_inner(&base, value, patterns, root);
            if !base_violations.is_empty() {
                violations.append(&mut base_violations);
                return;
            }
            let mut matches = 0;
            let mut best = Vec::new();
            for branch in one_of.iter() {
                let branch_violations = schema_violations_inner(branch, value, patterns, root);
                if branch_violations.is_empty() {
                    matches += 1;
                    continue;
                }
                if best.is_empty() {
                    best = branch_violations;
                    continue;
                }
                if branch_violations.len() < best.len() {
                    best = branch_violations;
                }
            }
            if matches == 1 {
                return;
            }
            if matches > 1 {
                violations.push(Constraint {
                    path: nonempty_path(path),
                    kind: ConstraintKind::OneOfMatches(matches),
                });
                return;
            }
            violations.append(&mut best);
            return;
        }
        Ok(None) => {}
        Err(reason) => {
            violations.push(Constraint {
                path: nonempty_path(path),
                kind: ConstraintKind::Schema(reason),
            });
            return;
        }
    }

    match schema_anyof_branches(schema) {
        Ok(Some(any_of)) => {
            let base = schema_without_anyof(schema);
            let mut base_violations = schema_violations_inner(&base, value, patterns, root);
            if !base_violations.is_empty() {
                violations.append(&mut base_violations);
                return;
            }
            let mut best = schema_violations_inner(&any_of.head, value, patterns, root);
            if best.is_empty() {
                return;
            }
            for branch in &any_of.tail {
                let branch_violations = schema_violations_inner(branch, value, patterns, root);
                if branch_violations.is_empty() {
                    return;
                }
                if branch_violations.len() < best.len() {
                    best = branch_violations;
                }
            }
            violations.append(&mut best);
            return;
        }
        Ok(None) => {}
        Err(reason) => {
            violations.push(Constraint {
                path: nonempty_path(path),
                kind: ConstraintKind::Schema(reason),
            });
            return;
        }
    }

    match schema_type_union_branches(schema) {
        Ok(Some(type_union)) => {
            let mut best = schema_violations_inner(&type_union.head, value, patterns, root);
            if best.is_empty() {
                return;
            }
            for branch in &type_union.tail {
                let branch_violations = schema_violations_inner(branch, value, patterns, root);
                if branch_violations.is_empty() {
                    return;
                }
                if branch_violations.len() < best.len() {
                    best = branch_violations;
                }
            }
            violations.append(&mut best);
            return;
        }
        Ok(None) => {}
        Err(reason) => {
            violations.push(Constraint {
                path: nonempty_path(path),
                kind: ConstraintKind::Schema(reason),
            });
            return;
        }
    }

    if let Some(const_value) = schema.get("const") {
        if value != const_value {
            violations.push(Constraint {
                path: nonempty_path(path),
                kind: ConstraintKind::Const(const_value.clone()),
            });
        }
    }

    if let Some(JsonValue::Array(values)) = schema.get("enum") {
        if !values.contains(value) {
            violations.push(Constraint {
                path: nonempty_path(path),
                kind: ConstraintKind::Enum(values.clone()),
            });
        }
    }

    if let Some(JsonValue::String(schema_type)) = schema.get("type") {
        if !value_matches_type(value, schema_type) {
            violations.push(Constraint {
                path: nonempty_path(path),
                kind: ConstraintKind::Type(schema_type.clone()),
            });
            return;
        }
    }

    match value {
        JsonValue::String(value_str) => {
            if let Some(min_length) = schema.get("minLength").and_then(JsonValue::as_u64) {
                if value_str.chars().count() < min_length as usize {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::MinLength(min_length as usize),
                    });
                }
            }
            if let Some(max_length) = schema.get("maxLength").and_then(JsonValue::as_u64) {
                if value_str.chars().count() > max_length as usize {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::MaxLength(max_length as usize),
                    });
                }
            }
            if let Some(JsonValue::String(pattern)) = schema.get("pattern") {
                let compiled = patterns.pattern(pattern);
                let is_match = compiled
                    .and_then(|compiled| compiled.validation.as_ref().ok())
                    .map(|regex| regex.is_match(value_str))
                    .unwrap_or(false);
                if !is_match {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::Pattern(pattern.clone()),
                    });
                }
            }
        }
        JsonValue::Number(number) => {
            if let Some(minimum) = schema.get("minimum").and_then(JsonValue::as_f64) {
                if number.as_f64().is_some_and(|value| value < minimum) {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::Minimum(minimum),
                    });
                }
            }
            if let Some(maximum) = schema.get("maximum").and_then(JsonValue::as_f64) {
                if number.as_f64().is_some_and(|value| value > maximum) {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::Maximum(maximum),
                    });
                }
            }
        }
        JsonValue::Array(items) => {
            if let Some(min_items) = schema.get("minItems").and_then(JsonValue::as_u64) {
                if items.len() < min_items as usize {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::MinItems(min_items as usize),
                    });
                }
            }
            if let Some(max_items) = schema.get("maxItems").and_then(JsonValue::as_u64) {
                if items.len() > max_items as usize {
                    violations.push(Constraint {
                        path: nonempty_path(path),
                        kind: ConstraintKind::MaxItems(max_items as usize),
                    });
                }
            }
            if let Some(JsonValue::Object(item_schema)) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    path.push(PathSegment::Index(index));
                    collect_violations_inner(item_schema, item, path, violations, patterns, root);
                    path.pop();
                }
            }
        }
        JsonValue::Object(map) => {
            if let Some(JsonValue::Array(required)) = schema.get("required") {
                for required_key in required.iter().filter_map(JsonValue::as_str) {
                    if !map.contains_key(required_key) {
                        violations.push(Constraint {
                            path: nonempty_path(path),
                            kind: ConstraintKind::Required(required_key.to_string()),
                        });
                    }
                }
            }
            if let Some(JsonValue::Object(properties)) = schema.get("properties") {
                for (name, property_schema) in properties {
                    if let Some(property_value) = map.get(name) {
                        if let Some(property_schema) = property_schema.as_object() {
                            path.push(PathSegment::Key(name.clone()));
                            collect_violations_inner(
                                property_schema,
                                property_value,
                                path,
                                violations,
                                patterns,
                                root,
                            );
                            path.pop();
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn schema_violations_inner(
    schema: &JsonObject,
    value: &JsonValue,
    patterns: &SchemaRegexIndex,
    root: &JsonObject,
) -> Vec<Constraint> {
    let mut violations = Vec::new();
    let mut path = Vec::new();
    collect_violations_inner(schema, value, &mut path, &mut violations, patterns, root);
    violations
}

fn schema_anyof_branches(schema: &JsonObject) -> Result<Option<NonEmpty<JsonObject>>, String> {
    let Some(value) = schema.get("anyOf") else {
        return Ok(None);
    };
    let JsonValue::Array(any_of) = value else {
        return Err("anyOf must be an array".to_string());
    };
    let (head, tail) = any_of
        .split_first()
        .ok_or_else(|| "anyOf must include at least one schema object".to_string())?;
    let head = head
        .as_object()
        .ok_or_else(|| "anyOf[0] schema must be an object".to_string())?
        .clone();
    let mut tail_out = Vec::with_capacity(tail.len());
    for (idx, value) in tail.iter().enumerate() {
        let idx = idx + 1;
        let schema_object = value
            .as_object()
            .ok_or_else(|| format!("anyOf[{idx}] schema must be an object"))?;
        tail_out.push(schema_object.clone());
    }
    Ok(Some(NonEmpty {
        head,
        tail: tail_out,
    }))
}

fn schema_oneof_branches(schema: &JsonObject) -> Result<Option<NonEmpty<JsonObject>>, String> {
    let Some(value) = schema.get("oneOf") else {
        return Ok(None);
    };
    let JsonValue::Array(one_of) = value else {
        return Err("oneOf must be an array".to_string());
    };
    let (head, tail) = one_of
        .split_first()
        .ok_or_else(|| "oneOf must include at least one schema object".to_string())?;
    let head = head
        .as_object()
        .ok_or_else(|| "oneOf[0] schema must be an object".to_string())?
        .clone();
    let mut tail_out = Vec::with_capacity(tail.len());
    for (idx, value) in tail.iter().enumerate() {
        let idx = idx + 1;
        let schema_object = value
            .as_object()
            .ok_or_else(|| format!("oneOf[{idx}] schema must be an object"))?;
        tail_out.push(schema_object.clone());
    }
    Ok(Some(NonEmpty {
        head,
        tail: tail_out,
    }))
}

fn schema_type_union_branches(schema: &JsonObject) -> Result<Option<NonEmpty<JsonObject>>, String> {
    let Some(value) = schema.get("type") else {
        return Ok(None);
    };
    let JsonValue::Array(types) = value else {
        return Ok(None);
    };
    let (head, tail) = types
        .split_first()
        .ok_or_else(|| "schema type array must include at least one string".to_string())?;
    let schema_type = head
        .as_str()
        .ok_or_else(|| format!("schema type array must contain strings; found {head} at 0"))?;
    let mut head_out = schema.clone();
    head_out.insert(
        "type".to_string(),
        JsonValue::String(schema_type.to_string()),
    );

    let mut tail_out = Vec::with_capacity(tail.len());
    for (idx, value) in tail.iter().enumerate() {
        let idx = idx + 1;
        let schema_type = value.as_str().ok_or_else(|| {
            format!("schema type array must contain strings; found {value} at {idx}")
        })?;
        let mut branch = schema.clone();
        branch.insert(
            "type".to_string(),
            JsonValue::String(schema_type.to_string()),
        );
        tail_out.push(branch);
    }

    Ok(Some(NonEmpty {
        head: head_out,
        tail: tail_out,
    }))
}

fn schema_without_anyof(schema: &JsonObject) -> JsonObject {
    let mut base = schema.clone();
    base.remove("anyOf");
    base
}

fn schema_without_oneof(schema: &JsonObject) -> JsonObject {
    let mut base = schema.clone();
    base.remove("oneOf");
    base
}

fn required_key_set(schema: &JsonObject) -> HashSet<String> {
    schema
        .get("required")
        .and_then(JsonValue::as_array)
        .map(|required| {
            required
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect::<HashSet<_>>()
        })
        .unwrap_or_default()
}

fn forbidden_keys_for_oneof(
    kind: ObjectUnionKind,
    required_sets: &[HashSet<String>],
    idx: usize,
) -> HashSet<String> {
    let mut forbidden = HashSet::new();
    if matches!(kind, ObjectUnionKind::OneOf) {
        for (other_idx, required) in required_sets.iter().enumerate() {
            if other_idx == idx {
                continue;
            }
            for key in required {
                if !required_sets[idx].contains(key) {
                    forbidden.insert(key.clone());
                }
            }
        }
    }
    forbidden
}

fn merge_object_schema(base: &JsonObject, branch: &JsonObject) -> JsonObject {
    let mut merged = base.clone();
    for (key, value) in branch {
        match key.as_str() {
            "properties" => {
                if let (Some(JsonValue::Object(base_props)), JsonValue::Object(branch_props)) =
                    (merged.get_mut("properties"), value)
                {
                    for (prop_key, prop_value) in branch_props {
                        base_props.insert(prop_key.clone(), prop_value.clone());
                    }
                } else {
                    merged.insert(key.clone(), value.clone());
                }
            }
            "required" => {
                if let (Some(JsonValue::Array(base_required)), JsonValue::Array(branch_required)) =
                    (merged.get_mut("required"), value)
                {
                    let mut seen = HashSet::new();
                    let mut combined = Vec::new();
                    for item in base_required.iter().chain(branch_required.iter()) {
                        if let Some(value) = item.as_str() {
                            if seen.insert(value.to_string()) {
                                combined.push(JsonValue::String(value.to_string()));
                            }
                        }
                    }
                    *base_required = combined;
                } else {
                    merged.insert(key.clone(), value.clone());
                }
            }
            _ => {
                merged.insert(key.clone(), value.clone());
            }
        }
    }
    merged
}

#[derive(Clone, Copy, Debug)]
enum ObjectUnionKind {
    OneOf,
    AnyOf,
}

fn schema_object_union_branches(
    schema: &JsonObject,
    tool: &Tool,
) -> Result<Option<(ObjectUnionKind, Vec<JsonObject>, JsonObject)>, InvocationError> {
    if let Some(JsonValue::Array(one_of)) = schema.get("oneOf") {
        if one_of.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "oneOf must include at least one schema object".to_string(),
            });
        }
        let mut branches = Vec::with_capacity(one_of.len());
        for (idx, value) in one_of.iter().enumerate() {
            let schema_object =
                value
                    .as_object()
                    .ok_or_else(|| InvocationError::UnsupportedSchema {
                        tool: tool.name.to_string(),
                        reason: format!("oneOf[{idx}] schema must be an object"),
                    })?;
            branches.push(schema_object.clone());
        }
        return Ok(Some((
            ObjectUnionKind::OneOf,
            branches,
            schema_without_oneof(schema),
        )));
    }

    if let Some(JsonValue::Array(any_of)) = schema.get("anyOf") {
        if any_of.is_empty() {
            return Err(InvocationError::UnsupportedSchema {
                tool: tool.name.to_string(),
                reason: "anyOf must include at least one schema object".to_string(),
            });
        }
        let mut branches = Vec::with_capacity(any_of.len());
        for (idx, value) in any_of.iter().enumerate() {
            let schema_object =
                value
                    .as_object()
                    .ok_or_else(|| InvocationError::UnsupportedSchema {
                        tool: tool.name.to_string(),
                        reason: format!("anyOf[{idx}] schema must be an object"),
                    })?;
            branches.push(schema_object.clone());
        }
        return Ok(Some((
            ObjectUnionKind::AnyOf,
            branches,
            schema_without_anyof(schema),
        )));
    }

    Ok(None)
}
