use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use hegel::generators::Collection;
use hegel::TestCase;

use crate::generator::{draw_invocation_plan_from_corpus, InvocationError, PreparedTool};
use crate::session::SessionClient;
use crate::{AssertionSet, RunFailure, ToolPredicate, TraceEntry};

use super::assertions::{
    apply_default_assertions, apply_response_assertions, apply_sequence_assertions,
    attach_failure_reason, attach_response,
};
use super::coverage::CoverageTracker;
use super::linting::evaluate_response_phase;
use super::result::FailureContext;

const STEP_SPAN_LABEL: u64 = 0x7002_0001;

pub(super) struct StateMachineExecution<'a> {
    pub(super) session: &'a SessionClient,
    pub(super) tools: &'a [PreparedTool],
    pub(super) validators: &'a BTreeMap<String, jsonschema::Validator>,
    pub(super) assertions: &'a AssertionSet,
    pub(super) predicate: Option<&'a ToolPredicate>,
    pub(super) sequence_len: RangeInclusive<usize>,
    pub(super) min_len: Option<usize>,
    pub(super) in_band_error_forbidden: bool,
    pub(super) full_trace: bool,
    pub(super) warnings: std::rc::Rc<std::cell::RefCell<Vec<crate::RunWarning>>>,
    pub(super) response_lints: Vec<std::sync::Arc<dyn crate::LintRule>>,
    pub(super) case_index: u64,
    pub(super) trace_sink: Option<std::sync::Arc<dyn crate::TraceSink>>,
}

pub(super) async fn execute_state_machine_sequence(
    tc: &TestCase,
    execution: &StateMachineExecution<'_>,
    tracker: &mut CoverageTracker<'_>,
) -> Result<Vec<TraceEntry>, Box<FailureContext>> {
    let mut trace = Vec::new();
    let mut full_trace = Vec::new();
    let mut invocation_count = 0usize;
    let record_trace = |trace: &[TraceEntry]| {
        if let Some(sink) = execution.trace_sink.as_ref() {
            sink.record(execution.case_index, trace);
        }
    };
    let mut steps = Collection::new(
        tc,
        *execution.sequence_len.start(),
        Some(*execution.sequence_len.end()),
    );
    loop {
        tc.start_span(STEP_SPAN_LABEL);
        if !steps.more() {
            tc.stop_span(false);
            break;
        }
        let (tool_index, invocation) = match draw_invocation_plan_from_corpus(
            tc,
            execution.tools,
            execution.predicate,
            tracker.corpus(),
            tracker.lenient_sourcing(),
        ) {
            Ok(Some(plan)) => {
                tc.stop_span(false);
                plan
            }
            Ok(None) => {
                tc.stop_span(true);
                break;
            }
            Err(InvocationError::NoEligibleTools) if invocation_count > 0 => {
                tc.stop_span(true);
                break;
            }
            Err(error) => {
                tc.stop_span(true);
                let failure_trace = if execution.full_trace {
                    full_trace.clone()
                } else {
                    trace.clone()
                };
                record_trace(&failure_trace);
                return Err(Box::new(FailureContext {
                    failure: RunFailure::new(error.to_string()),
                    trace: failure_trace,
                    coverage: None,
                    corpus: None,
                    positive_error: true,
                }));
            }
        };

        invocation_count += 1;
        trace.push(TraceEntry::tool_call(invocation.clone()));
        if execution.full_trace {
            full_trace.push(TraceEntry::tool_call(invocation.clone()));
        }
        let response = match execution.session.call_tool(invocation.clone()).await {
            Ok(response) => response,
            Err(error) => {
                let reason = format!("session error: {error}");
                if execution.full_trace {
                    attach_failure_reason(&mut full_trace, reason.clone());
                    record_trace(&full_trace);
                    return Err(Box::new(FailureContext {
                        failure: RunFailure::new(reason),
                        trace: full_trace.clone(),
                        coverage: None,
                        corpus: None,
                        positive_error: true,
                    }));
                }
                attach_failure_reason(&mut trace, reason.clone());
                record_trace(&trace);
                return Err(Box::new(FailureContext {
                    failure: RunFailure::new(reason),
                    trace: trace.clone(),
                    coverage: None,
                    corpus: None,
                    positive_error: true,
                }));
            }
        };

        let entry = TraceEntry::tool_call_with_response(invocation.clone(), response.clone());
        if execution.full_trace {
            let _ = full_trace.pop();
        }
        full_trace.push(entry);
        tracker.record_call(&invocation, &response);
        if response.is_error.unwrap_or(false) {
            tracker.record_failure(invocation.name.as_ref());
        } else {
            tracker.record_success(invocation.name.as_ref());
            tracker.mine_response(invocation.name.as_ref(), &response);
        }

        if let Some(reason) = apply_default_assertions(
            &invocation,
            &response,
            execution.validators,
            execution.in_band_error_forbidden,
        ) {
            let positive_error = true;
            if execution.full_trace {
                attach_response(&mut full_trace, response.clone());
                attach_failure_reason(&mut full_trace, reason.clone());
                record_trace(&full_trace);
                return Err(Box::new(FailureContext {
                    failure: RunFailure::new(reason),
                    trace: full_trace.clone(),
                    coverage: None,
                    corpus: None,
                    positive_error,
                }));
            }
            attach_response(&mut trace, response.clone());
            attach_failure_reason(&mut trace, reason.clone());
            record_trace(&trace);
            return Err(Box::new(FailureContext {
                failure: RunFailure::new(reason),
                trace: trace.clone(),
                coverage: None,
                corpus: None,
                positive_error,
            }));
        }

        if !execution.response_lints.is_empty() {
            let tool = &execution.tools[tool_index];
            let context = crate::ResponseLintContext {
                tool,
                invocation: &invocation,
                response: &response,
            };
            if let Some(failure) = evaluate_response_phase(
                &execution.response_lints,
                &context,
                &mut execution.warnings.borrow_mut(),
            ) {
                if execution.full_trace {
                    attach_response(&mut full_trace, response.clone());
                    attach_failure_reason(&mut full_trace, failure.reason.clone());
                    record_trace(&full_trace);
                    return Err(Box::new(FailureContext {
                        failure,
                        trace: full_trace.clone(),
                        coverage: None,
                        corpus: None,
                        positive_error: true,
                    }));
                }
                attach_response(&mut trace, response.clone());
                attach_failure_reason(&mut trace, failure.reason.clone());
                record_trace(&trace);
                return Err(Box::new(FailureContext {
                    failure,
                    trace: trace.clone(),
                    coverage: None,
                    corpus: None,
                    positive_error: true,
                }));
            }
        }

        if let Some(reason) =
            apply_response_assertions(execution.assertions, &invocation, &response)
        {
            if execution.full_trace {
                attach_response(&mut full_trace, response.clone());
                attach_failure_reason(&mut full_trace, reason.clone());
                record_trace(&full_trace);
                return Err(Box::new(FailureContext {
                    failure: RunFailure::new(reason),
                    trace: full_trace.clone(),
                    coverage: None,
                    corpus: None,
                    positive_error: true,
                }));
            }
            attach_response(&mut trace, response.clone());
            attach_failure_reason(&mut trace, reason.clone());
            record_trace(&trace);
            return Err(Box::new(FailureContext {
                failure: RunFailure::new(reason),
                trace: trace.clone(),
                coverage: None,
                corpus: None,
                positive_error: true,
            }));
        }
    }

    if let Some(min_len) = execution.min_len {
        if invocation_count < min_len {
            let reason = format!(
                "state-machine generator failed to reach minimum sequence length ({min_len})"
            );
            if execution.full_trace {
                attach_failure_reason(&mut full_trace, reason.clone());
                record_trace(&full_trace);
                return Err(Box::new(FailureContext {
                    failure: RunFailure::new(reason),
                    trace: full_trace.clone(),
                    coverage: None,
                    corpus: None,
                    positive_error: false,
                }));
            }
            attach_failure_reason(&mut trace, reason.clone());
            record_trace(&trace);
            return Err(Box::new(FailureContext {
                failure: RunFailure::new(reason),
                trace: trace.clone(),
                coverage: None,
                corpus: None,
                positive_error: false,
            }));
        }
    }

    if let Some(reason) = apply_sequence_assertions(execution.assertions, &full_trace) {
        if execution.full_trace {
            attach_failure_reason(&mut full_trace, reason.clone());
            record_trace(&full_trace);
            return Err(Box::new(FailureContext {
                failure: RunFailure::new(reason),
                trace: full_trace.clone(),
                coverage: None,
                corpus: None,
                positive_error: true,
            }));
        }
        attach_failure_reason(&mut trace, reason.clone());
        record_trace(&trace);
        return Err(Box::new(FailureContext {
            failure: RunFailure::new(reason),
            trace: trace.clone(),
            coverage: None,
            corpus: None,
            positive_error: true,
        }));
    }

    let corpus = tracker.corpus();
    let corpus_size = corpus.strings().len() + corpus.numbers().len();
    tc.target_labelled(corpus_size as f64, "corpus_values");
    tc.target_labelled(tracker.distinct_called_tools() as f64, "distinct_tools");

    let selected = if execution.full_trace {
        full_trace
    } else {
        trace
    };
    if let Some(sink) = execution.trace_sink.as_ref() {
        sink.record(execution.case_index, &selected);
    }
    Ok(selected)
}
