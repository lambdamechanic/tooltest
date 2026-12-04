use crate::{
    CorpusReport, CoverageReport, MinimizedSequence, RunFailure, RunOutcome, RunResult, RunWarning,
    ToolInvocation, TraceEntry,
};

#[derive(Clone, Debug)]
pub(super) struct FailureContext {
    pub(super) failure: RunFailure,
    pub(super) trace: Vec<TraceEntry>,
    pub(super) coverage: Option<CoverageReport>,
    pub(super) corpus: Option<CorpusReport>,
    pub(super) positive_error: bool,
}

pub(super) enum RunnerOutcome {
    Passed,
    Failed(Box<FailureContext>),
    Panicked(Box<dyn std::any::Any + Send>),
}

pub(super) fn failure_result(
    failure: RunFailure,
    trace: Vec<TraceEntry>,
    minimized: Option<MinimizedSequence>,
    warnings: Vec<RunWarning>,
    coverage: Option<CoverageReport>,
    corpus: Option<CorpusReport>,
) -> RunResult {
    RunResult {
        outcome: RunOutcome::Failure(failure),
        trace,
        minimized,
        warnings,
        coverage,
        corpus,
    }
}

pub(super) fn trace_invocations(trace: &[TraceEntry]) -> Vec<ToolInvocation> {
    trace
        .iter()
        .filter_map(|entry| {
            entry
                .as_tool_call()
                .map(|(invocation, _)| invocation.clone())
        })
        .collect()
}

pub(super) fn run_result_from_panic(
    payload: Box<dyn std::any::Any + Send>,
    trace: Vec<TraceEntry>,
    warnings: Vec<RunWarning>,
    coverage: Option<CoverageReport>,
    corpus: Option<CorpusReport>,
) -> RunResult {
    let reason = panic_message(payload);
    failure_result(
        RunFailure {
            reason: format!("run panicked: {reason}"),
            code: Some("run_panicked".to_string()),
            details: None,
        },
        trace,
        None,
        warnings,
        coverage,
        corpus,
    )
}

pub(crate) fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.as_ref().downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.as_ref().downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

pub(super) fn finalize_state_machine_result(
    outcome: RunnerOutcome,
    last_coverage: Option<CoverageReport>,
    last_corpus: Option<CorpusReport>,
    last_trace: Vec<TraceEntry>,
    warnings: Vec<RunWarning>,
) -> RunResult {
    match outcome {
        RunnerOutcome::Passed => RunResult {
            outcome: RunOutcome::Success,
            trace: Vec::new(),
            minimized: None,
            warnings,
            coverage: last_coverage,
            corpus: last_corpus,
        },
        RunnerOutcome::Failed(failure) => {
            let failure = *failure;
            let trace = failure.trace;
            let invocations = trace_invocations(&trace);
            let minimized = if invocations.is_empty() {
                None
            } else {
                Some(MinimizedSequence { invocations })
            };
            let coverage = if failure.positive_error {
                None
            } else {
                failure.coverage
            };
            failure_result(
                failure.failure,
                trace,
                minimized,
                warnings,
                coverage,
                failure.corpus,
            )
        }
        RunnerOutcome::Panicked(payload) => {
            run_result_from_panic(payload, last_trace, warnings, last_coverage, last_corpus)
        }
    }
}
