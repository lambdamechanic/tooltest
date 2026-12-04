use std::cell::RefCell;
use std::ops::RangeInclusive;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hegel::{
    Database, HealthCheck, Hegel, NondeterminismStrictness, Phase, Settings, TestCase, Verbosity,
};

use crate::generator::validate_state_machine_tools;
use crate::{
    CorpusReport, CoverageReport, RunConfig, RunFailure, RunOutcome, RunResult, RunWarning,
    SessionDriver, TraceEntry,
};

use super::coverage::CoverageTracker;
use super::linting::{evaluate_run_phase, lint_phases};
use super::pre_run::run_pre_run_hook;
use super::prepare::prepare_run;
use super::result::{
    failure_result, finalize_state_machine_result, trace_invocations, FailureContext, RunnerOutcome,
};
use super::state_machine::{execute_state_machine_sequence, StateMachineExecution};

struct CaseFailureSignal;

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct BlockingOutput {
    run_result: std::thread::Result<()>,
    last_trace: Vec<TraceEntry>,
    captured_failure: Option<Box<FailureContext>>,
    last_coverage: Option<CoverageReport>,
    last_corpus: Option<CorpusReport>,
    warnings: Vec<RunWarning>,
}

/// Configuration for property-based test run behavior.
///
/// Downstream crates cannot construct this type via a struct literal; use
/// [`RunnerOptions::new`] to ensure invariants are validated.
///
/// ```rust,compile_fail
/// use tooltest_core::RunnerOptions;
///
/// let _ = RunnerOptions {
///     cases: 0,
///     sequence_len: 0..=0,
/// };
/// ```
#[derive(Clone, Debug)]
pub struct RunnerOptions {
    /// Number of property-based test cases to execute.
    cases: u32,
    /// Range of invocation counts per generated sequence.
    sequence_len: RangeInclusive<usize>,
}

impl RunnerOptions {
    /// Creates runner options, validating that `cases >= 1` and the sequence length range is valid.
    pub fn new(cases: u32, sequence_len: RangeInclusive<usize>) -> Result<Self, String> {
        if cases < 1 {
            return Err("cases must be at least 1".to_string());
        }
        let min_len = *sequence_len.start();
        if min_len < 1 {
            return Err("min-sequence-len must be at least 1".to_string());
        }
        let max_len = *sequence_len.end();
        if min_len > max_len {
            return Err("min-sequence-len must be <= max-sequence-len".to_string());
        }
        Ok(Self {
            cases,
            sequence_len,
        })
    }

    /// Returns the configured number of property-based test cases.
    pub fn cases(&self) -> u32 {
        self.cases
    }

    /// Returns the configured sequence length range.
    pub fn sequence_len(&self) -> RangeInclusive<usize> {
        self.sequence_len.clone()
    }

    pub(crate) fn min_sequence_len(&self) -> usize {
        *self.sequence_len.start()
    }
}

impl Default for RunnerOptions {
    fn default() -> Self {
        Self {
            cases: 32,
            sequence_len: 1..=20,
        }
    }
}

/// Execute a tooltest run using a pre-initialized session.
///
/// Runs apply default assertions that fail on MCP protocol errors, schema-invalid
/// responses, and (when configured) tool result error responses, plus any
/// user-supplied assertion rules.
///
/// Requires a multi-thread Tokio runtime; current-thread runtimes are rejected.
pub async fn run_with_session(
    session: &SessionDriver,
    config: &RunConfig,
    options: RunnerOptions,
) -> RunResult {
    let lint_phases = lint_phases(&config.lints);
    let prepared = match prepare_run(session, config, &lint_phases.list).await {
        Ok(prepared) => prepared,
        Err(result) => return *result,
    };
    let prelude_trace = prepared.prelude_trace;
    let tools = prepared.tools;
    let initial_warnings = prepared.warnings;
    let validators = prepared.validators;

    let handle = tokio::runtime::Handle::current();
    if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread {
        return failure_result(
            RunFailure::new("run_with_session requires a multi-thread Tokio runtime".to_string()),
            Vec::new(),
            None,
            initial_warnings,
            None,
            None,
        );
    }

    if let Err(error) = validate_state_machine_tools(&tools) {
        return failure_result(
            RunFailure::new(error.to_string()),
            prelude_trace,
            None,
            initial_warnings,
            None,
            None,
        );
    }

    let settings = Settings::new()
        .test_cases(options.cases() as u64)
        .derandomize(false)
        .database(Database::Disabled)
        .print_blob(false)
        .verbosity(Verbosity::Quiet)
        .nondeterminism_strictness(NondeterminismStrictness::Quiet)
        .suppress_health_check(HealthCheck::all())
        .phases([Phase::Generate, Phase::Target, Phase::Shrink]);

    let session_client = session.client();
    let config_for_blocking = config.clone();
    let options_for_blocking = options.clone();
    let prelude_for_blocking = prelude_trace.clone();
    let warnings_for_blocking = initial_warnings.clone();
    let response_lints = lint_phases.response.clone();

    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_guard = CancelOnDrop(Arc::clone(&cancelled));
    let cancelled_in_blocking = Arc::clone(&cancelled);

    let blocking_result = tokio::task::spawn_blocking(move || {
        let warnings = Rc::new(RefCell::new(warnings_for_blocking));
        let aggregate_tracker = Rc::new(RefCell::new(CoverageTracker::new(
            &tools,
            &config_for_blocking.state_machine,
            config_for_blocking.uncallable_limit(),
        )));
        let last_trace = Rc::new(RefCell::new(prelude_for_blocking.clone()));
        let last_coverage: Rc<RefCell<Option<CoverageReport>>> = Rc::new(RefCell::new(None));
        let last_corpus: Rc<RefCell<Option<CorpusReport>>> = Rc::new(RefCell::new(None));
        let captured_failure: Rc<RefCell<Option<Box<FailureContext>>>> =
            Rc::new(RefCell::new(None));
        let case_counter = Rc::new(RefCell::new(0u64));

        let run_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let aggregate_tracker = aggregate_tracker.clone();
            let last_trace = last_trace.clone();
            let last_coverage = last_coverage.clone();
            let last_corpus = last_corpus.clone();
            let captured_failure = captured_failure.clone();
            let warnings = warnings.clone();
            let case_counter = case_counter.clone();
            let prelude_trace = prelude_for_blocking;
            let config = config_for_blocking;
            let options = options_for_blocking;
            let tools = tools.clone();

            Hegel::new(move |tc: TestCase| {
                if cancelled_in_blocking.load(Ordering::Relaxed) {
                    return;
                }
                let execution = handle.block_on(async {
                    if let Err(failure) = run_pre_run_hook(&config).await {
                        return Err(Box::new(FailureContext {
                            failure,
                            trace: Vec::new(),
                            coverage: None,
                            corpus: None,
                            positive_error: true,
                        }));
                    }
                    let mut tracker = CoverageTracker::new(
                        &tools,
                        &config.state_machine,
                        config.uncallable_limit(),
                    );
                    // Enforce min-sequence-len even when coverage lint is enabled, so a
                    // run cannot "succeed" with 0 tool calls when all tools are uncallable.
                    let min_len = Some(options.min_sequence_len());
                    let case_index = {
                        let mut counter = case_counter.borrow_mut();
                        let index = *counter;
                        *counter += 1;
                        index
                    };
                    let execution = StateMachineExecution {
                        session: &session_client,
                        tools: &tools,
                        validators: &validators,
                        assertions: &config.assertions,
                        predicate: config.predicate.as_ref(),
                        sequence_len: options.sequence_len(),
                        min_len,
                        in_band_error_forbidden: config.in_band_error_forbidden,
                        full_trace: config.full_trace,
                        warnings: warnings.clone(),
                        response_lints: response_lints.clone(),
                        case_index,
                        trace_sink: config.trace_sink.clone(),
                    };
                    let result =
                        execute_state_machine_sequence(&tc, &execution, &mut tracker).await;
                    let (report, corpus_report) = {
                        let mut aggregate = aggregate_tracker.borrow_mut();
                        aggregate.merge_from(&tracker);
                        let mut report = aggregate.report();
                        apply_uncallable_traces(&mut report, config.show_uncallable);
                        let corpus_report = if config.state_machine.dump_corpus {
                            Some(aggregate.corpus_report())
                        } else {
                            None
                        };
                        (report, corpus_report)
                    };
                    last_coverage.replace(Some(report.clone()));
                    last_corpus.replace(corpus_report.clone());
                    match result {
                        Ok(trace) => Ok(trace),
                        Err(mut failure) => {
                            if failure.positive_error {
                                failure.coverage = None;
                            } else {
                                failure.coverage = Some(report);
                            }
                            failure.corpus = corpus_report;
                            Err(failure)
                        }
                    }
                });

                match execution {
                    Ok(trace) => {
                        let mut full_trace = prelude_trace.clone();
                        full_trace.extend(trace);
                        last_trace.replace(full_trace);
                    }
                    Err(mut failure) => {
                        let mut full_trace = prelude_trace.clone();
                        full_trace.extend(failure.trace);
                        failure.trace = full_trace;
                        if record_captured_failure(&captured_failure, failure) {
                            std::panic::panic_any(CaseFailureSignal);
                        }
                        tc.assume(false);
                    }
                }
            })
            .settings(settings)
            .run();
        }));

        let output = BlockingOutput {
            run_result,
            last_trace: last_trace.borrow().clone(),
            captured_failure: captured_failure.borrow_mut().take(),
            last_coverage: last_coverage.borrow().clone(),
            last_corpus: last_corpus.borrow().clone(),
            warnings: warnings.borrow().clone(),
        };
        output
    })
    .await;
    drop(cancel_guard);

    let (outcome, last_trace, last_coverage, last_corpus, warnings) =
        flatten_blocking_result(blocking_result, &prelude_trace, &initial_warnings);

    let mut run_result = finalize_state_machine_result(
        outcome,
        last_coverage.clone(),
        last_corpus.clone(),
        last_trace,
        warnings,
    );
    let outcome = run_result.outcome.clone();
    let context = crate::RunLintContext {
        coverage: last_coverage.as_ref(),
        corpus: last_corpus.as_ref(),
        coverage_allowlist: config.state_machine.coverage_allowlist.as_deref(),
        coverage_blocklist: config.state_machine.coverage_blocklist.as_deref(),
        outcome: &outcome,
    };
    if let Some(failure) = evaluate_run_phase(&lint_phases.run, &context, &mut run_result.warnings)
    {
        if matches!(outcome, RunOutcome::Success) {
            return failure_result(
                failure,
                Vec::new(),
                None,
                run_result.warnings.clone(),
                run_result.coverage.clone(),
                run_result.corpus.clone(),
            );
        }
    }
    run_result
}

fn failure_rank(failure: &FailureContext) -> (bool, usize, usize, String) {
    let invocations = trace_invocations(&failure.trace);
    let json = serde_json::to_string(&invocations).unwrap_or_default();
    (!failure.positive_error, invocations.len(), json.len(), json)
}

fn record_captured_failure(
    captured: &RefCell<Option<Box<FailureContext>>>,
    candidate: Box<FailureContext>,
) -> bool {
    let mut guard = captured.borrow_mut();
    if !candidate.positive_error && guard.as_ref().is_some_and(|current| current.positive_error) {
        return false;
    }
    let should_replace = match guard.as_ref() {
        None => true,
        Some(current) => failure_rank(&candidate) <= failure_rank(current),
    };
    if should_replace {
        *guard = Some(candidate);
    }
    true
}

fn classify_run_outcome(
    run_result: std::thread::Result<()>,
    captured_failure: Option<Box<FailureContext>>,
) -> RunnerOutcome {
    match (run_result, captured_failure) {
        (Ok(()), None) => RunnerOutcome::Passed,
        (Ok(()), Some(failure)) => RunnerOutcome::Failed(failure),
        (Err(payload), Some(failure)) if payload.is::<CaseFailureSignal>() => {
            RunnerOutcome::Failed(failure)
        }
        (Err(payload), _) => RunnerOutcome::Panicked(payload),
    }
}

fn flatten_blocking_result(
    blocking_result: Result<BlockingOutput, tokio::task::JoinError>,
    prelude_trace: &[TraceEntry],
    initial_warnings: &[RunWarning],
) -> (
    RunnerOutcome,
    Vec<TraceEntry>,
    Option<CoverageReport>,
    Option<CorpusReport>,
    Vec<RunWarning>,
) {
    match blocking_result {
        Ok(output) => (
            classify_run_outcome(output.run_result, output.captured_failure),
            output.last_trace,
            output.last_coverage,
            output.last_corpus,
            output.warnings,
        ),
        Err(join_error) => (
            RunnerOutcome::Panicked(Box::new(join_error.to_string())),
            prelude_trace.to_vec(),
            None,
            None,
            initial_warnings.to_vec(),
        ),
    }
}

fn apply_uncallable_traces(report: &mut CoverageReport, show_uncallable: bool) {
    if !show_uncallable {
        report.uncallable_traces.clear();
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::{
        apply_uncallable_traces, classify_run_outcome, flatten_blocking_result,
        record_captured_failure, BlockingOutput, CaseFailureSignal, FailureContext,
    };
    use crate::runner::result::{
        finalize_state_machine_result, panic_message, run_result_from_panic, RunnerOutcome,
    };
    use crate::{
        CallToolResult, CoverageReport, RunFailure, RunOutcome, RunWarning, ToolInvocation,
        TraceEntry, UncallableToolCall,
    };
    use serde_json::json;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    fn outcome_is_failure(outcome: &RunOutcome) -> bool {
        matches!(outcome, RunOutcome::Failure(_))
    }

    fn outcome_kind(outcome: &RunnerOutcome) -> &'static str {
        match outcome {
            RunnerOutcome::Passed => "passed",
            RunnerOutcome::Failed(_) => "failed",
            RunnerOutcome::Panicked(_) => "panicked",
        }
    }

    fn sample_failure(reason: &str, args: Option<serde_json::Value>) -> FailureContext {
        let invocation = ToolInvocation {
            name: "echo".to_string().into(),
            arguments: args.and_then(|v| v.as_object().cloned()),
        };
        FailureContext {
            failure: RunFailure::new(reason.to_string()),
            trace: vec![TraceEntry::tool_call(invocation)],
            coverage: None,
            corpus: None,
            positive_error: false,
        }
    }

    #[test]
    fn panic_message_handles_str() {
        let payload: Box<dyn std::any::Any + Send> = Box::new("boom");
        assert_eq!(panic_message(payload), "boom");
    }

    #[test]
    fn panic_message_handles_string() {
        let payload: Box<dyn std::any::Any + Send> = Box::new("boom".to_string());
        assert_eq!(panic_message(payload), "boom");
    }

    #[test]
    fn panic_message_handles_unknown() {
        let payload: Box<dyn std::any::Any + Send> = Box::new(42_u64);
        assert_eq!(panic_message(payload), "unknown panic");
    }

    #[test]
    fn run_result_from_panic_builds_failure() {
        let payload: Box<dyn std::any::Any + Send> = Box::new("boom");
        let result =
            run_result_from_panic(payload, Vec::new(), Vec::<RunWarning>::new(), None, None);
        let is_expected = matches!(
            result.outcome,
            RunOutcome::Failure(ref failure)
                if failure.reason.contains("run panicked: boom")
                    && failure.code.as_deref() == Some("run_panicked")
        );
        assert!(is_expected);
    }

    #[test]
    fn finalize_run_result_handles_panic() {
        let outcome = RunnerOutcome::Panicked(Box::new("boom"));
        let result = finalize_state_machine_result(outcome, None, None, Vec::new(), Vec::new());
        assert!(outcome_is_failure(&result.outcome));
    }

    #[test]
    fn finalize_run_result_handles_success() {
        let result = finalize_state_machine_result(
            RunnerOutcome::Passed,
            None,
            None,
            Vec::new(),
            Vec::new(),
        );
        assert!(!outcome_is_failure(&result.outcome));
    }

    #[test]
    fn classify_run_outcome_covers_all_cases() {
        assert_eq!(outcome_kind(&classify_run_outcome(Ok(()), None)), "passed");
        assert_eq!(
            outcome_kind(&classify_run_outcome(
                Ok(()),
                Some(Box::new(sample_failure("ok-fail", None)))
            )),
            "failed"
        );
        assert_eq!(
            outcome_kind(&classify_run_outcome(
                Err(Box::new(CaseFailureSignal)),
                Some(Box::new(sample_failure("signal-fail", None)))
            )),
            "failed"
        );
        assert_eq!(
            outcome_kind(&classify_run_outcome(Err(Box::new("real panic")), None)),
            "panicked"
        );
    }

    #[tokio::test]
    async fn flatten_blocking_result_handles_ok_and_join_error() {
        let ok_output = BlockingOutput {
            run_result: Ok(()),
            last_trace: Vec::new(),
            captured_failure: None,
            last_coverage: None,
            last_corpus: None,
            warnings: Vec::new(),
        };
        let (outcome, _, _, _, _) = flatten_blocking_result(Ok(ok_output), &[], &[]);
        assert_eq!(outcome_kind(&outcome), "passed");

        let join_err = tokio::task::spawn_blocking(|| {
            panic!("worker abort");
        })
        .await
        .expect_err("expected join error");
        let (outcome, trace, _, _, _) =
            flatten_blocking_result(Err(join_err), &[TraceEntry::list_tools()], &[]);
        assert_eq!(outcome_kind(&outcome), "panicked");
        assert_eq!(trace.len(), 1);
    }

    #[test]
    fn record_captured_failure_keeps_minimal_counterexample() {
        let captured = RefCell::new(None);
        let mut initial = sample_failure("big", Some(json!({ "text": "zzzz" })));
        initial.positive_error = true;
        let larger = FailureContext {
            failure: RunFailure::new("two-steps".to_string()),
            trace: vec![initial.trace[0].clone(), initial.trace[0].clone()],
            coverage: None,
            corpus: None,
            positive_error: true,
        };
        let min_len_shortfall = FailureContext {
            failure: RunFailure::new("shortfall".to_string()),
            trace: Vec::new(),
            coverage: None,
            corpus: None,
            positive_error: false,
        };
        let mut smaller = sample_failure("small", Some(json!({ "text": "a" })));
        smaller.positive_error = true;
        let mut equal_lex = sample_failure("lex", Some(json!({ "text": "a" })));
        equal_lex.positive_error = true;

        assert!(record_captured_failure(&captured, Box::new(initial)));
        assert!(record_captured_failure(&captured, Box::new(larger)));
        assert_eq!(
            captured.borrow().as_ref().expect("captured").failure.reason,
            "big"
        );

        assert!(!record_captured_failure(
            &captured,
            Box::new(min_len_shortfall)
        ));
        assert_eq!(
            captured.borrow().as_ref().expect("captured").failure.reason,
            "big"
        );

        let shortfall_only = RefCell::new(None);
        let shortfall_candidate = FailureContext {
            failure: RunFailure::new("shortfall".to_string()),
            trace: Vec::new(),
            coverage: None,
            corpus: None,
            positive_error: false,
        };
        assert!(record_captured_failure(
            &shortfall_only,
            Box::new(shortfall_candidate)
        ));

        assert!(record_captured_failure(&captured, Box::new(smaller)));
        assert_eq!(
            captured.borrow().as_ref().expect("captured").failure.reason,
            "small"
        );

        assert!(record_captured_failure(&captured, Box::new(equal_lex)));
        assert_eq!(
            captured.borrow().as_ref().expect("captured").failure.reason,
            "lex"
        );
    }

    fn sample_report() -> CoverageReport {
        let mut uncallable_traces = BTreeMap::new();
        uncallable_traces.insert(
            "echo".to_string(),
            vec![UncallableToolCall {
                input: ToolInvocation {
                    name: "echo".to_string().into(),
                    arguments: None,
                },
                output: Some(CallToolResult::success(vec![])),
                error: None,
                timestamp: "2026-01-01T00:00:00Z".to_string(),
            }],
        );
        CoverageReport {
            counts: BTreeMap::new(),
            failures: BTreeMap::new(),
            warnings: Vec::new(),
            uncallable_traces,
        }
    }

    #[test]
    fn apply_uncallable_traces_clears_when_disabled() {
        let mut report = sample_report();
        apply_uncallable_traces(&mut report, false);
        assert!(report.uncallable_traces.is_empty());
    }

    #[test]
    fn apply_uncallable_traces_retains_when_enabled() {
        let mut report = sample_report();
        apply_uncallable_traces(&mut report, true);
        assert_eq!(report.uncallable_traces.len(), 1);
    }
}
