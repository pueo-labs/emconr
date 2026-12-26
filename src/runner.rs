use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use crate::model::{
    ArgvField, BUILTIN_REFUSED_DELEGATION_SOCKETS, BUILTIN_REFUSED_RESOLVER_SOCKETS,
    EnvironmentInfo, Expect, Manifest, ManifestInfo, RECEIPT_SCHEMA_V1, Receipt, RunInfo, RunMode,
    SubjectInfo, SummaryInfo, ToolInfo, WorkflowExpect, WorkflowObservations, WorkflowResult,
    evaluate_verdict, evaluate_workflow, parse_duration, receipt::rfc3339_now_utc, sha256_bytes,
    sha256_file,
};
use crate::supervise::{DnsMode, RunConfig, doctor::kernel_release, run_command};

/// Loads a receipt JSON file, also accepting an in-toto Statement v1 wrapper.
pub fn load_receipt_file(path: &Path) -> Result<Receipt, String> {
    let data = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    match serde_json::from_str::<Receipt>(&data) {
        Ok(r) => Ok(r),
        Err(e) => match serde_json::from_str::<crate::model::InTotoStatement>(&data) {
            Ok(stmt) => Ok(stmt.predicate),
            Err(_) => Err(format!("invalid receipt JSON in {}: {e}", path.display())),
        },
    }
}

/// Loads every `*.json` receipt (or in-toto Statement) inside `dir`, keyed by
/// filename stem in sorted order.
pub fn load_receipt_map_from_dir(dir: &Path) -> Result<BTreeMap<String, Receipt>, String> {
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    let mut out = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading entry in {}: {e}", dir.display()))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid receipt filename: {}", path.display()))?
            .to_string();
        let receipt = load_receipt_file(&path)?;
        out.insert(stem, receipt);
    }
    Ok(out)
}

/// Runs `cfg` under the supervisor and builds a complete receipt v1 with
/// independent network observation and workflow acceptance results.
#[allow(clippy::too_many_arguments)]
pub fn execute_and_build_receipt(
    cfg: &RunConfig,
    scenario: Option<String>,
    manifest_info: Option<ManifestInfo>,
    subject_name: Option<String>,
    expect: Expect,
    workflow_expect: Option<&WorkflowExpect>,
    keep_argv: bool,
    dur_str: &str,
) -> io::Result<Receipt> {
    let pre_hashes: Vec<(String, Option<String>)> = match workflow_expect {
        Some(wf) => wf
            .unchanged_files
            .iter()
            .map(|p| (p.clone(), sha256_file(Path::new(p)).ok()))
            .collect(),
        None => Vec::new(),
    };

    let out = run_command(cfg)?;
    let sink_required = matches!(cfg.mode, RunMode::Sink | RunMode::Both);
    let eval = evaluate_verdict(
        &out.events,
        &out.coverage,
        &cfg.manifest,
        expect,
        sink_required,
    );
    let workflow = match workflow_expect {
        Some(wf) => {
            let stdout_text = out
                .captured_stdout
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            let stdout_witness_matched = wf
                .witness_stdout
                .as_deref()
                .is_some_and(|needle| stdout_text.contains(needle));
            let stdout_fallback_matched = wf
                .fallback_stdout
                .as_deref()
                .is_some_and(|needle| stdout_text.contains(needle));
            let witness_file_sha256 = wf.witness_file.as_deref().and_then(|p| {
                let path = Path::new(p);
                let meta = std::fs::metadata(path).ok()?;
                if !meta.is_file() || meta.len() == 0 {
                    return None;
                }
                sha256_file(path).ok()
            });
            let unchanged_results = pre_hashes
                .iter()
                .map(|(p, before)| {
                    let after = sha256_file(Path::new(p)).ok();
                    let ok = before.is_some() && before == &after;
                    (p.clone(), ok)
                })
                .collect();
            let obs = WorkflowObservations {
                subject_exit: out.subject_exit,
                timed_out: out.timed_out,
                stdout_witness_matched,
                stdout_fallback_matched,
                witness_file_sha256,
                unchanged_results,
                process_coverage: eval.process_coverage,
                tree_loopback_listeners: out.tree_loopback_listeners,
                coverage_healthy: out.coverage.is_healthy(sink_required),
            };
            evaluate_workflow(Some(wf), &obs)
        }
        None => WorkflowResult::not_asserted(),
    };
    let exe_sha = sha256_file(&out.resolved_exe).unwrap_or_else(|_| "unknown".to_string());
    let interpreter = detect_shebang_interpreter(&out.resolved_exe);

    let mut limits = vec![
        format!(
            "only paths exercised in this run are covered (elapsed {} ms, configured timeout {dur_str})",
            out.duration_ms
        ),
        "beacons firing after the scenario ends are not observed".to_string(),
        format!(
            "built-in resolver sockets refused by default: {}",
            BUILTIN_REFUSED_RESOLVER_SOCKETS.join(", ")
        ),
        format!(
            "built-in delegation sockets refused by default: {}",
            BUILTIN_REFUSED_DELEGATION_SOCKETS.join(", ")
        ),
        "session D-Bus and desktop portals remain a documented delegation limit (system bus /run/dbus/system_bus_socket refused by default)"
            .to_string(),
    ];
    if !sink_required {
        limits.push(
            "seccomp mode: names seen from DNS queries; connections recorded by address"
                .to_string(),
        );
    }
    if workflow_expect.is_none() {
        limits.push(
            "workflow acceptance not asserted for this scenario (observation-only)".to_string(),
        );
    }
    if looks_like_test_suite(&cfg.argv) || std::env::var_os("PYTEST_CURRENT_TEST").is_some() {
        limits.push(
            "test-suite run covers test paths, not necessarily the default user flow".to_string(),
        );
    }
    if eval.verdict == crate::model::Verdict::Inconclusive {
        let reasons = out.coverage.failure_reasons(sink_required);
        let detail = if reasons.is_empty() {
            "unknown".to_string()
        } else {
            reasons.join(", ")
        };
        limits.push(format!(
            "coverage incomplete ({detail}): missing harness coverage cannot prove silence or clean egress"
        ));
    }

    Ok(Receipt {
        schema: RECEIPT_SCHEMA_V1.to_string(),
        tool: ToolInfo {
            name: "emconr".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        run: RunInfo {
            scenario,
            started_at: rfc3339_now_utc(),
            duration_ms: out.duration_ms,
            mode: out.active_modes,
            kernel: kernel_release(),
            arch: std::env::consts::ARCH.to_string(),
            subject_exit: out.subject_exit,
            timed_out: out.timed_out,
        },
        subject: SubjectInfo {
            name: subject_name,
            path: cfg.argv[0].clone(),
            sha256: exe_sha,
            interpreter,
            argv: if keep_argv {
                ArgvField::Args(cfg.argv.clone())
            } else {
                ArgvField::redacted()
            },
        },
        manifest: manifest_info,
        environment: EnvironmentInfo {
            names_set: out.names_set,
            names_removed: out.names_removed,
        },
        coverage: out.coverage,
        process_coverage: eval.process_coverage,
        events: eval.annotated_events,
        fake_ip_map: out.fake_ip_map,
        summary: SummaryInfo {
            attempts: eval.attempts,
            undeclared: eval.undeclared,
            declared_used: eval.declared_used,
        },
        verdict: eval.verdict,
        workflow,
        limits,
    })
}

/// Loads a manifest strictly (rejecting `why = "TODO"`), finds the exact named
/// scenario, and runs it under the supervisor with the canary enabled and argv
/// redacted unless `keep_argv` is explicitly requested.
pub fn run_named_scenario(
    manifest_path: &Path,
    scenario_name: &str,
    keep_argv: bool,
    keep_ci_env: bool,
    capture_stdout_always: bool,
    forward_stdout: bool,
) -> Result<Receipt, String> {
    let (manifest, raw) = Manifest::from_file(manifest_path).map_err(|e| e.to_string())?;
    manifest.validate(true).map_err(|e| e.to_string())?;
    let sc = manifest
        .scenario
        .iter()
        .find(|s| s.name == scenario_name)
        .ok_or_else(|| {
            format!(
                "scenario '{scenario_name}' not found in {}",
                manifest_path.display()
            )
        })?;
    let mode = sc.mode.unwrap_or(manifest.defaults.mode);
    let dur_str = sc
        .duration
        .as_deref()
        .unwrap_or(&manifest.defaults.duration);
    let duration =
        parse_duration(dur_str).map_err(|e| format!("scenario '{scenario_name}': {e}"))?;
    let summary_interval = match sc
        .summary_interval
        .as_deref()
        .or(manifest.defaults.summary_interval.as_deref())
    {
        Some(s) => Some(parse_duration(s).map_err(|e| format!("scenario '{scenario_name}': {e}"))?),
        None => None,
    };
    let capture_stdout = capture_stdout_always
        || sc
            .workflow
            .as_ref()
            .is_some_and(|w| w.witness_stdout.is_some() || w.fallback_stdout.is_some());
    let cfg = RunConfig {
        argv: sc.run.clone(),
        env_overrides: sc.env.clone(),
        keep_ci_env,
        duration,
        mode,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: manifest.clone(),
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout,
        forward_stdout,
        summary_interval,
    };
    let manifest_info = ManifestInfo {
        path: manifest_path.to_string_lossy().into_owned(),
        sha256: sha256_bytes(&raw),
    };
    execute_and_build_receipt(
        &cfg,
        Some(sc.name.clone()),
        Some(manifest_info),
        manifest.subject.name.clone(),
        sc.expect,
        sc.workflow.as_ref(),
        keep_argv,
        dur_str,
    )
    .map_err(|e| format!("scenario '{scenario_name}' failed to execute: {e}"))
}

/// Detects the interpreter from a `#!` shebang header on script executables.
pub fn detect_shebang_interpreter(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = [0u8; 256];
    let n = file.read(&mut buf).ok()?;
    let slice = &buf[..n];
    let rest = slice.strip_prefix(b"#!")?;
    let line_end = rest
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(rest.len());
    let line = std::str::from_utf8(&rest[..line_end]).ok()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let first = parts.next()?;
    let is_env = first == "env" || first.ends_with("/env");
    if is_env {
        for tok in parts {
            if tok == "-S" || tok.starts_with('-') {
                continue;
            }
            return Some(tok.to_string());
        }
        return Some(first.to_string());
    }
    Some(first.to_string())
}

/// Returns true when `argv` invokes a common test runner whose coverage may
/// differ from the default user flow.
pub fn looks_like_test_suite(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let prog = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    let second = argv.get(1).map(String::as_str);
    match (prog, second) {
        ("cargo" | "go" | "npm", Some("test")) => true,
        ("pytest" | "py.test", _) => true,
        ("python" | "python3", Some("-m")) => {
            matches!(argv.get(2).map(String::as_str), Some("pytest" | "unittest"))
        }
        _ => false,
    }
}

/// Builds an empty `BTreeMap` helper used when no env overrides are provided.
pub fn empty_env() -> BTreeMap<String, String> {
    BTreeMap::new()
}
