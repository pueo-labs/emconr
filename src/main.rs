use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use emconr::model::{
    ArgvField, BUILTIN_REFUSED_RESOLVER_SOCKETS, EnvironmentInfo, Expect, Manifest, ManifestInfo,
    RECEIPT_SCHEMA_V1, Receipt, RunInfo, RunMode, SubjectInfo, SummaryInfo, ToolInfo, Verdict,
    WorkflowExpect, WorkflowObservations, WorkflowResult, combined_exit_code, diff_receipts,
    evaluate_verdict, evaluate_workflow, generate_starter_manifest, parse_duration,
    receipt::rfc3339_now_utc, sha256_bytes, sha256_file,
};
use emconr::report::{
    format_diff_markdown, format_diff_text, format_doctor_text, format_explain_event,
    format_receipt_text, should_use_color,
};
use emconr::supervise::{
    DnsMode, RunConfig,
    canary::run_internal_canary_child,
    doctor::{kernel_release, run_doctor},
    run_command,
};

#[derive(Parser)]
#[command(
    name = "emconr",
    version,
    about = "Run a program with the network unplugged, record egress attempts, and compare against EGRESS.toml"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Seccomp,
    Sink,
    Both,
}

impl From<ModeArg> for RunMode {
    fn from(m: ModeArg) -> Self {
        match m {
            ModeArg::Seccomp => RunMode::Seccomp,
            ModeArg::Sink => RunMode::Sink,
            ModeArg::Both => RunMode::Both,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum DnsModeArg {
    Answer,
    FakeNoReply,
}

impl From<DnsModeArg> for DnsMode {
    fn from(d: DnsModeArg) -> Self {
        match d {
            DnsModeArg::Answer => DnsMode::AnswerInSupervisor,
            DnsModeArg::FakeNoReply => DnsMode::FakeNoReply,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Run a command under emconr and write a receipt
    Run {
        #[arg(long, value_enum)]
        mode: Option<ModeArg>,
        #[arg(long, value_enum, hide = true, default_value = "answer")]
        dns_mode: DnsModeArg,
        #[arg(long)]
        duration: Option<String>,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        receipt: Option<PathBuf>,
        #[arg(long)]
        intoto: bool,
        #[arg(long)]
        keep_argv: bool,
        #[arg(long)]
        keep_ci_env: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, value_parser = ["silent", "declared"], default_value = "silent")]
        expect: String,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Run every [[scenario]] in EGRESS.toml
    Check {
        #[arg(default_value = "EGRESS.toml")]
        manifest: PathBuf,
        #[arg(long)]
        receipt_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        keep_argv: bool,
        #[arg(long)]
        keep_ci_env: bool,
    },
    /// Inspect kernel, seccomp, pidfd_getfd, userns, and run canary self-test
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Plain-language explanation of a receipt JSON file
    Explain {
        receipt: PathBuf,
        event: Option<u64>,
    },
    /// Run the built-in noisy demo fixture
    Demo {
        #[arg(long)]
        json: bool,
    },
    /// Run a command and emit a starter EGRESS.toml with why = "TODO" entries
    Record {
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "sink")]
        mode: ModeArg,
        #[arg(long, default_value = "60s")]
        duration: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "recorded")]
        scenario: String,
        #[arg(long)]
        keep_ci_env: bool,
        #[arg(long)]
        overwrite: bool,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Compare destinations between two local receipt JSON files
    Diff {
        old_receipt: PathBuf,
        new_receipt: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        markdown: bool,
    },
    #[command(hide = true)]
    InternalCanary,
    #[command(hide = true)]
    InternalDemoSubject,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::InternalCanary => run_internal_canary_child(),
        Commands::InternalDemoSubject => run_internal_demo_subject(),
        Commands::Doctor { json } => cmd_doctor(json),
        Commands::Explain { receipt, event } => cmd_explain(&receipt, event),
        Commands::Demo { json } => cmd_demo(json),
        Commands::Record {
            output,
            mode,
            duration,
            name,
            scenario,
            keep_ci_env,
            overwrite,
            cmd,
        } => cmd_record(RecordArgs {
            output,
            mode: mode.into(),
            duration,
            name,
            scenario,
            keep_ci_env,
            overwrite,
            cmd,
        }),
        Commands::Diff {
            old_receipt,
            new_receipt,
            json,
            markdown,
        } => cmd_diff(&old_receipt, &new_receipt, json, markdown),
        Commands::Run {
            mode,
            dns_mode,
            duration,
            manifest,
            receipt,
            intoto,
            keep_argv,
            keep_ci_env,
            json,
            expect,
            cmd,
        } => cmd_run(RunArgs {
            mode: mode.map(Into::into),
            dns_mode: dns_mode.into(),
            duration,
            manifest,
            receipt,
            intoto,
            keep_argv,
            keep_ci_env,
            json,
            expect: if expect == "declared" {
                Expect::Declared
            } else {
                Expect::Silent
            },
            cmd,
        }),
        Commands::Check {
            manifest,
            receipt_dir,
            json,
            keep_argv,
            keep_ci_env,
        } => cmd_check(
            &manifest,
            receipt_dir.as_deref(),
            json,
            keep_argv,
            keep_ci_env,
        ),
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

struct RunArgs {
    mode: Option<RunMode>,
    dns_mode: DnsMode,
    duration: Option<String>,
    manifest: Option<PathBuf>,
    receipt: Option<PathBuf>,
    intoto: bool,
    keep_argv: bool,
    keep_ci_env: bool,
    json: bool,
    expect: Expect,
    cmd: Vec<String>,
}

fn cmd_doctor(json: bool) -> i32 {
    let report = run_doctor();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize doctor report: {e}");
                return 2;
            }
        }
    } else {
        print!("{}", format_doctor_text(&report));
    }
    if report.ready_for_seccomp { 0 } else { 2 }
}

struct RecordArgs {
    output: Option<PathBuf>,
    mode: RunMode,
    duration: String,
    name: Option<String>,
    scenario: String,
    keep_ci_env: bool,
    overwrite: bool,
    cmd: Vec<String>,
}

fn load_receipt_file(path: &Path) -> Result<Receipt, String> {
    let data = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    match serde_json::from_str::<Receipt>(&data) {
        Ok(r) => Ok(r),
        Err(e) => match serde_json::from_str::<emconr::model::InTotoStatement>(&data) {
            Ok(stmt) => Ok(stmt.predicate),
            Err(_) => Err(format!("invalid receipt JSON in {}: {e}", path.display())),
        },
    }
}

fn cmd_explain(path: &Path, event_seq: Option<u64>) -> i32 {
    let receipt = match load_receipt_file(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
    match format_explain_event(&receipt, event_seq) {
        Ok(s) => {
            print!("{s}");
            0
        }
        Err(e) => {
            eprintln!("emconr: {e}");
            3
        }
    }
}

fn cmd_diff(old_path: &Path, new_path: &Path, json: bool, markdown: bool) -> i32 {
    let old = match load_receipt_file(old_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
    let new = match load_receipt_file(new_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
    let diff = diff_receipts(&old, &new);
    if json {
        match serde_json::to_string_pretty(&diff) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize diff: {e}");
                return 2;
            }
        }
    } else if markdown {
        print!("{}", format_diff_markdown(&diff));
    } else {
        print!("{}", format_diff_text(&diff));
    }
    diff.exit_code()
}

fn cmd_record(args: RecordArgs) -> i32 {
    if let Some(ref out_path) = args.output
        && out_path.exists()
        && !args.overwrite
    {
        eprintln!(
            "emconr: {} already exists (pass --overwrite to replace)",
            out_path.display()
        );
        return 3;
    }
    let duration = match parse_duration(&args.duration) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
    let subject_name = args.name.unwrap_or_else(|| {
        Path::new(&args.cmd[0])
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("subject")
            .to_string()
    });
    let manifest = Manifest::empty(args.mode, args.duration.clone());
    let cfg = RunConfig {
        argv: args.cmd.clone(),
        env_overrides: BTreeMap::new(),
        keep_ci_env: args.keep_ci_env,
        duration,
        mode: args.mode,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest,
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: args.output.is_none(),
        forward_stdout: args.output.is_some(),
    };
    let receipt = match execute_and_build_receipt(
        &cfg,
        Some(args.scenario.clone()),
        None,
        Some(subject_name.clone()),
        Expect::Silent,
        None,
        false,
        &args.duration,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: failed to run subject for record: {e}");
            return 2;
        }
    };
    if receipt.verdict == Verdict::Inconclusive {
        eprintln!(
            "emconr: refusing to generate manifest from inconclusive run (coverage incomplete)"
        );
        return 2;
    }
    let generated = generate_starter_manifest(
        &receipt,
        &subject_name,
        &args.scenario,
        &args.cmd,
        args.mode,
        &args.duration,
    );
    if let Err(e) = Manifest::parse_toml(&generated) {
        eprintln!("emconr: internal error generating manifest: {e}");
        return 2;
    }
    match args.output {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, &generated) {
                eprintln!("emconr: failed to write {}: {e}", path.display());
                return 2;
            }
            eprintln!("emconr: wrote starter manifest to {}", path.display());
        }
        None => print!("{generated}"),
    }
    0
}

fn run_internal_demo_subject() -> i32 {
    let addr = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 42), 443);
    let _ = TcpStream::connect(addr);
    0
}

fn cmd_demo(json: bool) -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("emconr: current_exe failed: {e}");
            return 2;
        }
    };
    let manifest = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cfg = RunConfig {
        argv: vec![
            exe.to_string_lossy().into_owned(),
            "internal-demo-subject".to_string(),
        ],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: std::time::Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: manifest.clone(),
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: !json,
    };
    match execute_and_build_receipt(
        &cfg,
        Some("demo".to_string()),
        None,
        None,
        Expect::Silent,
        None,
        false,
        "10s",
    ) {
        Ok(receipt) => {
            if json {
                match serde_json::to_string_pretty(&receipt) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("emconr: failed to serialize receipt: {e}");
                        return 2;
                    }
                }
            } else {
                print!("{}", format_receipt_text(&receipt, should_use_color()));
                println!("(demo uses a synthetic documentation address 203.0.113.42:443)");
            }
            receipt.verdict.exit_code()
        }
        Err(e) => {
            eprintln!("emconr: demo failed: {e}");
            2
        }
    }
}

fn cmd_run(args: RunArgs) -> i32 {
    let (manifest, manifest_info) = match args.manifest {
        Some(ref path) => match Manifest::from_file(path) {
            Ok((m, raw)) => (
                m,
                Some(ManifestInfo {
                    path: path.to_string_lossy().into_owned(),
                    sha256: sha256_bytes(&raw),
                }),
            ),
            Err(e) => {
                eprintln!("emconr: {e}");
                return 3;
            }
        },
        None => (
            Manifest::empty(
                args.mode.unwrap_or(RunMode::Seccomp),
                args.duration.clone().unwrap_or_else(|| "60s".to_string()),
            ),
            None,
        ),
    };

    let mode = args.mode.unwrap_or(manifest.defaults.mode);
    let dur_str = args
        .duration
        .unwrap_or_else(|| manifest.defaults.duration.clone());
    let duration = match parse_duration(&dur_str) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };

    let cfg = RunConfig {
        argv: args.cmd,
        env_overrides: BTreeMap::new(),
        keep_ci_env: args.keep_ci_env,
        duration,
        mode,
        dns_mode: args.dns_mode,
        manifest,
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: !args.json,
    };

    let receipt = match execute_and_build_receipt(
        &cfg,
        None,
        manifest_info,
        None,
        args.expect,
        None,
        args.keep_argv,
        &dur_str,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: failed to run subject: {e}");
            return 2;
        }
    };

    if let Some(ref out_path) = args.receipt {
        let json_out = if args.intoto {
            serde_json::to_string_pretty(&receipt.clone().wrap_intoto())
        } else {
            serde_json::to_string_pretty(&receipt)
        };
        match json_out {
            Ok(s) => {
                if let Err(e) = std::fs::write(out_path, s) {
                    eprintln!("emconr: failed to write {}: {e}", out_path.display());
                    return 2;
                }
            }
            Err(e) => {
                eprintln!("emconr: failed to serialize receipt: {e}");
                return 2;
            }
        }
    }

    if args.json {
        let json_out = if args.intoto {
            serde_json::to_string_pretty(&receipt.clone().wrap_intoto())
        } else {
            serde_json::to_string_pretty(&receipt)
        };
        match json_out {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize receipt: {e}");
                return 2;
            }
        }
    } else {
        print!("{}", format_receipt_text(&receipt, should_use_color()));
    }
    receipt.verdict.exit_code()
}

fn cmd_check(
    manifest_path: &Path,
    receipt_dir: Option<&Path>,
    json: bool,
    keep_argv: bool,
    keep_ci_env: bool,
) -> i32 {
    let (manifest, raw) = match Manifest::from_file(manifest_path) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
    if let Err(e) = manifest.validate(true) {
        eprintln!("emconr: {e}");
        return 3;
    }
    if manifest.scenario.is_empty() {
        eprintln!(
            "emconr: {} defines no [[scenario]] entries",
            manifest_path.display()
        );
        return 3;
    }

    let manifest_info = ManifestInfo {
        path: manifest_path.to_string_lossy().into_owned(),
        sha256: sha256_bytes(&raw),
    };

    if let Some(dir) = receipt_dir
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        eprintln!("emconr: failed to create {}: {e}", dir.display());
        return 3;
    }

    let mut worst_code = 0i32;
    let mut all_receipts = Vec::new();
    for sc in &manifest.scenario {
        let mode = sc.mode.unwrap_or(manifest.defaults.mode);
        let dur_str = sc
            .duration
            .as_deref()
            .unwrap_or(&manifest.defaults.duration);
        let duration = match parse_duration(dur_str) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("emconr: scenario '{}': {e}", sc.name);
                return 3;
            }
        };
        let capture_stdout = json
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
            forward_stdout: !json,
        };
        let receipt = match execute_and_build_receipt(
            &cfg,
            Some(sc.name.clone()),
            Some(manifest_info.clone()),
            manifest.subject.name.clone(),
            sc.expect,
            sc.workflow.as_ref(),
            keep_argv,
            dur_str,
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("emconr: scenario '{}' failed to execute: {e}", sc.name);
                return 2;
            }
        };
        if let Some(dir) = receipt_dir {
            let file = dir.join(format!("{}.json", sc.name));
            if let Ok(s) = serde_json::to_string_pretty(&receipt) {
                let _ = std::fs::write(&file, s);
            }
        }
        let code = combined_exit_code(receipt.verdict, &receipt.workflow);
        if code == 2 || (code == 1 && worst_code == 0) {
            worst_code = code;
        }
        if json {
            all_receipts.push(receipt);
        } else {
            println!("scenario: {}", sc.name);
            print!("{}", format_receipt_text(&receipt, should_use_color()));
        }
    }
    if json {
        match serde_json::to_string_pretty(&all_receipts) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize receipts: {e}");
                return 2;
            }
        }
    }
    worst_code
}

#[allow(clippy::too_many_arguments)]
fn execute_and_build_receipt(
    cfg: &RunConfig,
    scenario: Option<String>,
    manifest_info: Option<ManifestInfo>,
    subject_name: Option<String>,
    expect: Expect,
    workflow_expect: Option<&WorkflowExpect>,
    keep_argv: bool,
    dur_str: &str,
) -> std::io::Result<Receipt> {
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

    let mut limits = vec![
        format!("covers code paths exercised during {dur_str}"),
        "beacons firing after the scenario ends are not observed".to_string(),
        format!(
            "built-in resolver sockets refused by default: {}",
            BUILTIN_REFUSED_RESOLVER_SOCKETS.join(", ")
        ),
        "D-Bus org.freedesktop.resolve1 is a documented delegation limit".to_string(),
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
            interpreter: None,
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

fn looks_like_test_suite(argv: &[String]) -> bool {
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
