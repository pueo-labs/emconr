use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

use clap::{Parser, Subcommand, ValueEnum};

use emconr::mcp::serve_stdio;
use emconr::model::{
    Expect, Manifest, ManifestInfo, Receipt, RunMode, Scenario, Verdict, combined_exit_code,
    diff_receipt_maps, diff_receipts, format_delta_allow_blocks, generate_starter_manifest,
    lint_manifest, parse_duration, sha256_bytes, sha256_file, verify_receipt, verify_receipt_map,
};
use emconr::report::{
    format_check_junit, format_check_markdown, format_check_sarif, format_diff_markdown,
    format_diff_text, format_dir_diff_markdown, format_dir_diff_text, format_dir_verify_text,
    format_doctor_text, format_explain_event, format_lint_text, format_receipt_text,
    format_unused_rules_markdown, format_unused_rules_text, format_verify_text, should_use_color,
};
use emconr::runner::{execute_and_build_receipt, load_receipt_file, load_receipt_map_from_dir};
use emconr::supervise::{
    DnsMode, RunConfig, canary::run_internal_canary_child, doctor::run_doctor,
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
        summary_interval: Option<String>,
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
    /// Run every [[scenario]] in EGRESS.toml (or one with --scenario)
    Check {
        #[arg(default_value = "EGRESS.toml")]
        manifest: PathBuf,
        #[arg(long)]
        scenario: Option<String>,
        #[arg(long)]
        receipt_dir: Option<PathBuf>,
        #[arg(long)]
        intoto: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        markdown: bool,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long)]
        junit: Option<PathBuf>,
        #[arg(long)]
        strict_unused: bool,
        #[arg(short = 'j', long, default_value_t = 1)]
        jobs: usize,
        #[arg(long)]
        fail_fast: bool,
        #[arg(long)]
        keep_argv: bool,
        #[arg(long)]
        keep_ci_env: bool,
    },
    /// Statically lint EGRESS.toml for overly broad, shadowed, or risky rules
    Lint {
        #[arg(default_value = "EGRESS.toml")]
        manifest: PathBuf,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        receipt_dir: Option<PathBuf>,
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
        #[arg(long)]
        merge: Option<PathBuf>,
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
    /// Verify a receipt file or receipt directory for internal consistency, manifest parity, and optional binary SHA-256
    Verify {
        receipt: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Speak MCP JSON-RPC 2.0 over stdio (read-only unless --allow-run)
    Mcp {
        #[arg(long)]
        allow_run: bool,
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
            merge,
            mode,
            duration,
            name,
            scenario,
            keep_ci_env,
            overwrite,
            cmd,
        } => cmd_record(RecordArgs {
            output,
            merge,
            mode: mode.into(),
            duration,
            name,
            scenario,
            keep_ci_env,
            overwrite,
            cmd,
        }),
        Commands::Lint {
            manifest,
            strict,
            json,
            receipt_dir,
        } => cmd_lint(&manifest, strict, json, receipt_dir.as_deref()),
        Commands::Diff {
            old_receipt,
            new_receipt,
            json,
            markdown,
        } => cmd_diff(&old_receipt, &new_receipt, json, markdown),
        Commands::Verify {
            receipt,
            manifest,
            binary,
            json,
        } => cmd_verify(&receipt, manifest.as_deref(), binary.as_deref(), json),
        Commands::Mcp { allow_run } => match serve_stdio(allow_run) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("emconr: mcp server error: {e}");
                2
            }
        },
        Commands::Run {
            mode,
            dns_mode,
            duration,
            summary_interval,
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
            summary_interval,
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
            scenario,
            receipt_dir,
            intoto,
            json,
            markdown,
            sarif,
            junit,
            strict_unused,
            jobs,
            fail_fast,
            keep_argv,
            keep_ci_env,
        } => cmd_check(CheckArgs {
            manifest_path: &manifest,
            scenario_filter: scenario.as_deref(),
            receipt_dir: receipt_dir.as_deref(),
            intoto,
            json,
            markdown,
            sarif: sarif.as_deref(),
            junit: junit.as_deref(),
            strict_unused,
            jobs,
            fail_fast,
            keep_argv,
            keep_ci_env,
        }),
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

struct RunArgs {
    mode: Option<RunMode>,
    dns_mode: DnsMode,
    duration: Option<String>,
    summary_interval: Option<String>,
    manifest: Option<PathBuf>,
    receipt: Option<PathBuf>,
    intoto: bool,
    keep_argv: bool,
    keep_ci_env: bool,
    json: bool,
    expect: Expect,
    cmd: Vec<String>,
}

struct RecordArgs {
    output: Option<PathBuf>,
    merge: Option<PathBuf>,
    mode: RunMode,
    duration: String,
    name: Option<String>,
    scenario: String,
    keep_ci_env: bool,
    overwrite: bool,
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
    match (old_path.is_dir(), new_path.is_dir()) {
        (true, true) => {
            let old_map = match load_receipt_map_from_dir(old_path) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("emconr: {e}");
                    return 3;
                }
            };
            let new_map = match load_receipt_map_from_dir(new_path) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("emconr: {e}");
                    return 3;
                }
            };
            let diff = diff_receipt_maps(&old_map, &new_map);
            if json {
                match serde_json::to_string_pretty(&diff) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("emconr: failed to serialize diff: {e}");
                        return 2;
                    }
                }
            } else if markdown {
                print!("{}", format_dir_diff_markdown(&diff));
            } else {
                print!("{}", format_dir_diff_text(&diff));
            }
            return diff.exit_code();
        }
        (true, false) | (false, true) => {
            eprintln!(
                "emconr: cannot diff a directory against a single file ({}, {})",
                old_path.display(),
                new_path.display()
            );
            return 3;
        }
        (false, false) => {}
    }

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

fn cmd_lint(manifest_path: &Path, strict: bool, json: bool, receipt_dir: Option<&Path>) -> i32 {
    let (manifest, _raw) = match Manifest::from_file(manifest_path) {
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
    let receipts = match receipt_dir {
        Some(dir) => match load_receipt_map_from_dir(dir) {
            Ok(map) => map.into_values().collect::<Vec<_>>(),
            Err(e) => {
                eprintln!("emconr: {e}");
                return 3;
            }
        },
        None => Vec::new(),
    };
    let report = lint_manifest(&manifest, &receipts);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize lint report: {e}");
                return 2;
            }
        }
    } else {
        print!("{}", format_lint_text(&report));
    }
    if report.errors > 0 || (strict && report.warnings > 0) {
        1
    } else {
        0
    }
}

fn paths_refer_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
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
    let existing_merge = match args.merge {
        Some(ref merge_path) => {
            let (m, raw_bytes) = match Manifest::from_file(merge_path) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("emconr: {e}");
                    return 3;
                }
            };
            if let Err(e) = m.validate(false) {
                eprintln!("emconr: {e}");
                return 3;
            }
            let raw_str = match String::from_utf8(raw_bytes) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("emconr: {} is not valid UTF-8: {e}", merge_path.display());
                    return 3;
                }
            };
            Some((merge_path.clone(), m, raw_str))
        }
        None => None,
    };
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
        summary_interval: None,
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

    if let Some((merge_path, existing_manifest, existing_raw)) = existing_merge {
        let delta_blocks = format_delta_allow_blocks(&receipt, &existing_manifest);
        match args.output {
            Some(ref out_path) if paths_refer_same_file(out_path, &merge_path) => {
                if delta_blocks.is_empty() {
                    eprintln!(
                        "emconr: no new destinations to add to {}",
                        out_path.display()
                    );
                    return 0;
                }
                let trimmed = existing_raw.trim_end();
                let mut combined = String::with_capacity(trimmed.len() + 256);
                if !trimmed.is_empty() {
                    combined.push_str(trimmed);
                    combined.push_str("\n\n");
                }
                combined.push_str(&delta_blocks.join("\n\n"));
                combined.push('\n');
                if let Err(e) = Manifest::parse_toml(&combined) {
                    eprintln!("emconr: internal error merging manifest: {e}");
                    return 2;
                }
                if let Err(e) = std::fs::write(out_path, &combined) {
                    eprintln!("emconr: failed to write {}: {e}", out_path.display());
                    return 2;
                }
                eprintln!(
                    "emconr: appended {} allow rule(s) to {}",
                    delta_blocks.len(),
                    out_path.display()
                );
            }
            Some(ref out_path) => {
                let body = if delta_blocks.is_empty() {
                    "# No new destinations observed.\n".to_string()
                } else {
                    format!("{}\n", delta_blocks.join("\n\n"))
                };
                if let Err(e) = std::fs::write(out_path, &body) {
                    eprintln!("emconr: failed to write {}: {e}", out_path.display());
                    return 2;
                }
                eprintln!(
                    "emconr: wrote {} delta allow rule(s) to {}",
                    delta_blocks.len(),
                    out_path.display()
                );
            }
            None => {
                if delta_blocks.is_empty() {
                    eprintln!("emconr: no new destinations observed");
                } else {
                    println!("{}", delta_blocks.join("\n\n"));
                }
            }
        }
        return 0;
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
        summary_interval: None,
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
    let summary_interval = match args
        .summary_interval
        .as_deref()
        .or(manifest.defaults.summary_interval.as_deref())
    {
        Some(s) => match parse_duration(s) {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("emconr: {e}");
                return 3;
            }
        },
        None => None,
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
        capture_stdout: args.json,
        forward_stdout: !args.json,
        summary_interval,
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

struct CheckArgs<'a> {
    manifest_path: &'a Path,
    scenario_filter: Option<&'a str>,
    receipt_dir: Option<&'a Path>,
    intoto: bool,
    json: bool,
    markdown: bool,
    sarif: Option<&'a Path>,
    junit: Option<&'a Path>,
    strict_unused: bool,
    jobs: usize,
    fail_fast: bool,
    keep_argv: bool,
    keep_ci_env: bool,
}

struct PreparedScenario<'a> {
    scenario: &'a Scenario,
    mode: RunMode,
    dur_str: &'a str,
    duration: std::time::Duration,
    summary_interval: Option<std::time::Duration>,
}

fn prepare_scenario<'a>(
    manifest: &'a Manifest,
    sc: &'a Scenario,
) -> Result<PreparedScenario<'a>, String> {
    let mode = sc.mode.unwrap_or(manifest.defaults.mode);
    let dur_str = sc
        .duration
        .as_deref()
        .unwrap_or(&manifest.defaults.duration);
    let duration = parse_duration(dur_str).map_err(|e| format!("scenario '{}': {e}", sc.name))?;
    let summary_interval = match sc
        .summary_interval
        .as_deref()
        .or(manifest.defaults.summary_interval.as_deref())
    {
        Some(s) => Some(parse_duration(s).map_err(|e| format!("scenario '{}': {e}", sc.name))?),
        None => None,
    };
    Ok(PreparedScenario {
        scenario: sc,
        mode,
        dur_str,
        duration,
        summary_interval,
    })
}

fn execute_prepared_scenario(
    manifest: &Manifest,
    manifest_info: &ManifestInfo,
    prep: &PreparedScenario<'_>,
    keep_argv: bool,
    keep_ci_env: bool,
    force_capture_stdout: bool,
    quiet_stdout: bool,
) -> Result<Receipt, String> {
    let sc = prep.scenario;
    let capture_stdout = force_capture_stdout
        || quiet_stdout
        || sc
            .workflow
            .as_ref()
            .is_some_and(|w| w.witness_stdout.is_some() || w.fallback_stdout.is_some());
    let cfg = RunConfig {
        argv: sc.run.clone(),
        env_overrides: sc.env.clone(),
        keep_ci_env,
        duration: prep.duration,
        mode: prep.mode,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: manifest.clone(),
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout,
        forward_stdout: !force_capture_stdout && !quiet_stdout,
        summary_interval: prep.summary_interval,
    };
    execute_and_build_receipt(
        &cfg,
        Some(sc.name.clone()),
        Some(manifest_info.clone()),
        manifest.subject.name.clone(),
        sc.expect,
        sc.workflow.as_ref(),
        keep_argv,
        prep.dur_str,
    )
    .map_err(|e| format!("scenario '{}' failed to execute: {e}", sc.name))
}

fn record_scenario_output(
    receipt: Receipt,
    receipt_dir: Option<&Path>,
    intoto: bool,
    quiet_stdout: bool,
    worst_code: &mut i32,
    all_receipts: &mut Vec<Receipt>,
) -> Result<(), String> {
    if let Some(dir) = receipt_dir {
        let sc_name = receipt.run.scenario.as_deref().unwrap_or("scenario");
        let file = dir.join(format!("{sc_name}.json"));
        let serialized = if intoto {
            serde_json::to_string_pretty(&receipt.clone().wrap_intoto())
        } else {
            serde_json::to_string_pretty(&receipt)
        }
        .map_err(|e| format!("failed to serialize receipt for '{sc_name}': {e}"))?;
        std::fs::write(&file, serialized)
            .map_err(|e| format!("failed to write {}: {e}", file.display()))?;
    }
    let code = combined_exit_code(receipt.verdict, &receipt.workflow);
    if code == 2 || (code == 1 && *worst_code == 0) {
        *worst_code = code;
    }
    if !quiet_stdout {
        let sc_name = receipt.run.scenario.as_deref().unwrap_or("-");
        println!("scenario: {sc_name}");
        print!("{}", format_receipt_text(&receipt, should_use_color()));
    }
    all_receipts.push(receipt);
    Ok(())
}

fn cmd_check(args: CheckArgs<'_>) -> i32 {
    if args.jobs == 0 {
        eprintln!("emconr: --jobs must be at least 1");
        return 3;
    }
    let (manifest, raw) = match Manifest::from_file(args.manifest_path) {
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
            args.manifest_path.display()
        );
        return 3;
    }

    let selected: Vec<_> = match args.scenario_filter {
        Some(name) => {
            let matches: Vec<_> = manifest
                .scenario
                .iter()
                .filter(|s| s.name == name)
                .collect();
            if matches.is_empty() {
                eprintln!(
                    "emconr: scenario '{name}' not found in {}",
                    args.manifest_path.display()
                );
                return 3;
            }
            matches
        }
        None => manifest.scenario.iter().collect(),
    };

    let mut prepared = Vec::with_capacity(selected.len());
    for sc in &selected {
        match prepare_scenario(&manifest, sc) {
            Ok(p) => prepared.push(p),
            Err(e) => {
                eprintln!("emconr: {e}");
                return 3;
            }
        }
    }

    let manifest_info = ManifestInfo {
        path: args.manifest_path.to_string_lossy().into_owned(),
        sha256: sha256_bytes(&raw),
    };

    if let Some(dir) = args.receipt_dir
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        eprintln!("emconr: failed to create {}: {e}", dir.display());
        return 3;
    }

    let quiet_stdout = args.json || args.markdown;
    let mut worst_code = 0i32;
    let mut all_receipts = Vec::new();

    if args.jobs <= 1 || prepared.len() <= 1 {
        for prep in &prepared {
            let receipt = match execute_prepared_scenario(
                &manifest,
                &manifest_info,
                prep,
                args.keep_argv,
                args.keep_ci_env,
                false,
                quiet_stdout,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("emconr: {e}");
                    return 2;
                }
            };
            if let Err(e) = record_scenario_output(
                receipt,
                args.receipt_dir,
                args.intoto,
                quiet_stdout,
                &mut worst_code,
                &mut all_receipts,
            ) {
                eprintln!("emconr: {e}");
                return 2;
            }
            if args.fail_fast && worst_code != 0 {
                break;
            }
        }
    } else {
        let workers = args.jobs.min(prepared.len());
        let cursor = Mutex::new(0usize);
        let stop = AtomicBool::new(false);
        let slots: Mutex<Vec<Option<Result<Receipt, String>>>> =
            Mutex::new(vec![None; prepared.len()]);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        if args.fail_fast && stop.load(Ordering::Acquire) {
                            break;
                        }
                        let idx = {
                            let mut guard = cursor.lock().expect("cursor mutex");
                            if *guard >= prepared.len() {
                                break;
                            }
                            let cur = *guard;
                            *guard += 1;
                            cur
                        };
                        if args.fail_fast && stop.load(Ordering::Acquire) {
                            break;
                        }
                        let res = execute_prepared_scenario(
                            &manifest,
                            &manifest_info,
                            &prepared[idx],
                            args.keep_argv,
                            args.keep_ci_env,
                            true,
                            quiet_stdout,
                        );
                        if args.fail_fast {
                            let failed = match &res {
                                Ok(r) => combined_exit_code(r.verdict, &r.workflow) != 0,
                                Err(_) => true,
                            };
                            if failed {
                                stop.store(true, Ordering::Release);
                            }
                        }
                        if let Ok(mut guard) = slots.lock() {
                            guard[idx] = Some(res);
                        }
                    }
                });
            }
        });

        let results = slots.into_inner().expect("slots mutex");
        for item in results.into_iter().flatten() {
            let receipt = match item {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("emconr: {e}");
                    return 2;
                }
            };
            if let Err(e) = record_scenario_output(
                receipt,
                args.receipt_dir,
                args.intoto,
                quiet_stdout,
                &mut worst_code,
                &mut all_receipts,
            ) {
                eprintln!("emconr: {e}");
                return 2;
            }
        }
    }

    let unused_allow_rules: Vec<String> =
        if args.scenario_filter.is_none() && all_receipts.len() == selected.len() {
            let mut used = BTreeSet::new();
            for r in &all_receipts {
                for id in &r.summary.declared_used {
                    used.insert(id.as_str());
                }
            }
            manifest
                .allow
                .iter()
                .filter(|rule| !used.contains(rule.id.as_str()))
                .map(|rule| rule.id.clone())
                .collect()
        } else {
            Vec::new()
        };

    if args.strict_unused && !unused_allow_rules.is_empty() && worst_code == 0 {
        worst_code = 1;
    }

    if let Some(sarif_path) = args.sarif {
        let sarif_out = format_check_sarif(
            &all_receipts,
            &args.manifest_path.to_string_lossy(),
            &unused_allow_rules,
        );
        if let Err(e) = write_output_file(sarif_path, &sarif_out) {
            eprintln!("emconr: failed to write {}: {e}", sarif_path.display());
            return 2;
        }
    }
    if let Some(junit_path) = args.junit {
        let junit_out = format_check_junit(&all_receipts);
        if let Err(e) = write_output_file(junit_path, &junit_out) {
            eprintln!("emconr: failed to write {}: {e}", junit_path.display());
            return 2;
        }
    }

    if args.json {
        if !unused_allow_rules.is_empty() {
            eprint!("{}", format_unused_rules_text(&unused_allow_rules));
        }
        let serialized = if args.intoto {
            let stmts: Vec<_> = all_receipts.into_iter().map(|r| r.wrap_intoto()).collect();
            serde_json::to_string_pretty(&stmts)
        } else {
            serde_json::to_string_pretty(&all_receipts)
        };
        match serialized {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize receipts: {e}");
                return 2;
            }
        }
    } else if args.markdown {
        print!("{}", format_check_markdown(&all_receipts));
        print!("{}", format_unused_rules_markdown(&unused_allow_rules));
    } else if !unused_allow_rules.is_empty() {
        print!("{}", format_unused_rules_text(&unused_allow_rules));
    }
    worst_code
}

fn write_output_file(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, content)
}

fn cmd_verify(
    receipt_path: &Path,
    manifest_path: Option<&Path>,
    binary_path: Option<&Path>,
    json: bool,
) -> i32 {
    let loaded_manifest = match manifest_path {
        Some(path) => match Manifest::from_file(path) {
            Ok(pair) => Some(pair),
            Err(e) => {
                eprintln!("emconr: {e}");
                return 3;
            }
        },
        None => None,
    };
    let manifest_ref = loaded_manifest.as_ref().map(|(m, raw)| (m, raw.as_slice()));

    if receipt_path.is_dir() {
        if binary_path.is_some() {
            eprintln!("emconr: --binary applies to a single receipt file, not a directory");
            return 3;
        }
        let receipt_map = match load_receipt_map_from_dir(receipt_path) {
            Ok(map) => map,
            Err(e) => {
                eprintln!("emconr: {e}");
                return 3;
            }
        };
        let verification = verify_receipt_map(&receipt_map, manifest_ref);
        if json {
            match serde_json::to_string_pretty(&verification) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("emconr: failed to serialize verification result: {e}");
                    return 2;
                }
            }
        } else {
            print!("{}", format_dir_verify_text(&verification));
        }
        return if verification.valid { 0 } else { 1 };
    }

    let receipt = match load_receipt_file(receipt_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
    let binary_sha = match binary_path {
        Some(path) => match sha256_file(path) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("emconr: failed to hash {}: {e}", path.display());
                return 3;
            }
        },
        None => None,
    };
    let verification = verify_receipt(&receipt, manifest_ref, binary_sha.as_deref());
    if json {
        match serde_json::to_string_pretty(&verification) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("emconr: failed to serialize verification result: {e}");
                return 2;
            }
        }
    } else {
        print!("{}", format_verify_text(&verification));
    }
    if verification.valid { 0 } else { 1 }
}
