use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use emconr::mcp::serve_stdio;
use emconr::model::{
    Expect, Manifest, ManifestInfo, RunMode, Verdict, combined_exit_code, diff_receipts,
    generate_starter_manifest, parse_duration, sha256_bytes, sha256_file, verify_receipt,
};
use emconr::report::{
    format_check_junit, format_check_markdown, format_check_sarif, format_diff_markdown,
    format_diff_text, format_doctor_text, format_explain_event, format_receipt_text,
    format_unused_rules_markdown, format_unused_rules_text, format_verify_text, should_use_color,
};
use emconr::runner::{execute_and_build_receipt, load_receipt_file};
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
    /// Verify a receipt's internal consistency, optional manifest parity, and binary SHA-256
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
    keep_argv: bool,
    keep_ci_env: bool,
}

fn cmd_check(args: CheckArgs<'_>) -> i32 {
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
    for sc in selected {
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
        let summary_interval = match sc
            .summary_interval
            .as_deref()
            .or(manifest.defaults.summary_interval.as_deref())
        {
            Some(s) => match parse_duration(s) {
                Ok(d) => Some(d),
                Err(e) => {
                    eprintln!("emconr: scenario '{}': {e}", sc.name);
                    return 3;
                }
            },
            None => None,
        };
        let capture_stdout = quiet_stdout
            || sc
                .workflow
                .as_ref()
                .is_some_and(|w| w.witness_stdout.is_some() || w.fallback_stdout.is_some());
        let cfg = RunConfig {
            argv: sc.run.clone(),
            env_overrides: sc.env.clone(),
            keep_ci_env: args.keep_ci_env,
            duration,
            mode,
            dns_mode: DnsMode::AnswerInSupervisor,
            manifest: manifest.clone(),
            run_canary: true,
            inject_handler_panic: false,
            inject_unknown_fd_fault: false,
            capture_stdout,
            forward_stdout: !quiet_stdout,
            summary_interval,
        };
        let receipt = match execute_and_build_receipt(
            &cfg,
            Some(sc.name.clone()),
            Some(manifest_info.clone()),
            manifest.subject.name.clone(),
            sc.expect,
            sc.workflow.as_ref(),
            args.keep_argv,
            dur_str,
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("emconr: scenario '{}' failed to execute: {e}", sc.name);
                return 2;
            }
        };
        if let Some(dir) = args.receipt_dir {
            let file = dir.join(format!("{}.json", sc.name));
            let serialized = if args.intoto {
                serde_json::to_string_pretty(&receipt.clone().wrap_intoto())
            } else {
                serde_json::to_string_pretty(&receipt)
            };
            match serialized {
                Ok(s) => {
                    if let Err(e) = std::fs::write(&file, s) {
                        eprintln!("emconr: failed to write {}: {e}", file.display());
                        return 2;
                    }
                }
                Err(e) => {
                    eprintln!("emconr: failed to serialize receipt for '{}': {e}", sc.name);
                    return 2;
                }
            }
        }
        let code = combined_exit_code(receipt.verdict, &receipt.workflow);
        if code == 2 || (code == 1 && worst_code == 0) {
            worst_code = code;
        }
        if !quiet_stdout {
            println!("scenario: {}", sc.name);
            print!("{}", format_receipt_text(&receipt, should_use_color()));
        }
        all_receipts.push(receipt);
    }

    let unused_allow_rules: Vec<String> = if args.scenario_filter.is_none() {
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
    let receipt = match load_receipt_file(receipt_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("emconr: {e}");
            return 3;
        }
    };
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
    let manifest_ref = loaded_manifest.as_ref().map(|(m, raw)| (m, raw.as_slice()));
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
