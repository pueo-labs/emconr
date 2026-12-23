use std::collections::BTreeMap;
use std::time::Duration;

use emconr::model::{
    BUILTIN_REFUSED_RESOLVER_SOCKETS, EventAction, EventKind, Expect, Manifest, RunMode, Verdict,
    evaluate_verdict,
};
use emconr::supervise::{RunConfig, run_command};

fn run_python(code: &str) -> emconr::supervise::RunOutput {
    let manifest = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: emconr::supervise::DnsMode::AnswerInSupervisor,
        manifest,
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    run_command(&cfg).expect("supervisor run should succeed")
}

#[test]
fn refuses_and_records_all_builtin_resolver_sockets() {
    for sock_path in BUILTIN_REFUSED_RESOLVER_SOCKETS {
        let code = format!(
            concat!(
                "import socket, errno\n",
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
                "try:\n",
                "    s.connect({sock_path:?})\n",
                "    raise SystemExit(10)\n",
                "except OSError as e:\n",
                "    assert e.errno == errno.ECONNREFUSED, e\n",
                "finally:\n",
                "    s.close()\n"
            ),
            sock_path = sock_path
        );
        let out = run_python(&code);
        assert_eq!(
            out.subject_exit,
            Some(0),
            "socket {sock_path} was not refused"
        );
        let ev = out
            .events
            .iter()
            .find(|e| {
                e.kind == EventKind::DelegatedResolver && e.unix_path.as_deref() == Some(*sock_path)
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing delegated_resolver event for {sock_path}: {:?}",
                    out.events
                )
            });
        assert_eq!(ev.action, EventAction::Denied);

        let manifest = Manifest::empty(RunMode::Seccomp, "10s".to_string());
        let eval = evaluate_verdict(&out.events, &out.coverage, &manifest, Expect::Silent, false);
        assert_eq!(eval.verdict, Verdict::UndeclaredEgress);
    }
}

#[test]
fn glibc_lookup_falls_through_to_udp_53_and_records_name() {
    let manifest = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cfg = RunConfig {
        argv: vec![
            "getent".to_string(),
            "ahostsv4".to_string(),
            "telemetry.example.com".to_string(),
        ],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: emconr::supervise::DnsMode::AnswerInSupervisor,
        manifest: manifest.clone(),
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let out = run_command(&cfg).expect("supervisor run should succeed");
    assert_ne!(
        out.subject_exit,
        Some(0),
        "lookup must not succeed under emconr"
    );

    let has_dns = out.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("telemetry.example.com")
    });
    assert!(
        has_dns,
        "expected named DNS query event for telemetry.example.com, got: {:?}",
        out.events
    );

    let eval = evaluate_verdict(&out.events, &out.coverage, &manifest, Expect::Silent, false);
    assert_eq!(eval.verdict, Verdict::UndeclaredEgress);
}
