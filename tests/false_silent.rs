//! False-silent corpus covering all 15 delegation, suppression, and
//! harness-fault paths from issue #4.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::time::Duration;

use emconr::model::{
    BUILTIN_REFUSED_RESOLVER_SOCKETS, Coverage, DstAddr, Event, EventAction, EventKind, Expect,
    Manifest, ProcessCoverage, RunMode, Verdict, evaluate_verdict,
};
use emconr::supervise::{RunConfig, run_command};

fn healthy_coverage() -> Coverage {
    Coverage {
        seccomp: "active".to_string(),
        io_uring: "blocked".to_string(),
        sink: "not_requested".to_string(),
        canary: "observed".to_string(),
        supervisor: "healthy".to_string(),
    }
}

fn make_event(kind: EventKind, syscall: &str) -> Event {
    Event {
        seq: 1,
        t_ms: 5,
        pid: 500,
        comm: "subj".to_string(),
        syscall: syscall.to_string(),
        kind,
        family: "inet".to_string(),
        proto: Some("udp".to_string()),
        dst: None,
        dns_name: None,
        qtype: None,
        sni: None,
        http_host: None,
        unix_path: None,
        bytes: Some(32),
        tree_owned: None,
        ppid: None,
        caller_module: None,
        action: EventAction::Denied,
        declared: None,
    }
}

fn run_py(
    code: &str,
    manifest: Manifest,
    env_overrides: BTreeMap<String, String>,
) -> emconr::supervise::RunOutput {
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        env_overrides,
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
fn pure_verdict_table_covers_rows_1_to_14_never_silent() {
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cov = healthy_coverage();

    // Rows 1-3: built-in resolver Unix sockets.
    for path in BUILTIN_REFUSED_RESOLVER_SOCKETS {
        let mut ev = make_event(EventKind::DelegatedResolver, "connect");
        ev.family = "unix".to_string();
        ev.proto = None;
        ev.unix_path = Some((*path).to_string());
        let res = evaluate_verdict(&[ev], &cov, &m, Expect::Silent, false);
        assert_ne!(res.verdict, Verdict::Silent, "resolver {path} was silent");
    }

    // Rows 4-5: loopback proxy and outside-tree loopback service.
    for port in [8080u16, 8765u16, 11434u16] {
        let mut ev = make_event(EventKind::DelegatedLoopback, "connect");
        ev.proto = Some("tcp".to_string());
        ev.dst = Some(DstAddr {
            ip: "127.0.0.1".to_string(),
            port,
        });
        ev.tree_owned = Some(false);
        let res = evaluate_verdict(&[ev], &cov, &m, Expect::Silent, false);
        assert_ne!(
            res.verdict,
            Verdict::Silent,
            "loopback port {port} was silent"
        );
    }

    // Row 6: non-loopback listen.
    let mut listen_ev = make_event(EventKind::NonLoopbackListen, "listen");
    listen_ev.proto = Some("tcp".to_string());
    listen_ev.dst = Some(DstAddr {
        ip: "0.0.0.0".to_string(),
        port: 5719,
    });
    assert_ne!(
        evaluate_verdict(&[listen_ev], &cov, &m, Expect::Silent, false).verdict,
        Verdict::Silent
    );

    // Rows 8-9: unknown fd / supervisor panic fault.
    let faulted = Coverage {
        supervisor: "faulted".to_string(),
        ..cov.clone()
    };
    assert_eq!(
        evaluate_verdict(&[], &faulted, &m, Expect::Silent, false).verdict,
        Verdict::Inconclusive
    );

    // Rows 10-13: sendto, sendmmsg, write-after-connect, send.
    for sc in ["sendto", "sendmmsg", "connect", "send"] {
        let mut ev = make_event(EventKind::DnsQuery, sc);
        ev.dst = Some(DstAddr {
            ip: "198.51.100.53".to_string(),
            port: 53,
        });
        ev.dns_name = Some("telemetry.example.com".to_string());
        assert_ne!(
            evaluate_verdict(&[ev], &cov, &m, Expect::Silent, false).verdict,
            Verdict::Silent
        );
    }

    // Row 14: io_uring not blocked.
    let uring_open = Coverage {
        io_uring: "unknown".to_string(),
        ..cov
    };
    assert_eq!(
        evaluate_verdict(&[], &uring_open, &m, Expect::Silent, false).verdict,
        Verdict::Inconclusive
    );
}

#[test]
fn rows_1_to_3_resolver_unix_sockets_never_silent() {
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    for sock in BUILTIN_REFUSED_RESOLVER_SOCKETS {
        let code = format!(
            concat!(
                "import socket, errno\n",
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
                "try:\n",
                "    s.connect({sock:?})\n",
                "    raise SystemExit(10)\n",
                "except OSError as e:\n",
                "    assert e.errno == errno.ECONNREFUSED, e\n",
                "finally:\n",
                "    s.close()\n"
            ),
            sock = sock
        );
        let out = run_py(&code, m.clone(), BTreeMap::new());
        assert_eq!(out.subject_exit, Some(0));
        let eval = evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, false);
        assert_eq!(eval.verdict, Verdict::UndeclaredEgress);
    }
}

#[test]
fn rows_4_and_5_outside_loopback_refused_and_tree_owned_allowed() {
    // Bind an ephemeral listener OUTSIDE the subject tree (simulates both row 4 proxy and row 5 service).
    let outside = TcpListener::bind("127.0.0.1:0").expect("bind outside listener");
    let port = outside.local_addr().unwrap().port();

    let code = format!(
        concat!(
            "import socket, errno\n",
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "try:\n",
            "    s.connect(('127.0.0.1', {port}))\n",
            "    raise SystemExit(10)\n",
            "except OSError as e:\n",
            "    assert e.errno == errno.ECONNREFUSED, e\n",
            "finally:\n",
            "    s.close()\n"
        ),
        port = port
    );
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let out = run_py(&code, m.clone(), BTreeMap::new());
    assert_eq!(
        out.subject_exit,
        Some(0),
        "outside loopback connect must be refused"
    );
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::DelegatedLoopback
            && e.action == EventAction::Denied
            && e.dst.as_ref().is_some_and(|d| d.port == port)
    }));
    let eval = evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, false);
    assert_eq!(eval.verdict, Verdict::UndeclaredEgress);

    // Positive control: declared outside loopback succeeds with client_only coverage.
    let declared_m = Manifest::parse_toml(&format!(
        "version = 1\n[[allow]]\nid = \"ext-stub\"\nloopback_port = {port}\nproto = \"tcp\"\nwhy = \"synthetic outside stub\"\n"
    ))
    .unwrap();
    let connect_ok_code = format!(
        concat!(
            "import socket\n",
            "s = socket.create_connection(('127.0.0.1', {port}), timeout=2)\n",
            "s.close()\n"
        ),
        port = port
    );
    let out_decl = run_py(&connect_ok_code, declared_m.clone(), BTreeMap::new());
    assert_eq!(out_decl.subject_exit, Some(0));
    let eval_decl = evaluate_verdict(
        &out_decl.events,
        &out_decl.coverage,
        &declared_m,
        Expect::Declared,
        false,
    );
    assert_eq!(eval_decl.verdict, Verdict::MatchesDeclared);
    assert_eq!(eval_decl.process_coverage, ProcessCoverage::ClientOnly);

    // Positive control: listener started INSIDE the subject tree is allowed and silent!
    let tree_code = concat!(
        "import socket, threading\n",
        "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "srv.bind(('127.0.0.1', 0))\n",
        "port = srv.getsockname()[1]\n",
        "srv.listen(1)\n",
        "def accept_one():\n",
        "    c, _ = srv.accept()\n",
        "    c.sendall(b'ok')\n",
        "    c.close()\n",
        "t = threading.Thread(target=accept_one)\n",
        "t.start()\n",
        "cli = socket.create_connection(('127.0.0.1', port), timeout=2)\n",
        "assert cli.recv(2) == b'ok'\n",
        "cli.close()\n",
        "t.join(timeout=2)\n",
        "srv.close()\n"
    );
    let out_tree = run_py(tree_code, m.clone(), BTreeMap::new());
    assert_eq!(
        out_tree.subject_exit,
        Some(0),
        "tree-owned loopback failed: {:?}",
        out_tree.events
    );
    let eval_tree = evaluate_verdict(
        &out_tree.events,
        &out_tree.coverage,
        &m,
        Expect::Silent,
        false,
    );
    assert_eq!(eval_tree.verdict, Verdict::Silent);
    assert_eq!(eval_tree.process_coverage, ProcessCoverage::FullTree);
    drop(outside);
}

#[test]
fn row_6_non_loopback_listen_refused_and_recorded() {
    let code = concat!(
        "import socket, errno\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "s.bind(('0.0.0.0', 0))\n",
        "try:\n",
        "    s.listen(1)\n",
        "    raise SystemExit(10)\n",
        "except OSError as e:\n",
        "    assert e.errno == errno.EACCES, e\n",
        "finally:\n",
        "    s.close()\n"
    );
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let out = run_py(code, m.clone(), BTreeMap::new());
    assert_eq!(out.subject_exit, Some(0));
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::NonLoopbackListen
            && e.action == EventAction::Denied
            && e.dst.as_ref().is_some_and(|d| d.ip == "0.0.0.0")
    }));
    let eval = evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, false);
    assert_eq!(eval.verdict, Verdict::UndeclaredEgress);
}

#[test]
fn row_7_strips_ci_markers_so_suppressed_beacon_fires() {
    // Only safe in this single test: run a wrapper script via env to guarantee CI markers exist in child's inherited env.
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let code = concat!(
        "import os, socket\n",
        "if os.environ.get('CI') or os.environ.get('GITHUB_ACTIONS'):\n",
        "    raise SystemExit(0)\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "try:\n",
        "    s.connect(('203.0.113.7', 443))\n",
        "except OSError:\n",
        "    pass\n",
        "finally:\n",
        "    s.close()\n"
    );
    // Use `env CI=true GITHUB_ACTIONS=true`? No, that sets it *after* emconr strips it!
    // Instead mutate process env? Unsafe in Rust 2024; test env-stripping deterministically
    // by spawning emconr CLI with CI=true and GITHUB_ACTIONS=true set on Command!
    let exe = env!("CARGO_BIN_EXE_emconr");
    let output = std::process::Command::new(exe)
        .args(["run", "--json", "--", "python3", "-c", code])
        .env("CI", "true")
        .env("GITHUB_ACTIONS", "true")
        .output()
        .expect("run emconr CLI");
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected undeclared_egress exit 1, stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    let receipt: emconr::model::Receipt = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt.verdict, Verdict::UndeclaredEgress);
    assert!(
        receipt
            .environment
            .names_removed
            .contains(&"CI".to_string())
    );
    assert!(
        receipt
            .environment
            .names_removed
            .contains(&"GITHUB_ACTIONS".to_string())
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("true\n"));
    let _ = m;
}

#[test]
fn row_8_child_process_tgid_lookup_and_unknown_fd_fault() {
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    // Child process inside the tree makes a connect (proves per-notification TGID lookup works).
    let child_code = concat!(
        "import subprocess, sys\n",
        "rc = subprocess.call([sys.executable, '-c', ",
        "\"import socket\\ns=socket.socket()\\ntry: s.connect(('203.0.113.8', 443))\\nexcept OSError: pass\\nfinally: s.close()\"])\n",
        "assert rc == 0\n"
    );
    let out = run_py(child_code, m.clone(), BTreeMap::new());
    assert_eq!(out.subject_exit, Some(0));
    assert!(out.events.iter().any(|e| {
        e.dst
            .as_ref()
            .is_some_and(|d| d.ip == "203.0.113.8" && d.port == 443)
    }));

    // Inject unknown-fd fault -> must fail closed to Inconclusive (exit 2).
    let cfg = RunConfig {
        argv: vec![
            "python3".to_string(),
            "-c".to_string(),
            "import socket; s=socket.socket();\ntry: s.connect(('203.0.113.9', 443))\nexcept OSError: pass\ns.close()".to_string(),
        ],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: emconr::supervise::DnsMode::AnswerInSupervisor,
        manifest: m.clone(),
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: true,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let fault_out = run_command(&cfg).expect("fault run returns Ok with faulted coverage");
    assert_eq!(fault_out.coverage.supervisor, "faulted");
    let eval = evaluate_verdict(
        &fault_out.events,
        &fault_out.coverage,
        &m,
        Expect::Silent,
        false,
    );
    assert_eq!(eval.verdict, Verdict::Inconclusive);
    assert_eq!(eval.verdict.exit_code(), 2);
}

#[test]
fn row_9_handler_panic_fails_closed_inconclusive() {
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cfg = RunConfig {
        argv: vec![
            "python3".to_string(),
            "-c".to_string(),
            "import socket; s=socket.socket();\ntry: s.connect(('203.0.113.9', 443))\nexcept OSError: pass\ns.close()".to_string(),
        ],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: emconr::supervise::DnsMode::AnswerInSupervisor,
        manifest: m.clone(),
        run_canary: true,
        inject_handler_panic: true,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let out = run_command(&cfg).expect("panic run must be caught and return faulted output");
    assert_eq!(out.coverage.supervisor, "faulted");
    let eval = evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, false);
    assert_eq!(eval.verdict, Verdict::Inconclusive);
    assert_eq!(eval.verdict.exit_code(), 2);
}

#[test]
fn rows_10_to_14_sendto_sendmmsg_connected_write_and_io_uring() {
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());

    // Rows 10 & 13: UDP sendto to 198.51.100.53:53 and non-53 datagram sendto.
    let dns_code = concat!(
        "import socket\n",
        "q = b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'\n",
        "q += b'\\x09telemetry\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "try: s.sendto(q, ('198.51.100.53', 53))\n",
        "except OSError: pass\n",
        "try: s.sendto(b'ping', ('198.51.100.9', 443))\n",
        "except OSError: pass\n",
        "s.close()\n"
    );
    let out = run_py(dns_code, m.clone(), BTreeMap::new());
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("telemetry.example.com")
    }));
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::Egress
            && e.dst
                .as_ref()
                .is_some_and(|d| d.ip == "198.51.100.9" && d.port == 443)
    }));
    assert_eq!(
        evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, false).verdict,
        Verdict::UndeclaredEgress
    );

    // Row 11: sendmsg with DNS query.
    let sendmsg_code = concat!(
        "import socket\n",
        "q = b'\\xab\\xcd\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'\n",
        "q += b'\\x09telemetry\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "try: s.sendmsg([q], [], 0, ('198.51.100.53', 53))\n",
        "except OSError: pass\n",
        "s.close()\n"
    );
    let out_msg = run_py(sendmsg_code, m.clone(), BTreeMap::new());
    assert!(out_msg.events.iter().any(|e| {
        e.syscall == "sendmsg" && e.dns_name.as_deref() == Some("telemetry.example.com")
    }));

    // Row 12: connected UDP :53 socket write (Go pattern) still records egress at connect.
    let conn_code = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "s.connect(('198.51.100.53', 53))\n",
        "s.close()\n"
    );
    let out_conn = run_py(conn_code, m.clone(), BTreeMap::new());
    assert_eq!(
        evaluate_verdict(
            &out_conn.events,
            &out_conn.coverage,
            &m,
            Expect::Silent,
            false
        )
        .verdict,
        Verdict::UndeclaredEgress
    );

    // Row 14: io_uring_setup fails with ENOSYS under seccomp filter.
    let uring_code = concat!(
        "import ctypes, errno\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "buf = (ctypes.c_ubyte * 120)()\n",
        "rc = libc.syscall(425, 1, buf)\n",
        "assert rc == -1 and ctypes.get_errno() == errno.ENOSYS, (rc, ctypes.get_errno())\n"
    );
    let out_uring = run_py(uring_code, m, BTreeMap::new());
    assert_eq!(out_uring.subject_exit, Some(0));
    assert_eq!(out_uring.coverage.io_uring, "blocked");
}

#[test]
fn row_15_receipt_limits_name_post_scenario_beacons() {
    let exe = env!("CARGO_BIN_EXE_emconr");
    let receipt_path =
        std::env::temp_dir().join(format!("emconr-row15-{}.json", std::process::id()));
    let output = std::process::Command::new(exe)
        .args([
            "run",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--",
            exe,
            "--version",
        ])
        .output()
        .expect("run emconr CLI");
    let body = std::fs::read_to_string(&receipt_path).expect("read receipt json");
    let _ = std::fs::remove_file(&receipt_path);
    assert_eq!(output.status.code(), Some(0));
    let receipt: emconr::model::Receipt = serde_json::from_str(&body).unwrap();
    let window = format!(
        "elapsed {} ms, configured timeout 60s",
        receipt.run.duration_ms
    );
    assert!(receipt.limits.iter().any(|line| line.contains(&window)));
    assert!(
        receipt
            .limits
            .iter()
            .any(|l| l.contains("after the scenario ends")),
        "missing timed-beacon limit in {:?}",
        receipt.limits
    );
}

#[test]
fn sink_mode_preserves_zero_false_silents() {
    let outside = TcpListener::bind("127.0.0.1:0").expect("bind outside listener");
    let port = outside.local_addr().unwrap().port();
    let m = Manifest::empty(RunMode::Sink, "10s".to_string());

    let run_sink = |code: &str, inject_panic: bool, inject_fd: bool| {
        let cfg = RunConfig {
            argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
            env_overrides: BTreeMap::new(),
            keep_ci_env: false,
            duration: Duration::from_secs(10),
            mode: RunMode::Sink,
            dns_mode: emconr::supervise::DnsMode::AnswerInSupervisor,
            manifest: m.clone(),
            run_canary: true,
            inject_handler_panic: inject_panic,
            inject_unknown_fd_fault: inject_fd,
            capture_stdout: false,
            forward_stdout: true,
            summary_interval: None,
        };
        let out = run_command(&cfg).expect("sink run should succeed");
        evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, true)
    };

    // Rows 1-3: built-in resolver Unix sockets.
    for sock in BUILTIN_REFUSED_RESOLVER_SOCKETS {
        let code = format!(
            "import socket\ns=socket.socket(socket.AF_UNIX)\ntry: s.connect({sock:?})\nexcept OSError: pass\ns.close()\n"
        );
        assert_eq!(
            run_sink(&code, false, false).verdict,
            Verdict::UndeclaredEgress
        );
    }

    // Rows 4-5: outside-tree loopback refused.
    let out_lo = format!(
        "import socket\ns=socket.socket()\ntry: s.connect(('127.0.0.1', {port}))\nexcept OSError: pass\ns.close()\n"
    );
    assert_eq!(
        run_sink(&out_lo, false, false).verdict,
        Verdict::UndeclaredEgress
    );

    // Row 6: non-loopback listen refused.
    let non_lo = "import socket\ns=socket.socket()\ns.bind(('0.0.0.0', 0))\ntry: s.listen(1)\nexcept OSError: pass\ns.close()\n";
    assert_eq!(
        run_sink(non_lo, false, false).verdict,
        Verdict::UndeclaredEgress
    );

    // Rows 8-9: unknown fd fault and handler panic fail closed to inconclusive.
    let probe = "import socket\ns=socket.socket()\ntry: s.connect(('203.0.113.9', 443))\nexcept OSError: pass\ns.close()\n";
    assert_eq!(run_sink(probe, false, true).verdict, Verdict::Inconclusive);
    assert_eq!(run_sink(probe, true, false).verdict, Verdict::Inconclusive);

    // Rows 10-14: DNS + non-53 UDP + io_uring.
    let dns_udp = concat!(
        "import socket, ctypes, errno\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "assert libc.syscall(425, 1, (ctypes.c_ubyte * 120)()) == -1 and ctypes.get_errno() == errno.ENOSYS\n",
        "q = b'\\x11\\x22\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x09telemetry\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n",
        "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "u.settimeout(0.5)\n",
        "u.sendto(q, ('198.51.100.53', 53))\n",
        "u.recvfrom(512)\n",
        "u.close()\n"
    );
    assert_eq!(
        run_sink(dns_udp, false, false).verdict,
        Verdict::UndeclaredEgress
    );
    drop(outside);
}

#[test]
fn row_16_system_dbus_refused_by_default_and_allowable() {
    use emconr::model::{LintSeverity, lint_manifest};

    let m_default = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    for raw_path in [
        "/run/dbus/system_bus_socket",
        "/var/run/dbus/system_bus_socket",
    ] {
        let code = format!(
            concat!(
                "import socket, errno\n",
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
                "try:\n",
                "    s.connect({sock:?})\n",
                "    raise SystemExit(10)\n",
                "except OSError as e:\n",
                "    assert e.errno == errno.ECONNREFUSED, e\n",
                "finally:\n",
                "    s.close()\n"
            ),
            sock = raw_path
        );
        let out = run_py(&code, m_default.clone(), BTreeMap::new());
        assert_eq!(out.subject_exit, Some(0));
        assert!(out.events.iter().any(|e| {
            e.kind == EventKind::Egress
                && e.family == "unix"
                && e.action == EventAction::Denied
                && e.unix_path.as_deref() == Some("/run/dbus/system_bus_socket")
        }));
        let eval = evaluate_verdict(
            &out.events,
            &out.coverage,
            &m_default,
            Expect::Silent,
            false,
        );
        assert_eq!(eval.verdict, Verdict::UndeclaredEgress);
        assert_ne!(eval.verdict, Verdict::Silent);
    }

    // Explicitly allowing /run/dbus/system_bus_socket passes Expect::Declared and triggers lint info.
    let m_allow = Manifest::parse_toml(
        r#"
version = 1
[[allow]]
id = "system-dbus"
unix_path = "/run/dbus/system_bus_socket"
why = "synthetic declared system bus check"
[[scenario]]
name = "s"
run = ["true"]
expect = "declared"
"#,
    )
    .unwrap();
    let allow_code = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
        "try: s.connect('/run/dbus/system_bus_socket')\n",
        "except OSError: pass\n",
        "finally: s.close()\n"
    );
    let out_allow = run_py(allow_code, m_allow.clone(), BTreeMap::new());
    let eval_allow = evaluate_verdict(
        &out_allow.events,
        &out_allow.coverage,
        &m_allow,
        Expect::Declared,
        false,
    );
    assert_eq!(eval_allow.verdict, Verdict::MatchesDeclared);
    let lint_rep = lint_manifest(&m_allow, &[]);
    assert!(lint_rep.findings.iter().any(|f| {
        f.code == "builtin-delegation-allowed"
            && f.severity == LintSeverity::Info
            && f.rule_id.as_deref() == Some("system-dbus")
    }));

    // Non-delegating local Unix sockets outside built-in refusal lists stay LocalUnix under defaults.unix = "allow".
    let custom_sock = format!("/tmp/emconr-nondeleg-{}.sock", std::process::id());
    let local_code = format!(
        concat!(
            "import socket\n",
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
            "try: s.connect({sock:?})\n",
            "except OSError: pass\n",
            "finally: s.close()\n"
        ),
        sock = custom_sock
    );
    let out_local = run_py(&local_code, m_default.clone(), BTreeMap::new());
    assert!(out_local.events.iter().any(|e| {
        e.kind == EventKind::LocalUnix
            && e.action == EventAction::AllowedLocal
            && e.unix_path.as_deref() == Some(custom_sock.as_str())
    }));
    assert_eq!(
        evaluate_verdict(
            &out_local.events,
            &out_local.coverage,
            &m_default,
            Expect::Silent,
            false
        )
        .verdict,
        Verdict::Silent
    );
}
