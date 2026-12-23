//! Stress and edge-case tests: concurrent lookups, IPv6 DNS & sink, invalid
//! manifests, nonexistent subject binaries, and timeout process-group cleanup.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use emconr::model::{EventAction, EventKind, Manifest, RunMode};
use emconr::supervise::{DnsMode, RunConfig, run_command};

#[test]
fn concurrent_32_thread_dns_lookups_complete_without_deadlock() {
    let code = concat!(
        "import socket, threading\n",
        "errors = []\n",
        "def worker(i):\n",
        "    name = f'worker-{i}.example.com'\n",
        "    try:\n",
        "        socket.getaddrinfo(name, 443, socket.AF_INET)\n",
        "    except OSError:\n",
        "        pass\n",
        "    except Exception as e:\n",
        "        errors.append(e)\n",
        "threads = [threading.Thread(target=worker, args=(i,)) for i in range(32)]\n",
        "for t in threads: t.start()\n",
        "for t in threads: t.join(timeout=5)\n",
        "assert not errors, errors\n"
    );
    let m = Manifest::empty(RunMode::Seccomp, "15s".to_string());
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(15),
        mode: RunMode::Seccomp,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: m,
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let t0 = Instant::now();
    let out = run_command(&cfg).expect("32-thread DNS run should succeed");
    assert_eq!(out.subject_exit, Some(0));
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "took {:?}",
        t0.elapsed()
    );
    let unique_workers: std::collections::BTreeSet<_> = out
        .events
        .iter()
        .filter_map(|e| e.dns_name.as_deref())
        .filter(|n| n.starts_with("worker-") && n.ends_with(".example.com"))
        .collect();
    assert_eq!(
        unique_workers.len(),
        32,
        "expected all 32 worker DNS names, got {}: {:?}",
        unique_workers.len(),
        unique_workers
    );
}

#[test]
fn ipv6_dns_and_ipv6_tcp_sink_work() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("SKIP: IPv6 loopback unavailable on this host");
        return;
    }
    let code = concat!(
        "import socket\n",
        "q = b'\\x77\\x88\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'\n",
        "q += b'\\x05ipv6t\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n",
        "u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)\n",
        "u.settimeout(0.5)\n",
        "u.sendto(q, ('2001:db8::53', 53))\n",
        "data, src = u.recvfrom(512)\n",
        "assert src[:2] == ('2001:db8::53', 53), src\n",
        "assert data[:2] == b'\\x77\\x88'\n",
        "u.close()\n",
        "t = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)\n",
        "t.settimeout(1.0)\n",
        "t.connect(('2001:db8::44', 80))\n",
        "t.sendall(b'GET / HTTP/1.1\\r\\nHost: v6host.example.org\\r\\n\\r\\n')\n",
        "t.close()\n"
    );
    let m = Manifest::empty(RunMode::Sink, "10s".to_string());
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Sink,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: m,
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let out = run_command(&cfg).expect("IPv6 sink run should succeed");
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("ipv6t.example.com")
    }));
    assert!(out.events.iter().any(|e| {
        e.action == EventAction::Sunk
            && e.http_host.as_deref() == Some("v6host.example.org")
            && e.dst.as_ref().is_some_and(|d| d.ip == "2001:db8::44")
    }));
}

#[test]
fn invalid_manifest_exits_3_and_missing_binary_exits_2() {
    let exe = env!("CARGO_BIN_EXE_emconr");
    let bad_path = std::env::temp_dir().join(format!("emconr-bad-{}.toml", std::process::id()));
    for content in [
        "version = 2\n",
        "version = 1\n[[allow]]\nid = \"a\"\nhost = \"example.com\"\nwhy = \"TODO\"\n",
        "version = 1\n[[allow]]\nid = \"a\"\nhost = \"example.com\"\nwhy = \"\"\n",
        "version = 1\n[[allow]]\nid = \"a\"\ncidr = \"not-a-cidr\"\nwhy = \"x\"\n",
    ] {
        std::fs::write(&bad_path, content).unwrap();
        let status = std::process::Command::new(exe)
            .args(["check", bad_path.to_str().unwrap()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(3), "expected exit 3 for:\n{content}");
    }
    let _ = std::fs::remove_file(&bad_path);

    let missing = std::process::Command::new(exe)
        .args(["run", "--", "/nonexistent/emconr-does-not-exist"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(missing.code(), Some(2));
}

#[test]
fn short_duration_times_out_and_cleans_up_process_group() {
    let exe = env!("CARGO_BIN_EXE_emconr");
    let pid_file = std::env::temp_dir().join(format!("emconr-orphan-{}.pid", std::process::id()));
    let receipt_path =
        std::env::temp_dir().join(format!("emconr-timeout-{}.json", std::process::id()));
    let code = format!(
        "import subprocess, sys\np = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\nopen({pf:?}, 'w').write(str(p.pid))\np.wait()\n",
        pf = pid_file
    );

    let t0 = Instant::now();
    let _ = std::process::Command::new(exe)
        .args([
            "run",
            "--duration",
            "300ms",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            &code,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5));

    let body = std::fs::read_to_string(&receipt_path).expect("read timeout receipt");
    let _ = std::fs::remove_file(&receipt_path);
    let r: emconr::model::Receipt = serde_json::from_str(&body).unwrap();
    assert!(r.run.timed_out, "expected timed_out=true");

    if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
        let _ = std::fs::remove_file(&pid_file);
        let child_pid = pid_str.trim();
        let proc_dir = std::path::PathBuf::from(format!("/proc/{child_pid}"));
        // Allow brief kernel reap.
        std::thread::sleep(Duration::from_millis(100));
        let alive = proc_dir.exists()
            && std::fs::read_to_string(proc_dir.join("stat"))
                .map(|s| !s.contains(") Z "))
                .unwrap_or(false);
        assert!(!alive, "orphan child pid {child_pid} still running");
    }
}

#[test]
fn large_loopback_tcp_send_over_64k_succeeds_under_tree_policy() {
    let code = concat!(
        "import socket, threading\n",
        "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "srv.bind(('127.0.0.1', 0))\n",
        "port = srv.getsockname()[1]\n",
        "srv.listen(1)\n",
        "received = []\n",
        "def reader():\n",
        "    c, _ = srv.accept()\n",
        "    while True:\n",
        "        d = c.recv(65536)\n",
        "        if not d: break\n",
        "        received.append(len(d))\n",
        "    c.close()\n",
        "t = threading.Thread(target=reader)\n",
        "t.start()\n",
        "cli = socket.create_connection(('127.0.0.1', port), timeout=2)\n",
        "cli.sendall(b'A' * 150000)\n",
        "cli.close()\n",
        "t.join(timeout=2)\n",
        "srv.close()\n",
        "assert sum(received) == 150000, sum(received)\n"
    );
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: m,
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: false,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let out = run_command(&cfg).expect("large loopback send should succeed");
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert_eq!(out.coverage.supervisor, "healthy");
}
