//! End-to-end integration and false-pass guard tests covering Wave 1-4
//! hardening, TCP DNS, attribution, `verify`, SARIF/JUnit, and `--strict-unused`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use emconr::model::{
    BUILTIN_REFUSED_DELEGATION_SOCKETS, Coverage, DstAddr, Event, EventAction, EventKind, Expect,
    Manifest, Receipt, RunMode, Verdict, evaluate_verdict,
};
use emconr::supervise::{DnsMode, RunConfig, run_command};
use serde_json::{Value, json};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("emconr-wh-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

fn run_py_with_mode(code: &str, mode: RunMode, manifest: Manifest) -> emconr::supervise::RunOutput {
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode,
        dns_mode: DnsMode::AnswerInSupervisor,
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

fn healthy_cov(sink: &str) -> Coverage {
    Coverage {
        seccomp: "active".to_string(),
        io_uring: "blocked".to_string(),
        sink: sink.to_string(),
        canary: "observed".to_string(),
        supervisor: "healthy".to_string(),
    }
}

#[test]
fn domain_fronting_sni_or_http_host_mismatch_never_matches_declared() {
    // Pure verdict check: DNS allowed, SNI undeclared -> UndeclaredEgress; literal CIDR + Host literal OK; CIDR + SNI domain -> UndeclaredEgress.
    let manifest = Manifest::parse_toml(
        r#"
version = 1
[[allow]]
id = "allowed-host"
host = "allowed.example.org"
ports = [80, 443]
proto = "tcp"
why = "synthetic allowed host"

[[allow]]
id = "literal-ip"
cidr = "203.0.113.10/32"
ports = [80, 443]
proto = "tcp"
why = "synthetic literal service"
"#,
    )
    .unwrap();

    let mut fronted = Event {
        seq: 1,
        t_ms: 1,
        pid: 42,
        comm: "app".to_string(),
        syscall: "connect".to_string(),
        kind: EventKind::Egress,
        family: "inet".to_string(),
        proto: Some("tcp".to_string()),
        dst: Some(DstAddr {
            ip: "198.18.0.10".to_string(),
            port: 443,
        }),
        dns_name: Some("allowed.example.org".to_string()),
        qtype: None,
        sni: Some("evil.example.com".to_string()),
        http_host: None,
        unix_path: None,
        bytes: Some(128),
        tree_owned: None,
        ppid: None,
        caller_module: None,
        action: EventAction::Sunk,
        declared: None,
    };
    let eval = evaluate_verdict(
        &[fronted.clone()],
        &healthy_cov("active"),
        &manifest,
        Expect::Declared,
        true,
    );
    assert_eq!(eval.verdict, Verdict::UndeclaredEgress);
    assert!(
        eval.undeclared
            .iter()
            .any(|u| u.contains("[sni=evil.example.com]"))
    );

    // Literal IP with matching literal Host header IS allowed by CIDR rule.
    fronted.dns_name = None;
    fronted.sni = None;
    fronted.http_host = Some("203.0.113.10".to_string());
    fronted.dst = Some(DstAddr {
        ip: "203.0.113.10".to_string(),
        port: 80,
    });
    assert_eq!(
        evaluate_verdict(
            &[fronted.clone()],
            &healthy_cov("active"),
            &manifest,
            Expect::Declared,
            true
        )
        .verdict,
        Verdict::MatchesDeclared
    );

    // Literal CIDR with undeclared SNI hostname MUST fail.
    fronted.http_host = None;
    fronted.sni = Some("evil.example.com".to_string());
    fronted.dst = Some(DstAddr {
        ip: "203.0.113.10".to_string(),
        port: 443,
    });
    assert_eq!(
        evaluate_verdict(
            &[fronted],
            &healthy_cov("active"),
            &manifest,
            Expect::Declared,
            true
        )
        .verdict,
        Verdict::UndeclaredEgress
    );

    // Live sink-mode test with DNS allowed.example.org + SNI evil.example.com + Host evil-http.example.com.
    let code = concat!(
        "import socket\n",
        "infos = socket.getaddrinfo('allowed.example.org', 443, socket.AF_INET, socket.SOCK_STREAM)\n",
        "ip = infos[0][4][0]\n",
        "name = b'evil.example.com'\n",
        "entry = b'\\x00' + len(name).to_bytes(2, 'big') + name\n",
        "sni_body = len(entry).to_bytes(2, 'big') + entry\n",
        "exts = b'\\x00\\x00' + len(sni_body).to_bytes(2, 'big') + sni_body\n",
        "body = b'\\x03\\x03' + (b'\\xaa' * 32) + b'\\x00\\x00\\x02\\x13\\x01\\x01\\x00' + len(exts).to_bytes(2, 'big') + exts\n",
        "hs = b'\\x01' + len(body).to_bytes(3, 'big') + body\n",
        "rec = b'\\x16\\x03\\x01' + len(hs).to_bytes(2, 'big') + hs\n",
        "ts = socket.create_connection((ip, 443), timeout=2)\n",
        "ts.sendall(rec)\n",
        "ts.close()\n",
        "hsock = socket.create_connection((ip, 80), timeout=2)\n",
        "hsock.sendall(b'GET / HTTP/1.1\\r\\nHost: evil-http.example.com\\r\\n\\r\\n')\n",
        "hsock.close()\n"
    );
    let out = run_py_with_mode(code, RunMode::Sink, manifest.clone());
    let live_eval = evaluate_verdict(
        &out.events,
        &out.coverage,
        &manifest,
        Expect::Declared,
        true,
    );
    assert_eq!(
        live_eval.verdict,
        Verdict::UndeclaredEgress,
        "events: {:?}",
        out.events
    );
    assert!(
        live_eval
            .undeclared
            .iter()
            .any(|u| u.contains("[sni=evil.example.com]"))
    );
    assert!(
        live_eval
            .undeclared
            .iter()
            .any(|u| u.contains("[host=evil-http.example.com]"))
    );
}

#[test]
fn prebound_unspecified_ip_correlates_real_destination_in_sink_mode() {
    let code = concat!(
        "import socket\n",
        "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "u.bind(('0.0.0.0', 0))\n",
        "u.settimeout(1.0)\n",
        "q = b'\\xaa\\xbb\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x09bound-dns\\x07example\\x03org\\x00\\x00\\x01\\x00\\x01'\n",
        "u.sendto(q, ('198.51.100.53', 53))\n",
        "data, src = u.recvfrom(512)\n",
        "assert data[:2] == b'\\xaa\\xbb' and src == ('198.51.100.53', 53)\n",
        "u.close()\n",
        "t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "t.bind(('0.0.0.0', 0))\n",
        "t.settimeout(1.0)\n",
        "t.connect(('203.0.113.77', 80))\n",
        "t.sendall(b'GET / HTTP/1.1\\r\\nHost: bound-test.example.org\\r\\n\\r\\n')\n",
        "t.close()\n"
    );
    let m = Manifest::empty(RunMode::Sink, "10s".to_string());
    let out = run_py_with_mode(code, RunMode::Sink, m);
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery
            && e.comm != "unknown"
            && e.dns_name.as_deref() == Some("bound-dns.example.org")
            && e.dst
                .as_ref()
                .is_some_and(|d| d.ip == "198.51.100.53" && d.port == 53)
    }));
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::Egress
            && e.action == EventAction::Sunk
            && e.comm != "unknown"
            && e.http_host.as_deref() == Some("bound-test.example.org")
            && e.dst
                .as_ref()
                .is_some_and(|d| d.ip == "203.0.113.77" && d.port == 80)
    }));
}

#[test]
fn tcp_port_53_dns_answered_and_empty_connect_never_silent() {
    let tcp_dns_code = concat!(
        "import socket, struct\n",
        "q = b'\\x31\\x32\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07tcp-dns\\x07example\\x03org\\x00\\x00\\x01\\x00\\x01'\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "s.bind(('0.0.0.0', 0))\n",
        "s.settimeout(2.0)\n",
        "s.connect(('198.51.100.53', 53))\n",
        "s.sendall(struct.pack('!H', len(q)) + q)\n",
        "hdr = s.recv(2)\n",
        "assert len(hdr) == 2, hdr\n",
        "rlen = struct.unpack('!H', hdr)[0]\n",
        "reply = b''\n",
        "while len(reply) < rlen:\n",
        "    reply += s.recv(rlen - len(reply))\n",
        "assert reply[:2] == b'\\x31\\x32', reply[:2]\n",
        "s.close()\n"
    );

    // Seccomp mode -> NXDOMAIN + recorded tcp dns_query.
    let m_sec = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let out_sec = run_py_with_mode(tcp_dns_code, RunMode::Seccomp, m_sec.clone());
    assert_eq!(
        out_sec.subject_exit,
        Some(0),
        "events: {:?}",
        out_sec.events
    );
    assert!(out_sec.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery
            && e.proto.as_deref() == Some("tcp")
            && e.dns_name.as_deref() == Some("tcp-dns.example.org")
            && e.action == EventAction::Faked
    }));

    // Sink mode -> fake A record + recorded tcp dns_query.
    let m_sink = Manifest::empty(RunMode::Sink, "10s".to_string());
    let out_sink = run_py_with_mode(tcp_dns_code, RunMode::Sink, m_sink.clone());
    assert_eq!(
        out_sink.subject_exit,
        Some(0),
        "events: {:?}",
        out_sink.events
    );
    assert!(!out_sink.fake_ip_map.is_empty());
    assert!(out_sink.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery
            && e.proto.as_deref() == Some("tcp")
            && e.dns_name.as_deref() == Some("tcp-dns.example.org")
            && e.action == EventAction::Sunk
    }));

    // Empty TCP :53 connect without sending a query MUST NEVER return silent.
    let empty_code = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "s.settimeout(1.0)\n",
        "s.connect(('198.51.100.53', 53))\n",
        "s.close()\n"
    );
    let out_empty = run_py_with_mode(empty_code, RunMode::Seccomp, m_sec.clone());
    assert_eq!(out_empty.subject_exit, Some(0));
    let eval_empty = evaluate_verdict(
        &out_empty.events,
        &out_empty.coverage,
        &m_sec,
        Expect::Silent,
        false,
    );
    assert_eq!(eval_empty.verdict, Verdict::UndeclaredEgress);

    let out_empty_sink = run_py_with_mode(empty_code, RunMode::Sink, m_sink.clone());
    assert_eq!(out_empty_sink.subject_exit, Some(0));
    let eval_empty_sink = evaluate_verdict(
        &out_empty_sink.events,
        &out_empty_sink.coverage,
        &m_sink,
        Expect::Silent,
        true,
    );
    assert_eq!(eval_empty_sink.verdict, Verdict::UndeclaredEgress);

    // Optional live `dig +tcp` verification if installed on the host.
    if Command::new("dig").arg("-v").output().is_ok() {
        let dig_out = Command::new(emconr_bin())
            .args([
                "run",
                "--mode",
                "sink",
                "--json",
                "--",
                "dig",
                "+tcp",
                "+tries=1",
                "+time=2",
                "tcp-dig.example.org",
                "@198.51.100.53",
            ])
            .output()
            .expect("run dig +tcp under emconr");
        assert_eq!(dig_out.status.code(), Some(1));
        let receipt: Receipt = serde_json::from_slice(&dig_out.stdout).unwrap();
        assert_eq!(receipt.run.subject_exit, Some(0));
        assert!(receipt.events.iter().any(|e| {
            e.kind == EventKind::DnsQuery
                && e.proto.as_deref() == Some("tcp")
                && e.dns_name.as_deref() == Some("tcp-dig.example.org")
        }));
    }
}

#[test]
fn curl_https_and_http_end_to_end_declared_passes() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("SKIP: curl not installed");
        return;
    }
    let dir = make_temp_dir("curl-e2e");
    let manifest_path = dir.join("EGRESS.toml");
    fs::write(
        &manifest_path,
        r#"
version = 1
[defaults]
duration = "10s"
mode = "sink"

[[allow]]
id = "curl-site"
host = "curl-https.example.org"
ports = [80, 443]
proto = "tcp"
why = "synthetic curl HTTPS/HTTP test target"

[[scenario]]
name = "curl-https"
run = ["curl", "-sS", "--max-time", "3", "https://curl-https.example.org/"]
expect = "declared"

[[scenario]]
name = "curl-http"
run = ["curl", "-sS", "--max-time", "3", "http://curl-https.example.org/"]
expect = "declared"
"#,
    )
    .unwrap();

    let out = Command::new(emconr_bin())
        .args(["check", "--json"])
        .arg(&manifest_path)
        .output()
        .expect("run emconr check for curl");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let receipts: Vec<Receipt> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].verdict, Verdict::MatchesDeclared);
    assert_eq!(receipts[1].verdict, Verdict::MatchesDeclared);
    assert!(
        receipts[0]
            .events
            .iter()
            .any(|e| e.sni.as_deref() == Some("curl-https.example.org"))
    );
    assert!(
        receipts[1]
            .events
            .iter()
            .any(|e| e.http_host.as_deref() == Some("curl-https.example.org"))
    );

    // Undeclared curl target must exit 1.
    let neg = Command::new(emconr_bin())
        .args([
            "run",
            "--mode",
            "sink",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--expect",
            "declared",
            "--",
            "curl",
            "-sS",
            "--max-time",
            "3",
            "https://undeclared-curl.example.net/",
        ])
        .output()
        .unwrap();
    assert_eq!(neg.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn non_loopback_udp_bind_nonzero_refused_and_ephemeral_allowed() {
    let deny_code = concat!(
        "import socket, errno\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "try:\n",
        "    s.bind(('0.0.0.0', 5353))\n",
        "    raise SystemExit(10)\n",
        "except OSError as e:\n",
        "    assert e.errno == errno.EACCES, e\n",
        "finally:\n",
        "    s.close()\n"
    );
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let out = run_py_with_mode(deny_code, RunMode::Seccomp, m.clone());
    assert_eq!(out.subject_exit, Some(0));
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::NonLoopbackListen
            && e.syscall == "bind"
            && e.proto.as_deref() == Some("udp")
            && e.dst
                .as_ref()
                .is_some_and(|d| d.ip == "0.0.0.0" && d.port == 5353)
    }));
    assert_eq!(
        evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, false).verdict,
        Verdict::UndeclaredEgress
    );

    let ok_code = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "s.bind(('0.0.0.0', 0))\n",
        "s.close()\n"
    );
    let out_ok = run_py_with_mode(ok_code, RunMode::Seccomp, m.clone());
    assert_eq!(out_ok.subject_exit, Some(0));
    assert_eq!(
        evaluate_verdict(&out_ok.events, &out_ok.coverage, &m, Expect::Silent, false).verdict,
        Verdict::Silent
    );
}

#[test]
fn container_delegation_unix_sockets_refused_by_default_and_allowable() {
    let m_default = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let mut paths: Vec<String> = BUILTIN_REFUSED_DELEGATION_SOCKETS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    paths.push("/var/run/docker.sock".to_string());

    for sock in paths {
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
        let out = run_py_with_mode(&code, RunMode::Seccomp, m_default.clone());
        assert_eq!(out.subject_exit, Some(0));
        assert!(out.events.iter().any(|e| {
            e.kind == EventKind::Egress
                && e.family == "unix"
                && e.action == EventAction::Denied
                && e.unix_path.as_deref()
                    == Some(if sock == "/var/run/docker.sock" {
                        "/run/docker.sock"
                    } else {
                        sock.as_str()
                    })
        }));
        assert_eq!(
            evaluate_verdict(
                &out.events,
                &out.coverage,
                &m_default,
                Expect::Silent,
                false
            )
            .verdict,
            Verdict::UndeclaredEgress
        );
    }

    // Explicitly declared unix_path passes under Expect::Declared (still fails Expect::Silent).
    let m_allow = Manifest::parse_toml(
        r#"
version = 1
[[allow]]
id = "docker-sock"
unix_path = "/run/docker.sock"
why = "synthetic test"
"#,
    )
    .unwrap();
    let code_docker = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
        "try: s.connect('/run/docker.sock')\n",
        "except OSError: pass\n",
        "finally: s.close()\n"
    );
    let out_allow = run_py_with_mode(code_docker, RunMode::Seccomp, m_allow.clone());
    assert_eq!(
        evaluate_verdict(
            &out_allow.events,
            &out_allow.coverage,
            &m_allow,
            Expect::Declared,
            false
        )
        .verdict,
        Verdict::MatchesDeclared
    );
    assert_eq!(
        evaluate_verdict(
            &out_allow.events,
            &out_allow.coverage,
            &m_allow,
            Expect::Silent,
            false
        )
        .verdict,
        Verdict::UndeclaredEgress
    );
}

#[test]
fn netlink_allowed_and_exotic_family_recorded_denied() {
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let netlink_code = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, socket.NETLINK_ROUTE)\n",
        "s.bind((0, 0))\n",
        "s.close()\n"
    );
    let out_nl = run_py_with_mode(netlink_code, RunMode::Seccomp, m.clone());
    assert_eq!(out_nl.subject_exit, Some(0));
    assert_eq!(
        evaluate_verdict(&out_nl.events, &out_nl.coverage, &m, Expect::Silent, false).verdict,
        Verdict::Silent
    );

    // Sendto with sockaddr_vm (AF_VSOCK = 40) on an AF_INET socket -> refused & recorded as `vsock`.
    let vsock_code = concat!(
        "import ctypes, errno, socket\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "buf = (ctypes.c_ubyte * 16)()\n",
        "# little-endian u16 AF_VSOCK = 40\n",
        "buf[0] = 40; buf[1] = 0\n",
        "payload = ctypes.create_string_buffer(b'hi', 2)\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "rc = libc.sendto(s.fileno(), payload, 2, 0, ctypes.byref(buf), 16)\n",
        "assert rc == -1 and ctypes.get_errno() == errno.ECONNREFUSED, (rc, ctypes.get_errno())\n",
        "s.close()\n"
    );
    let out_vs = run_py_with_mode(vsock_code, RunMode::Seccomp, m.clone());
    assert_eq!(out_vs.subject_exit, Some(0), "events: {:?}", out_vs.events);
    assert!(out_vs.events.iter().any(|e| {
        e.kind == EventKind::Egress && e.family == "vsock" && e.action == EventAction::Denied
    }));
    assert_eq!(
        evaluate_verdict(&out_vs.events, &out_vs.coverage, &m, Expect::Silent, false).verdict,
        Verdict::UndeclaredEgress
    );
}

#[test]
fn bulk_iovec_over_16_and_http_connect_under_loopback_deny() {
    let iov_code = concat!(
        "import ctypes, socket, threading\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "class Iovec(ctypes.Structure):\n",
        "    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]\n",
        "class Msghdr(ctypes.Structure):\n",
        "    _fields_ = [('name', ctypes.c_void_p), ('namelen', ctypes.c_uint), ('iov', ctypes.c_void_p), ('iovlen', ctypes.c_size_t), ('control', ctypes.c_void_p), ('controllen', ctypes.c_size_t), ('flags', ctypes.c_int)]\n",
        "srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen(1)\n",
        "port = srv.getsockname()[1]\n",
        "got = []\n",
        "def accept_one():\n",
        "    c, _ = srv.accept()\n",
        "    while True:\n",
        "        d = c.recv(4096)\n",
        "        if not d: break\n",
        "        got.append(d)\n",
        "    c.close()\n",
        "t = threading.Thread(target=accept_one); t.start()\n",
        "cli = socket.create_connection(('127.0.0.1', port), timeout=2)\n",
        "chunks = [ctypes.create_string_buffer(bytes([65 + i]) * 4, 4) for i in range(24)]\n",
        "iovs = (Iovec * 24)(*[Iovec(ctypes.cast(c, ctypes.c_void_p), 4) for c in chunks])\n",
        "mh = Msghdr(None, 0, ctypes.cast(iovs, ctypes.c_void_p), 24, None, 0, 0)\n",
        "n = libc.sendmsg(cli.fileno(), ctypes.byref(mh), 0)\n",
        "assert n == 96, (n, ctypes.get_errno())\n",
        "cli.close(); t.join(timeout=2); srv.close()\n",
        "assert len(b''.join(got)) == 96\n"
    );
    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let out_iov = run_py_with_mode(iov_code, RunMode::Seccomp, m);
    assert_eq!(
        out_iov.subject_exit,
        Some(0),
        "events: {:?}",
        out_iov.events
    );

    // HTTP CONNECT under sink mode + defaults.loopback = "deny" using sendmsg!
    let m_deny_lo = Manifest::parse_toml(
        r#"
version = 1
[defaults]
loopback = "deny"
mode = "sink"
duration = "10s"
"#,
    )
    .unwrap();
    let connect_code = concat!(
        "import ctypes, socket\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "class Iovec(ctypes.Structure):\n",
        "    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]\n",
        "class Msghdr(ctypes.Structure):\n",
        "    _fields_ = [('name', ctypes.c_void_p), ('namelen', ctypes.c_uint), ('iov', ctypes.c_void_p), ('iovlen', ctypes.c_size_t), ('control', ctypes.c_void_p), ('controllen', ctypes.c_size_t), ('flags', ctypes.c_int)]\n",
        "s = socket.create_connection(('203.0.113.80', 80), timeout=2)\n",
        "msg = b'CONNECT proxy-hop.example.org:443 HTTP/1.1\\r\\n\\r\\n'\n",
        "buf = ctypes.create_string_buffer(msg, len(msg))\n",
        "iov = Iovec(ctypes.cast(buf, ctypes.c_void_p), len(msg))\n",
        "mh = Msghdr(None, 0, ctypes.cast(ctypes.byref(iov), ctypes.c_void_p), 1, None, 0, 0)\n",
        "n = libc.sendmsg(s.fileno(), ctypes.byref(mh), 0)\n",
        "assert n == len(msg), (n, ctypes.get_errno())\n",
        "s.close()\n"
    );
    let out_conn = run_py_with_mode(connect_code, RunMode::Sink, m_deny_lo);
    assert_eq!(
        out_conn.subject_exit,
        Some(0),
        "events: {:?}",
        out_conn.events
    );
    assert!(out_conn.events.iter().any(|e| {
        e.action == EventAction::Sunk && e.http_host.as_deref() == Some("proxy-hop.example.org")
    }));
}

#[test]
fn attribution_populates_ppid_and_basename_only_and_explain_formats_suggestions() {
    let dir = make_temp_dir("attr");
    let receipt_path = dir.join("r.json");
    let code = concat!(
        "import socket, threading\n",
        "srv = socket.socket(); srv.bind(('127.0.0.1', 0)); srv.listen(1)\n",
        "port = srv.getsockname()[1]\n",
        "t = threading.Thread(target=lambda: srv.accept()[0].close())\n",
        "t.start()\n",
        "lo = socket.create_connection(('127.0.0.1', port), timeout=1); lo.close()\n",
        "t.join(timeout=1); srv.close()\n",
        "s = socket.socket()\n",
        "try: s.connect(('203.0.113.55', 443))\n",
        "except OSError: pass\n",
        "s.close()\n"
    );
    let out = Command::new(emconr_bin())
        .args([
            "run",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            code,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let receipt: Receipt =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();

    let non_local: Vec<_> = receipt
        .events
        .iter()
        .filter(|e| e.kind.is_non_local())
        .collect();
    assert!(!non_local.is_empty());
    for ev in &non_local {
        assert!(ev.ppid.is_some(), "missing ppid on {ev:?}");
        if let Some(ref m) = ev.caller_module {
            assert!(!m.contains('/'), "caller_module leaked directory path: {m}");
        }
    }
    for ev in receipt.events.iter().filter(|e| !e.kind.is_non_local()) {
        assert!(ev.ppid.is_none());
        assert!(ev.caller_module.is_none());
    }

    let explain = Command::new(emconr_bin())
        .args(["explain"])
        .arg(&receipt_path)
        .output()
        .unwrap();
    assert_eq!(explain.status.code(), Some(0));
    let explain_txt = String::from_utf8_lossy(&explain.stdout);
    assert!(explain_txt.contains("Process / Module Attribution:"));
    assert!(explain_txt.contains("Suggested [[allow]] entries"));
    assert!(explain_txt.contains("203.0.113.55/32"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_cli_and_mcp_verify_receipt_end_to_end() {
    let dir = make_temp_dir("verify");
    let manifest_path = dir.join("EGRESS.toml");
    let receipt_path = dir.join("stmt.json");
    let tampered_path = dir.join("tampered.json");
    fs::write(
        &manifest_path,
        format!(
            "version = 1\n[[scenario]]\nname = \"v\"\nrun = [{:?}, \"--version\"]\nexpect = \"silent\"\n",
            emconr_bin()
        ),
    )
    .unwrap();

    let run_out = Command::new(emconr_bin())
        .args([
            "run",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--intoto",
            "--",
            emconr_bin(),
            "--version",
        ])
        .output()
        .unwrap();
    assert_eq!(run_out.status.code(), Some(0));

    let v_ok = Command::new(emconr_bin())
        .args([
            "verify",
            receipt_path.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--binary",
            emconr_bin(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        v_ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&v_ok.stdout)
    );
    let v_json: Value = serde_json::from_slice(&v_ok.stdout).unwrap();
    assert_eq!(v_json["valid"], true);

    // Wrong binary exits 1.
    let v_bad_bin = Command::new(emconr_bin())
        .args([
            "verify",
            receipt_path.to_str().unwrap(),
            "--binary",
            manifest_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(v_bad_bin.status.code(), Some(1));

    // Tampered coverage with silent verdict exits 1.
    let mut stmt: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    stmt["predicate"]["coverage"]["canary"] = json!("missed");
    fs::write(&tampered_path, serde_json::to_string_pretty(&stmt).unwrap()).unwrap();
    let v_tampered = Command::new(emconr_bin())
        .args(["verify", tampered_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(v_tampered.status.code(), Some(1));

    // MCP read-only verify_receipt tool works without --allow-run.
    let mut mcp = Command::new(emconr_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp.stdin.take().unwrap();
        let mut stdout = BufReader::new(mcp.stdout.take().unwrap());
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "verify_receipt",
                "arguments": {
                    "path": receipt_path.to_str().unwrap(),
                    "manifest_path": manifest_path.to_str().unwrap(),
                    "binary_path": emconr_bin()
                }
            }
        });
        stdin.write_all(req.to_string().as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        let parsed: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed["result"]["isError"], false);
        let body: Value =
            serde_json::from_str(parsed["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["valid"], true);
    }
    assert!(mcp.wait().unwrap().success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_sarif_junit_and_strict_unused_behave_correctly() {
    let dir = make_temp_dir("ci-outputs");
    let manifest = dir.join("EGRESS.toml");
    let sarif = dir.join("out/emconr.sarif");
    let junit = dir.join("out/emconr.xml");
    fs::write(
        &manifest,
        format!(
            r#"
version = 1
[[allow]]
id = "used-rule"
host = "used.example.org"
why = "synthetic used rule"

[[allow]]
id = "unused-rule"
host = "unused.example.org"
why = "synthetic unused rule"

[[scenario]]
name = "clean"
run = [{exe:?}, "--version"]
expect = "silent"

[[scenario]]
name = "dns-used"
run = ["python3", "-c", "import socket\ntry: socket.getaddrinfo('used.example.org.', 443, socket.AF_INET)\nexcept OSError: pass"]
expect = "declared"
"#,
            exe = emconr_bin()
        ),
    )
    .unwrap();

    let ok_out = Command::new(emconr_bin())
        .args([
            "check",
            "--markdown",
            "--sarif",
            sarif.to_str().unwrap(),
            "--junit",
            junit.to_str().unwrap(),
        ])
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let md = String::from_utf8_lossy(&ok_out.stdout);
    assert!(md.contains("Unused `[[allow]]` rules: `unused-rule`"));

    let sarif_val: Value = serde_json::from_str(&fs::read_to_string(&sarif).unwrap()).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");
    let results = sarif_val["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], "emconr/unused-allow-rule");

    let junit_xml = fs::read_to_string(&junit).unwrap();
    assert!(
        junit_xml.contains("<testsuite name=\"emconr\" tests=\"2\" failures=\"0\" errors=\"0\"")
    );

    // --strict-unused fails with exit 1 when unused rule exists.
    let strict_out = Command::new(emconr_bin())
        .args(["check", "--strict-unused"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(strict_out.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn doctor_reports_new_sink_and_kernel_probes() {
    let json_out = Command::new(emconr_bin())
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(report["ready_for_seccomp"], true);
    assert_eq!(report["process_vm_writev_supported"], true);
    assert_eq!(report["ready_for_sink"], true);
    assert!(report["ipv6_loopback_available"].is_boolean());
    assert!(report["close_range_supported"].is_boolean());
    assert!(report["landlock_abi"].is_null() || report["landlock_abi"].is_u64());

    let text_out = Command::new(emconr_bin()).arg("doctor").output().unwrap();
    assert_eq!(text_out.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&text_out.stdout);
    assert!(txt.contains("process_vm_writev:"));
    assert!(txt.contains("ipv6 loopback:"));
    assert!(txt.contains("close_range:"));
    assert!(txt.contains("landlock abi:"));
    assert!(txt.contains("ready for unprivileged sink mode: yes"));
}

#[test]
fn multithreaded_nscd_probe_and_worker_dns_share_tgid() {
    let dir = make_temp_dir("mt-tgid");
    let manifest_path = dir.join("EGRESS.toml");
    let receipt_path = dir.join("receipt.json");

    let manifest_src = r#"
version = 1

[[allow]]
id = "mt-dns"
host = "mt-dns.example.org"
ports = [53, 443]
why = "synthetic multithreaded DNS regression test"
"#;
    fs::write(&manifest_path, manifest_src).unwrap();

    let py_code = concat!(
        "import socket, threading\n",
        "for _ in range(2):\n",
        "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n",
        "    try: s.connect('/run/nscd/socket')\n",
        "    except OSError: pass\n",
        "    finally: s.close()\n",
        "def worker():\n",
        "    try: socket.getaddrinfo('mt-dns.example.org', 443, socket.AF_INET)\n",
        "    except OSError: pass\n",
        "t = threading.Thread(target=worker)\n",
        "t.start()\n",
        "t.join()\n",
    );

    let out = Command::new(emconr_bin())
        .args([
            "run",
            "--mode",
            "sink",
            "--expect",
            "declared",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            py_code,
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}\nreceipt={}",
        String::from_utf8_lossy(&out.stderr),
        fs::read_to_string(&receipt_path).unwrap_or_default()
    );

    let receipt: Receipt =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(receipt.verdict, Verdict::MatchesDeclared);
    assert!(
        receipt.summary.undeclared.is_empty(),
        "undeclared={:?} events={:?}",
        receipt.summary.undeclared,
        receipt.events
    );
    assert!(receipt.events.iter().any(|e| {
        e.kind == EventKind::DelegatedResolver && e.unix_path.as_deref() == Some("/run/nscd/socket")
    }));
    assert!(receipt.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("mt-dns.example.org")
    }));

    let pids: std::collections::BTreeSet<u32> = receipt.events.iter().map(|e| e.pid).collect();
    assert_eq!(
        pids.len(),
        1,
        "all events from main and worker threads must share one TGID: {:?}",
        receipt.events
    );

    let silent_manifest = Manifest::empty(RunMode::Sink, "10s".to_string());
    let silent_eval = evaluate_verdict(
        &receipt.events,
        &receipt.coverage,
        &silent_manifest,
        Expect::Silent,
        true,
    );
    assert_eq!(silent_eval.verdict, Verdict::UndeclaredEgress);

    let _ = fs::remove_dir_all(&dir);
}
