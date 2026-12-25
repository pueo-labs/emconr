//! Resolver matrix and unprivileged sink-mode integration tests (#3).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use emconr::model::{
    EventAction, EventKind, Expect, Manifest, RunMode, Verdict, evaluate_verdict,
    format_allow_blocks_from_receipt,
};
use emconr::runner::execute_and_build_receipt;
use emconr::sink::parse::parse_tls_sni;
use emconr::supervise::{DnsMode, RunConfig, run_command};

fn run_with_mode(argv: Vec<String>, mode: RunMode) -> (emconr::supervise::RunOutput, Duration) {
    let manifest = Manifest::empty(mode, "10s".to_string());
    let cfg = RunConfig {
        argv,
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
    let t0 = Instant::now();
    let out = run_command(&cfg).expect("supervisor run should succeed");
    (out, t0.elapsed())
}

#[test]
fn glibc_getent_and_python_resolve_fast_with_name() {
    for argv in [
        vec![
            "getent".to_string(),
            "ahostsv4".to_string(),
            "telemetry.example.com".to_string(),
        ],
        vec![
            "python3".to_string(),
            "-c".to_string(),
            "import socket\ntry: socket.getaddrinfo('telemetry.example.com', 443, socket.AF_INET)\nexcept OSError: pass".to_string(),
        ],
        vec![
            "python3".to_string(),
            "-c".to_string(),
            "import socket\ntry: socket.getaddrinfo('telemetry.example.com', 443, socket.AF_UNSPEC)\nexcept OSError: pass".to_string(),
        ],
    ] {
        let (out, elapsed) = run_with_mode(argv.clone(), RunMode::Seccomp);
        assert!(
            elapsed < Duration::from_secs(1),
            "{argv:?} took too long: {elapsed:?}"
        );
        assert!(
            out.events.iter().any(|e| {
                e.kind == EventKind::DnsQuery
                    && e.dns_name.as_deref() == Some("telemetry.example.com")
            }),
            "missing DNS name for {argv:?}: {:?}",
            out.events
        );
    }
}

#[test]
fn strict_unconnected_udp_dns_source_rewrite_succeeds_fast() {
    // Replicates the hickory-resolver / c-ares pattern: unconnected UDP sendto
    // to 198.51.100.53:53, then recvfrom asserting src_addr == ('198.51.100.53', 53).
    let code = concat!(
        "import socket\n",
        "q = b'\\x42\\x43\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'\n",
        "q += b'\\x09telemetry\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "s.settimeout(0.5)\n",
        "s.sendto(q, ('198.51.100.53', 53))\n",
        "data, src = s.recvfrom(512)\n",
        "assert src == ('198.51.100.53', 53), f'bad src: {src}'\n",
        "assert data[:2] == b'\\x42\\x43', data[:2]\n",
        "assert (data[3] & 0x0f) == 3, f'expected NXDOMAIN: {data[3]:#x}'\n",
        "s.close()\n"
    );
    let (out, elapsed) = run_with_mode(
        vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        RunMode::Seccomp,
    );
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("telemetry.example.com")
    }));
}

#[test]
fn sendmmsg_dns_query_answered_and_recorded() {
    let code = concat!(
        "import ctypes, socket\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "class SockAddrIn(ctypes.Structure):\n",
        "    _fields_ = [('family', ctypes.c_ushort), ('port', ctypes.c_ushort), ('addr', ctypes.c_ubyte * 4), ('zero', ctypes.c_ubyte * 8)]\n",
        "class Iovec(ctypes.Structure):\n",
        "    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]\n",
        "class Msghdr(ctypes.Structure):\n",
        "    _fields_ = [('name', ctypes.c_void_p), ('namelen', ctypes.c_uint), ('iov', ctypes.c_void_p), ('iovlen', ctypes.c_size_t), ('control', ctypes.c_void_p), ('controllen', ctypes.c_size_t), ('flags', ctypes.c_int)]\n",
        "class Mmsghdr(ctypes.Structure):\n",
        "    _fields_ = [('hdr', Msghdr), ('len', ctypes.c_uint)]\n",
        "q = b'\\x55\\x66\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'\n",
        "q += b'\\x09telemetry\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n",
        "buf = ctypes.create_string_buffer(q, len(q))\n",
        "iov = Iovec(ctypes.cast(buf, ctypes.c_void_p), len(q))\n",
        "sa = SockAddrIn(socket.AF_INET, socket.htons(53), (ctypes.c_ubyte * 4)(198, 51, 100, 53), (ctypes.c_ubyte * 8)())\n",
        "m = Mmsghdr(Msghdr(ctypes.cast(ctypes.byref(sa), ctypes.c_void_p), ctypes.sizeof(sa), ctypes.cast(ctypes.byref(iov), ctypes.c_void_p), 1, None, 0, 0), 0)\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "s.settimeout(0.5)\n",
        "rc = libc.sendmmsg(s.fileno(), ctypes.byref(m), 1, 0)\n",
        "assert rc == 1 and m.len == len(q), (rc, m.len, ctypes.get_errno())\n",
        "data, src = s.recvfrom(512)\n",
        "assert src == ('198.51.100.53', 53), src\n",
        "assert data[:2] == b'\\x55\\x66'\n",
        "s.close()\n"
    );
    let (out, elapsed) = run_with_mode(
        vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        RunMode::Seccomp,
    );
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    assert!(out.events.iter().any(|e| {
        e.syscall == "sendmmsg"
            && e.kind == EventKind::DnsQuery
            && e.dns_name.as_deref() == Some("telemetry.example.com")
    }));
}

#[test]
fn c_ares_node_dns_resolve4_fast_and_named() {
    if std::process::Command::new("node")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("SKIP: node not installed");
        return;
    }
    let (out, elapsed) = run_with_mode(
        vec![
            "node".to_string(),
            "-e".to_string(),
            "require('dns').resolve4('telemetry.example.com', (e) => { if (e) process.exit(0); process.exit(1); });".to_string(),
        ],
        RunMode::Seccomp,
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "node/c-ares took {elapsed:?}"
    );
    assert!(
        out.events.iter().any(|e| {
            e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "node/c-ares missing DNS name: {:?}",
        out.events
    );
}

#[test]
fn go_pure_resolver_fast_and_named() {
    if std::process::Command::new("go")
        .arg("version")
        .output()
        .is_err()
    {
        eprintln!("SKIP: go not installed");
        return;
    }
    let tmp = std::env::temp_dir().join(format!("emconr-go-probe-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let src = tmp.join("main.go");
    let bin = tmp.join("probe");
    std::fs::write(
        &src,
        "package main\nimport (\"net\"; \"os\")\nfunc main() { _, _ = net.LookupHost(os.Args[1]) }\n",
    )
    .unwrap();
    let status = std::process::Command::new("go")
        .args(["build", "-o", bin.to_str().unwrap(), src.to_str().unwrap()])
        .env("CGO_ENABLED", "0")
        .status()
        .expect("go build");
    assert!(status.success());

    let (out, elapsed) = run_with_mode(
        vec![
            bin.to_string_lossy().into_owned(),
            "telemetry.example.com".to_string(),
        ],
        RunMode::Seccomp,
    );
    let _ = std::fs::remove_dir_all(&tmp);

    assert!(
        elapsed < Duration::from_secs(2),
        "go probe took {elapsed:?}"
    );
    assert!(
        out.events.iter().any(|e| {
            e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "go pure resolver missing DNS name: {:?}",
        out.events
    );
}

#[test]
fn sink_mode_allocates_fake_ip_captures_http_host_sni_and_refuses_udp_443() {
    // 1. Lookup A -> fake IP in 198.18.0.0/15, HTTP Host captured, HTTPS multi-segment SNI captured, UDP 443 refused by name.
    let code = concat!(
        "import socket, errno\n",
        "infos = socket.getaddrinfo('telemetry.example.com', 80, socket.AF_INET, socket.SOCK_STREAM)\n",
        "ip = infos[0][4][0]\n",
        "assert ip.startswith('198.18.') or ip.startswith('198.19.'), ip\n",
        "s = socket.create_connection((ip, 80), timeout=2)\n",
        "s.sendall(b'GET /ping HTTP/1.1\\r\\nHost: telemetry.example.com\\r\\n\\r\\n')\n",
        "s.close()\n",
        "# Send fragmented >1600 byte TLS ClientHello.\n",
        "name = b'telemetry.example.com'\n",
        "pad_len = 1550\n",
        "exts = b'\\x00\\x15' + pad_len.to_bytes(2, 'big') + (b'\\x00' * pad_len)\n",
        "entry = b'\\x00' + len(name).to_bytes(2, 'big') + name\n",
        "sni_body = (len(entry)).to_bytes(2, 'big') + entry\n",
        "exts += b'\\x00\\x00' + len(sni_body).to_bytes(2, 'big') + sni_body\n",
        "body = b'\\x03\\x03' + (b'\\xaa' * 32) + b'\\x00\\x00\\x02\\x13\\x01\\x01\\x00' + len(exts).to_bytes(2, 'big') + exts\n",
        "hs = b'\\x01' + len(body).to_bytes(3, 'big') + body\n",
        "r1, r2 = hs[:700], hs[700:]\n",
        "rec = b'\\x16\\x03\\x01' + len(r1).to_bytes(2, 'big') + r1 + b'\\x16\\x03\\x01' + len(r2).to_bytes(2, 'big') + r2\n",
        "ts = socket.create_connection((ip, 443), timeout=2)\n",
        "ts.sendall(rec[:500])\n",
        "ts.sendall(rec[500:])\n",
        "ts.close()\n",
        "# UDP 443 (QUIC) must be refused.\n",
        "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "try:\n",
        "    u.sendto(b'quic', (ip, 443))\n",
        "    raise SystemExit(10)\n",
        "except OSError as e:\n",
        "    assert e.errno == errno.ECONNREFUSED, e\n",
        "u.close()\n"
    );
    let (out, _elapsed) = run_with_mode(
        vec!["python3".to_string(), "-c".to_string(), code.to_string()],
        RunMode::Sink,
    );
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(!out.fake_ip_map.is_empty());
    assert!(
        out.events.iter().any(|e| {
            e.action == EventAction::Sunk
                && e.http_host.as_deref() == Some("telemetry.example.com")
                && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "missing HTTP Host sunk event: {:?}",
        out.events
    );
    assert!(
        out.events.iter().any(|e| {
            e.action == EventAction::Sunk
                && e.sni.as_deref() == Some("telemetry.example.com")
                && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "missing TLS SNI sunk event: {:?}",
        out.events
    );
    assert!(
        out.events.iter().any(|e| {
            e.action == EventAction::Denied
                && e.proto.as_deref() == Some("udp")
                && e.dst.as_ref().is_some_and(|d| d.port == 443)
                && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "missing refused UDP 443 event: {:?}",
        out.events
    );

    let m = Manifest::empty(RunMode::Sink, "10s".to_string());
    let eval = evaluate_verdict(&out.events, &out.coverage, &m, Expect::Silent, true);
    assert_eq!(eval.verdict, Verdict::UndeclaredEgress);

    // Sanity check parse_tls_sni unit helper linkage.
    assert!(parse_tls_sni(b"").is_none());
}

#[test]
fn musl_static_resolver_fast_and_named_in_seccomp_and_sink() {
    let target = match std::env::consts::ARCH {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        other => {
            eprintln!("SKIP: unsupported arch for musl resolver probe: {other}");
            return;
        }
    };
    let libdir_out = std::process::Command::new("rustc")
        .args(["--print", "target-libdir", "--target", target])
        .output()
        .expect("run rustc --print target-libdir");
    if !libdir_out.status.success() {
        eprintln!("SKIP: musl target {target} not available");
        return;
    }
    let libdir = std::path::PathBuf::from(String::from_utf8_lossy(&libdir_out.stdout).trim());
    let has_rlibs = std::fs::read_dir(&libdir)
        .map(|rd| {
            rd.flatten()
                .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("rlib"))
        })
        .unwrap_or(false);
    if !has_rlibs {
        eprintln!("SKIP: musl target {target} stdlib not installed");
        return;
    }

    let tmp = std::env::temp_dir().join(format!("emconr-musl-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    let src = tmp.join("musl_probe.rs");
    let bin = tmp.join("musl_probe");
    std::fs::write(
        &src,
        concat!(
            "use std::io::Write;\n",
            "use std::net::{TcpStream, ToSocketAddrs};\n",
            "use std::time::Duration;\n",
            "fn main() {\n",
            "    if let Ok(mut addrs) = (\"telemetry.example.com\", 80).to_socket_addrs() {\n",
            "        if let Some(addr) = addrs.next() {\n",
            "            if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) {\n",
            "                let _ = s.write_all(b\"GET /musl HTTP/1.1\\r\\nHost: telemetry.example.com\\r\\n\\r\\n\");\n",
            "            }\n",
            "        }\n",
            "    }\n",
            "}\n"
        ),
    )
    .expect("write musl probe source");

    let compile = std::process::Command::new("rustc")
        .args([
            "--edition",
            "2021",
            "--target",
            target,
            "-C",
            "linker=rust-lld",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "link-self-contained=yes",
            "-o",
            bin.to_str().unwrap(),
            src.to_str().unwrap(),
        ])
        .output()
        .expect("compile musl probe");
    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr);
        let _ = std::fs::remove_dir_all(&tmp);
        panic!("musl probe compile failed for installed target {target}: {stderr}");
    }

    let bin_s = bin.to_string_lossy().into_owned();
    let (out_seccomp, elapsed_seccomp) = run_with_mode(vec![bin_s.clone()], RunMode::Seccomp);
    assert!(
        elapsed_seccomp < Duration::from_secs(1),
        "musl seccomp probe took {elapsed_seccomp:?}"
    );
    assert!(
        out_seccomp.events.iter().any(|e| {
            e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "musl seccomp missing DNS name: {:?}",
        out_seccomp.events
    );
    let m_seccomp = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    assert_eq!(
        evaluate_verdict(
            &out_seccomp.events,
            &out_seccomp.coverage,
            &m_seccomp,
            Expect::Silent,
            false
        )
        .verdict,
        Verdict::UndeclaredEgress
    );

    let (out_sink, elapsed_sink) = run_with_mode(vec![bin_s], RunMode::Sink);
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        elapsed_sink < Duration::from_secs(1),
        "musl sink probe took {elapsed_sink:?}"
    );
    eprintln!("musl ({target}) measured: seccomp={elapsed_seccomp:?} sink={elapsed_sink:?}");
    assert!(
        out_sink
            .fake_ip_map
            .iter()
            .any(|m| m.name == "telemetry.example.com" && m.ip.starts_with("198.18.")),
        "musl sink missing fake IP mapping: {:?}",
        out_sink.fake_ip_map
    );
    assert!(
        out_sink.events.iter().any(|e| {
            e.kind == EventKind::Egress
                && e.action == EventAction::Sunk
                && e.http_host.as_deref() == Some("telemetry.example.com")
                && e.dns_name.as_deref() == Some("telemetry.example.com")
        }),
        "musl sink missing HTTP Host sunk event: {:?}",
        out_sink.events
    );
}

#[test]
fn stale_cached_fake_ip_connect_is_recorded_and_never_dropped() {
    let code = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "s.settimeout(1.0)\n",
        "try:\n",
        "    s.connect(('198.18.0.99', 443))\n",
        "    s.sendall(b'\\x00\\x01\\x02\\x03')\n",
        "except OSError:\n",
        "    pass\n",
        "finally:\n",
        "    s.close()\n"
    );
    for mode in [RunMode::Seccomp, RunMode::Sink] {
        let m = Manifest::empty(mode, "10s".to_string());
        let cfg = RunConfig {
            argv: vec!["python3".to_string(), "-c".to_string(), code.to_string()],
            env_overrides: BTreeMap::new(),
            keep_ci_env: false,
            duration: Duration::from_secs(10),
            mode,
            dns_mode: DnsMode::AnswerInSupervisor,
            manifest: m,
            run_canary: true,
            inject_handler_panic: false,
            inject_unknown_fd_fault: false,
            capture_stdout: false,
            forward_stdout: true,
            summary_interval: None,
        };
        let receipt =
            execute_and_build_receipt(&cfg, None, None, None, Expect::Silent, None, false, "10s")
                .expect("receipt build succeeds");
        assert_eq!(receipt.verdict, Verdict::UndeclaredEgress);
        assert!(
            receipt.events.iter().any(|e| {
                e.kind == EventKind::Egress
                    && e.dst
                        .as_ref()
                        .is_some_and(|d| d.ip == "198.18.0.99" && d.port == 443)
                    && e.dns_name.is_none()
            }),
            "missing stale cached fake IP event in {mode:?}: {:?}",
            receipt.events
        );
        let blocks = format_allow_blocks_from_receipt(&receipt, false);
        assert!(
            blocks
                .iter()
                .any(|b| b.contains("cidr = \"198.18.0.99/32\"")),
            "expected explicit 198.18.0.99/32 allow suggestion in {mode:?}: {blocks:?}"
        );
    }
}

#[test]
fn redirected_sink_socket_getpeername_and_unix_recvmsg_fast_path() {
    let getpeer_code = concat!(
        "import socket\n",
        "infos = socket.getaddrinfo('telemetry.example.com', 80, socket.AF_INET, socket.SOCK_STREAM)\n",
        "ip = infos[0][4][0]\n",
        "assert ip.startswith('198.18.') or ip.startswith('198.19.'), ip\n",
        "s = socket.create_connection((ip, 80), timeout=2)\n",
        "peer = s.getpeername()\n",
        "assert peer[0] in ('127.0.0.1', '::1'), peer\n",
        "s.sendall(b'GET / HTTP/1.1\\r\\nHost: telemetry.example.com\\r\\n\\r\\n')\n",
        "s.close()\n"
    );
    let (out_peer, elapsed_peer) = run_with_mode(
        vec![
            "python3".to_string(),
            "-c".to_string(),
            getpeer_code.to_string(),
        ],
        RunMode::Sink,
    );
    assert!(elapsed_peer < Duration::from_secs(2));
    assert_eq!(
        out_peer.subject_exit,
        Some(0),
        "events={:?}",
        out_peer.events
    );
    assert!(out_peer.events.iter().any(|e| {
        e.action == EventAction::Sunk
            && e.http_host.as_deref() == Some("telemetry.example.com")
            && e.dns_name.as_deref() == Some("telemetry.example.com")
    }));

    let recvmsg_code = concat!(
        "import socket\n",
        "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)\n",
        "for _ in range(200):\n",
        "    a.sendmsg([b'ping'])\n",
        "    data, _, _, _ = b.recvmsg(16)\n",
        "    assert data == b'ping'\n",
        "a.close(); b.close()\n"
    );
    let (out_fast, elapsed_fast) = run_with_mode(
        vec![
            "python3".to_string(),
            "-c".to_string(),
            recvmsg_code.to_string(),
        ],
        RunMode::Seccomp,
    );
    assert_eq!(out_fast.subject_exit, Some(0));
    assert!(
        elapsed_fast < Duration::from_secs(1),
        "200 Unix recvmsg calls took {elapsed_fast:?}"
    );
    let m_sec = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    assert_eq!(
        evaluate_verdict(
            &out_fast.events,
            &out_fast.coverage,
            &m_sec,
            Expect::Silent,
            false
        )
        .verdict,
        Verdict::Silent
    );
}
