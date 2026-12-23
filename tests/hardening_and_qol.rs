//! Multi-arch hardening, TOCTOU closure, recvmsg zeroing, shebang interpreter
//! detection, and `emconr check` QoL integration tests.

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use emconr::model::{EventKind, InTotoStatement, Manifest, Receipt, RunMode, Verdict};
use emconr::supervise::{DnsMode, RunConfig, run_command};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("emconr-hq-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

#[test]
fn loopback_sendmsg_and_sendmmsg_run_on_behalf_and_refuse_outside_tree() {
    let outside = TcpListener::bind("127.0.0.1:0").expect("bind outside listener");
    let outside_port = outside.local_addr().unwrap().port();

    let code = format!(
        concat!(
            "import ctypes, errno, socket, threading\n",
            "libc = ctypes.CDLL(None, use_errno=True)\n",
            "class Iovec(ctypes.Structure):\n",
            "    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]\n",
            "class Msghdr(ctypes.Structure):\n",
            "    _fields_ = [('name', ctypes.c_void_p), ('namelen', ctypes.c_uint), ('iov', ctypes.c_void_p), ('iovlen', ctypes.c_size_t), ('control', ctypes.c_void_p), ('controllen', ctypes.c_size_t), ('flags', ctypes.c_int)]\n",
            "class Mmsghdr(ctypes.Structure):\n",
            "    _fields_ = [('hdr', Msghdr), ('len', ctypes.c_uint)]\n",
            "class SockAddrIn(ctypes.Structure):\n",
            "    _fields_ = [('family', ctypes.c_ushort), ('port', ctypes.c_ushort), ('addr', ctypes.c_ubyte * 4), ('zero', ctypes.c_ubyte * 8)]\n",
            // 1. Tree-owned UDP loopback sendmsg and sendmmsg succeed on behalf.
            "srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "srv.bind(('127.0.0.1', 0))\n",
            "port = srv.getsockname()[1]\n",
            "cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "sa = SockAddrIn(socket.AF_INET, socket.htons(port), (ctypes.c_ubyte * 4)(127, 0, 0, 1), (ctypes.c_ubyte * 8)())\n",
            "b1 = ctypes.create_string_buffer(b'hello-msg', 9)\n",
            "iov1 = Iovec(ctypes.cast(b1, ctypes.c_void_p), 9)\n",
            "mh1 = Msghdr(ctypes.cast(ctypes.byref(sa), ctypes.c_void_p), ctypes.sizeof(sa), ctypes.cast(ctypes.byref(iov1), ctypes.c_void_p), 1, None, 0, 0)\n",
            "rc = libc.sendmsg(cli.fileno(), ctypes.byref(mh1), 0)\n",
            "assert rc == 9, (rc, ctypes.get_errno())\n",
            "data, _ = srv.recvfrom(64)\n",
            "assert data == b'hello-msg', data\n",
            "b2 = ctypes.create_string_buffer(b'batch-1', 7)\n",
            "iov2 = Iovec(ctypes.cast(b2, ctypes.c_void_p), 7)\n",
            "mm = Mmsghdr(Msghdr(ctypes.cast(ctypes.byref(sa), ctypes.c_void_p), ctypes.sizeof(sa), ctypes.cast(ctypes.byref(iov2), ctypes.c_void_p), 1, None, 0, 0), 0)\n",
            "rc2 = libc.sendmmsg(cli.fileno(), ctypes.byref(mm), 1, 0)\n",
            "assert rc2 == 1 and mm.len == 7, (rc2, mm.len, ctypes.get_errno())\n",
            "data2, _ = srv.recvfrom(64)\n",
            "assert data2 == b'batch-1', data2\n",
            // 2. Tree-owned TCP loopback sendmsg >64 KiB succeeds via chunked on-behalf writes.
            "ts = socket.socket()\n",
            "ts.bind(('127.0.0.1', 0))\n",
            "ts.listen(1)\n",
            "tport = ts.getsockname()[1]\n",
            "got = []\n",
            "def accept_loop():\n",
            "    conn, _ = ts.accept()\n",
            "    while True:\n",
            "        ch = conn.recv(65536)\n",
            "        if not ch: break\n",
            "        got.append(len(ch))\n",
            "    conn.close()\n",
            "th = threading.Thread(target=accept_loop)\n",
            "th.start()\n",
            "tc = socket.socket()\n",
            "tc.connect(('127.0.0.1', tport))\n",
            "big = ctypes.create_string_buffer(b'x' * 90000, 90000)\n",
            "biov = Iovec(ctypes.cast(big, ctypes.c_void_p), 90000)\n",
            "bmh = Msghdr(None, 0, ctypes.cast(ctypes.byref(biov), ctypes.c_void_p), 1, None, 0, 0)\n",
            "sent = 0\n",
            "while sent < 90000:\n",
            "    biov.base = ctypes.cast(big, ctypes.c_void_p).value + sent\n",
            "    biov.len = 90000 - sent\n",
            "    n = libc.sendmsg(tc.fileno(), ctypes.byref(bmh), 0)\n",
            "    assert n > 0, (n, ctypes.get_errno())\n",
            "    sent += n\n",
            "tc.close()\n",
            "th.join(timeout=2)\n",
            "ts.close()\n",
            "assert sum(got) == 90000, sum(got)\n",
            // 3. Outside-tree loopback sendmsg is refused (ECONNREFUSED).
            "out_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
            "osa = SockAddrIn(socket.AF_INET, socket.htons({outside_port}), (ctypes.c_ubyte * 4)(127, 0, 0, 1), (ctypes.c_ubyte * 8)())\n",
            "obuf = ctypes.create_string_buffer(b'no', 2)\n",
            "oiov = Iovec(ctypes.cast(obuf, ctypes.c_void_p), 2)\n",
            "omh = Msghdr(ctypes.cast(ctypes.byref(osa), ctypes.c_void_p), ctypes.sizeof(osa), ctypes.cast(ctypes.byref(oiov), ctypes.c_void_p), 1, None, 0, 0)\n",
            "orc = libc.sendmsg(out_s.fileno(), ctypes.byref(omh), 0)\n",
            "assert orc == -1 and ctypes.get_errno() == errno.ECONNREFUSED, (orc, ctypes.get_errno())\n",
            "out_s.close(); cli.close(); srv.close()\n"
        ),
        outside_port = outside_port
    );

    let m = Manifest::empty(RunMode::Seccomp, "10s".to_string());
    let cfg = RunConfig {
        argv: vec!["python3".to_string(), "-c".to_string(), code],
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
    let out = run_command(&cfg).expect("supervisor run should succeed");
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(
        out.events.iter().any(|e| {
            e.kind == EventKind::DelegatedLoopback
                && e.syscall == "sendmsg"
                && e.dst.as_ref().is_some_and(|d| d.port == outside_port)
        }),
        "missing refused outside-tree sendmsg event: {:?}",
        out.events
    );
}

#[test]
fn recvmsg_clears_msg_controllen_and_msg_flags_on_redirected_dns() {
    let code = concat!(
        "import ctypes, select, socket\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "class SockAddrIn(ctypes.Structure):\n",
        "    _fields_ = [('family', ctypes.c_ushort), ('port', ctypes.c_ushort), ('addr', ctypes.c_ubyte * 4), ('zero', ctypes.c_ubyte * 8)]\n",
        "class Iovec(ctypes.Structure):\n",
        "    _fields_ = [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]\n",
        "class Msghdr(ctypes.Structure):\n",
        "    _fields_ = [('name', ctypes.c_void_p), ('namelen', ctypes.c_uint), ('iov', ctypes.c_void_p), ('iovlen', ctypes.c_size_t), ('control', ctypes.c_void_p), ('controllen', ctypes.c_size_t), ('flags', ctypes.c_int)]\n",
        "q = b'\\x13\\x57\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'\n",
        "q += b'\\x05check\\x07example\\x03org\\x00\\x00\\x01\\x00\\x01'\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n",
        "s.settimeout(2.0)\n",
        "s.sendto(q, ('198.51.100.53', 53))\n",
        "assert select.select([s], [], [], 2.0)[0], 'dns reply timed out'\n",
        "rbuf = ctypes.create_string_buffer(512)\n",
        "cbuf = ctypes.create_string_buffer(64)\n",
        "src = SockAddrIn()\n",
        "iov = Iovec(ctypes.cast(rbuf, ctypes.c_void_p), 512)\n",
        "mh = Msghdr(ctypes.cast(ctypes.byref(src), ctypes.c_void_p), ctypes.sizeof(src), ctypes.cast(ctypes.byref(iov), ctypes.c_void_p), 1, ctypes.cast(cbuf, ctypes.c_void_p), 64, 0x7f)\n",
        "n = libc.recvmsg(s.fileno(), ctypes.byref(mh), 0)\n",
        "assert n >= 12, (n, ctypes.get_errno())\n",
        "assert mh.controllen == 0, mh.controllen\n",
        "assert mh.flags == 0, mh.flags\n",
        "assert rbuf.raw[:2] == b'\\x13\\x57', rbuf.raw[:2]\n",
        "s.close()\n"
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
    let out = run_command(&cfg).expect("recvmsg run should succeed");
    assert_eq!(out.subject_exit, Some(0), "events: {:?}", out.events);
    assert!(out.events.iter().any(|e| {
        e.kind == EventKind::DnsQuery && e.dns_name.as_deref() == Some("check.example.org")
    }));
}

#[test]
fn shebang_script_populates_subject_interpreter() {
    let dir = make_temp_dir("shebang");
    let script = dir.join("hello.py");
    fs::write(&script, "#!/usr/bin/env -S python3\nprint('hi')\n").unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    let out = Command::new(emconr_bin())
        .args(["run", "--json", "--"])
        .arg(&script)
        .output()
        .expect("run shebang script");
    assert_eq!(out.status.code(), Some(0));
    let receipt: Receipt = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt.subject.interpreter.as_deref(), Some("python3"));
    assert_eq!(receipt.verdict, Verdict::Silent);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_supports_scenario_filter_intoto_and_markdown() {
    let dir = make_temp_dir("check-qol");
    let receipt_dir = dir.join("receipts");
    let manifest = dir.join("EGRESS.toml");
    fs::write(
        &manifest,
        format!(
            r#"
version = 1
[[scenario]]
name = "one"
run = [{exe:?}, "--version"]
expect = "silent"

[[scenario]]
name = "two"
run = [{exe:?}, "--version"]
expect = "silent"
"#,
            exe = emconr_bin()
        ),
    )
    .unwrap();

    // --scenario runs only matching scenario.
    let one = Command::new(emconr_bin())
        .args([
            "check",
            "--scenario",
            "one",
            "--json",
            "--intoto",
            "--receipt-dir",
        ])
        .arg(&receipt_dir)
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(one.status.code(), Some(0));
    let stmts: Vec<InTotoStatement> = serde_json::from_slice(&one.stdout).unwrap();
    assert_eq!(stmts.len(), 1);
    assert_eq!(stmts[0].predicate.run.scenario.as_deref(), Some("one"));
    assert!(receipt_dir.join("one.json").exists());
    assert!(!receipt_dir.join("two.json").exists());
    let file_stmt: InTotoStatement =
        serde_json::from_str(&fs::read_to_string(receipt_dir.join("one.json")).unwrap()).unwrap();
    assert_eq!(
        file_stmt.predicate_type,
        "https://pueo.io/attestation/emconr-receipt/v1"
    );

    // Unknown --scenario exits 3.
    let missing = Command::new(emconr_bin())
        .args(["check", "--scenario", "missing"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(3));

    // --markdown emits summary table across scenarios.
    let md = Command::new(emconr_bin())
        .args(["check", "--markdown"])
        .arg(&manifest)
        .output()
        .unwrap();
    assert_eq!(md.status.code(), Some(0));
    let md_text = String::from_utf8_lossy(&md.stdout);
    assert!(md_text.contains("### emconr check summary"));
    assert!(md_text.contains("| `one` | `silent` |"));
    assert!(md_text.contains("| `two` | `silent` |"));

    let _ = fs::remove_dir_all(&dir);
}
