//! Wave 6 end-to-end tests covering h2c `:authority`, HTTP proxy absolute-URI,
//! TCP Fast Open `SOCK_STREAM` `sendto`/`sendmsg`, `emconr lint`, `emconr record
//! --merge`, `emconr check --jobs / --fail-fast`, and directory `emconr diff`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use emconr::model::{
    DirectoryDiff, EventAction, EventKind, LintReport, Manifest, Receipt, Verdict,
};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("emconr-w6-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

#[test]
fn h2c_curl_captures_authority_and_matches_declared_in_sink_mode() {
    let ver = Command::new("curl").arg("--version").output().unwrap();
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    if !ver_str.contains("HTTP2") {
        eprintln!("skipping h2c test: curl lacks HTTP2 feature");
        return;
    }

    let dir = temp_dir("h2c");
    let manifest_path = dir.join("EGRESS.toml");
    fs::write(
        &manifest_path,
        r#"
version = 1

[[allow]]
id = "h2c-site"
host = "h2c-test.example.org"
ports = [53, 80]
why = "synthetic h2c client authority test"
"#,
    )
    .unwrap();

    let ok = Command::new(emconr_bin())
        .args([
            "run",
            "--mode",
            "sink",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--expect",
            "declared",
            "--json",
            "--",
            "curl",
            "-sS",
            "--max-time",
            "3",
            "--http2-prior-knowledge",
            "http://h2c-test.example.org/",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let receipt: Receipt = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(receipt.verdict, Verdict::MatchesDeclared);
    assert!(receipt.events.iter().any(|e| {
        e.kind == EventKind::Egress
            && e.http_host.as_deref() == Some("h2c-test.example.org")
            && e.declared.as_deref() == Some("h2c-site")
    }));

    let bad = Command::new(emconr_bin())
        .args([
            "run",
            "--mode",
            "sink",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--expect",
            "declared",
            "--json",
            "--",
            "curl",
            "-sS",
            "--max-time",
            "3",
            "--http2-prior-knowledge",
            "http://undeclared-h2c.example.net/",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let bad_receipt: Receipt = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bad_receipt.verdict, Verdict::UndeclaredEgress);
    assert!(
        bad_receipt
            .summary
            .undeclared
            .iter()
            .any(|u| u.contains("undeclared-h2c.example.net"))
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn http_proxy_absolute_uri_without_host_captured_in_sink_mode() {
    let dir = temp_dir("abs-uri");
    let manifest_path = dir.join("EGRESS.toml");
    fs::write(
        &manifest_path,
        r#"
version = 1

[[allow]]
id = "proxy-target"
host = "abs-proxy.example.org"
ports = [8080]
proto = "tcp"
why = "synthetic absolute URI target"
"#,
    )
    .unwrap();

    // Send HTTP proxy absolute-URI request without a Host header to literal 203.0.113.15:8080.
    // Must match BOTH cidr/host? Wait: event has ip=203.0.113.15 AND http_host=abs-proxy.example.org.
    // With rule matching host `abs-proxy.example.org` on port 8080, declared passes!
    // Without `abs-proxy.example.org` allow rule, even though CIDR 203.0.113.15 is allowed,
    // `expect = declared` must fail because the observed http_host is undeclared.
    let py = concat!(
        "import socket\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "s.connect(('203.0.113.15', 8080))\n",
        "s.sendall(b'GET http://abs-proxy.example.org:8080/items HTTP/1.1\\r\\n\\r\\n')\n",
        "try: s.recv(64)\n",
        "except OSError: pass\n",
        "s.close()\n"
    );

    let ok = Command::new(emconr_bin())
        .args([
            "run",
            "--mode",
            "sink",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--expect",
            "declared",
            "--json",
            "--",
            "python3",
            "-c",
            py,
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let r: Receipt = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(r.verdict, Verdict::MatchesDeclared);
    assert!(r.events.iter().any(|e| {
        e.kind == EventKind::Egress && e.http_host.as_deref() == Some("abs-proxy.example.org")
    }));

    // Manifest allowing ONLY the literal CIDR 203.0.113.15/32 must fail when http_host isn't allowed.
    let cidr_only = dir.join("CIDR_ONLY.toml");
    fs::write(
        &cidr_only,
        r#"
version = 1
[[allow]]
id = "proxy-box"
cidr = "203.0.113.15/32"
ports = [8080]
why = "cidr only"
"#,
    )
    .unwrap();
    let bad = Command::new(emconr_bin())
        .args([
            "run",
            "--mode",
            "sink",
            "--manifest",
            cidr_only.to_str().unwrap(),
            "--expect",
            "declared",
            "--json",
            "--",
            "python3",
            "-c",
            py,
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tcp_fast_open_stream_sendto_captures_http_host_and_denies() {
    let py = concat!(
        "import ctypes, errno, socket, struct\n",
        "libc = ctypes.CDLL(None, use_errno=True)\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "addr = struct.pack('=H', socket.AF_INET) + struct.pack('!H4s8s', 80, socket.inet_aton('203.0.113.42'), b'\\x00'*8)\n",
        "raw_addr = (ctypes.c_ubyte * 16).from_buffer_copy(addr)\n",
        "payload = b'GET /tfo HTTP/1.1\\r\\nHost: tfo-stream.example.net:8080\\r\\n\\r\\n'\n",
        "buf = ctypes.create_string_buffer(payload, len(payload))\n",
        "rc = libc.sendto(s.fileno(), buf, len(payload), 0, ctypes.byref(raw_addr), 16)\n",
        "assert rc == -1 and ctypes.get_errno() == errno.ECONNREFUSED, (rc, ctypes.get_errno())\n",
        "s.close()\n"
    );

    let out = Command::new(emconr_bin())
        .args([
            "run", "--mode", "seccomp", "--json", "--", "python3", "-c", py,
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt: Receipt = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt.verdict, Verdict::UndeclaredEgress);
    assert!(
        receipt.events.iter().any(|e| {
            e.kind == EventKind::Egress
                && e.syscall == "sendto"
                && e.proto.as_deref() == Some("tcp")
                && e.http_host.as_deref() == Some("tfo-stream.example.net")
                && e.action == EventAction::Denied
        }),
        "events={:?}",
        receipt.events
    );

    // Also verify sendmsg on SOCK_STREAM with a TLS ClientHello SNI.
    let msg_py = concat!(
        "import errno, socket, struct\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "name = b'tfo-sni.example.org'\n",
        "entry = struct.pack('!BH', 0, len(name)) + name\n",
        "ext = struct.pack('!HH', 0, len(entry) + 2) + struct.pack('!H', len(entry)) + entry\n",
        "body = b'\\x03\\x03' + b'\\xaa'*32 + b'\\x00\\x00\\x02\\x13\\x01\\x01\\x00' + struct.pack('!H', len(ext)) + ext\n",
        "hs = b'\\x01' + len(body).to_bytes(3, 'big') + body\n",
        "rec = b'\\x16\\x03\\x01' + struct.pack('!H', len(hs)) + hs\n",
        "try:\n",
        "    s.sendmsg([rec], [], 0, ('203.0.113.43', 443))\n",
        "    raise SystemExit(10)\n",
        "except OSError as e:\n",
        "    assert e.errno == errno.ECONNREFUSED, e\n",
        "s.close()\n",
    );
    let out_msg = Command::new(emconr_bin())
        .args([
            "run", "--mode", "seccomp", "--json", "--", "python3", "-c", msg_py,
        ])
        .output()
        .unwrap();
    assert_eq!(out_msg.status.code(), Some(1));
    let r_msg: Receipt = serde_json::from_slice(&out_msg.stdout).unwrap();
    assert!(r_msg.events.iter().any(|e| {
        e.kind == EventKind::Egress
            && e.syscall == "sendmsg"
            && e.sni.as_deref() == Some("tfo-sni.example.org")
            && e.action == EventAction::Denied
    }));
}

#[test]
fn lint_cli_and_mcp_cover_clean_risky_strict_unused_and_invalid() {
    let dir = temp_dir("lint");
    let clean = dir.join("clean.toml");
    let risky = dir.join("risky.toml");
    let invalid = dir.join("invalid.toml");
    let rec_dir = dir.join("receipts");
    fs::create_dir_all(&rec_dir).unwrap();

    fs::write(
        &clean,
        r#"
version = 1
[[allow]]
id = "ok"
cidr = "203.0.113.0/24"
why = "synthetic"
[[scenario]]
name = "s"
run = ["true"]
expect = "silent"
"#,
    )
    .unwrap();
    fs::write(
        &risky,
        r#"
version = 1
[defaults]
strip_ci_env = false
loopback = "allow"
[[allow]]
id = "broad"
cidr = "10.0.0.0/7"
why = "broad"
[[allow]]
id = "docker"
unix_path = "/run/docker.sock"
why = "docker"
[[allow]]
id = "wild"
host = "*.example.org"
why = "wild"
[[allow]]
id = "shadowed"
host = "sub.example.org"
ports = [443]
why = "shadowed"
[[scenario]]
name = "s1"
run = ["true"]
expect = "declared"
"#,
    )
    .unwrap();
    fs::write(
        &invalid,
        "version = 1\n[[allow]]\nid = \"todo\"\nhost = \"x.org\"\nwhy = \"TODO\"\n",
    )
    .unwrap();

    let clean_out = Command::new(emconr_bin())
        .args(["lint", "--strict"])
        .arg(&clean)
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&clean_out.stdout).starts_with("manifest lint: OK"));

    let risky_non_strict = Command::new(emconr_bin())
        .args(["lint", "--json"])
        .arg(&risky)
        .output()
        .unwrap();
    assert_eq!(risky_non_strict.status.code(), Some(0));
    let report: LintReport = serde_json::from_slice(&risky_non_strict.stdout).unwrap();
    assert!(report.warnings >= 4);
    assert_eq!(report.info, 2);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "builtin-delegation-allowed")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "no-workflow-acceptance")
    );

    let risky_strict = Command::new(emconr_bin())
        .args(["lint", "--strict"])
        .arg(&risky)
        .output()
        .unwrap();
    assert_eq!(risky_strict.status.code(), Some(1));

    // Check unused rules against receipt_dir.
    fs::copy(
        "schemas/examples/valid-receipt.json",
        rec_dir.join("s1.json"),
    )
    .unwrap();
    let unused_out = Command::new(emconr_bin())
        .args(["lint", "--strict", "--json", "--receipt-dir"])
        .arg(&rec_dir)
        .arg(&clean)
        .output()
        .unwrap();
    assert_eq!(unused_out.status.code(), Some(1));
    let unused_rep: LintReport = serde_json::from_slice(&unused_out.stdout).unwrap();
    assert!(
        unused_rep
            .findings
            .iter()
            .any(|f| f.code == "unused-allow-rule")
    );

    // Invalid strict manifest exits 3.
    let inv_out = Command::new(emconr_bin())
        .args(["lint"])
        .arg(&invalid)
        .output()
        .unwrap();
    assert_eq!(inv_out.status.code(), Some(3));

    // MCP lint_manifest tool.
    let mut mcp = Command::new(emconr_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let mut stdout = BufReader::new(mcp.stdout.take().unwrap());
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "lint_manifest",
            "arguments": { "path": risky.to_str().unwrap() }
        }
    });
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    drop(stdin);
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let _ = mcp.wait();
    let rpc: Value = serde_json::from_str(&line).unwrap();
    let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["strict_valid"], true);
    assert!(payload["report"]["warnings"].as_u64().unwrap() >= 4);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn record_merge_preserves_comments_and_appends_only_new_rules() {
    let dir = temp_dir("record-merge");
    let manifest_path = dir.join("EGRESS.toml");
    let original = concat!(
        "# Keep this header comment intact\n",
        "version = 1\n\n",
        "[defaults]\n",
        "loopback = \"tree\"\n\n",
        "[[allow]]\n",
        "id = \"existing-example-org\"\n",
        "host = \"existing.example.org\"\n",
        "why = \"human-reviewed existing allowance\"\n\n",
        "[[scenario]]\n",
        "name = \"keep-me\"\n",
        "run = [\"true\"]\n",
        "expect = \"silent\"\n",
    );
    fs::write(&manifest_path, original).unwrap();

    let py = concat!(
        "import socket\n",
        "for host in ('existing.example.org.', 'brand-new.example.net.'):\n",
        "    try: socket.getaddrinfo(host, 443, socket.AF_INET)\n",
        "    except OSError: pass\n",
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
        "try: s.connect(('203.0.113.77', 80))\n",
        "except OSError: pass\n",
        "s.close()\n"
    );

    // First emit delta to stdout without modifying file.
    let stdout_delta = Command::new(emconr_bin())
        .args([
            "record",
            "--mode",
            "seccomp",
            "--merge",
            manifest_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            py,
        ])
        .output()
        .unwrap();
    assert_eq!(stdout_delta.status.code(), Some(0));
    let delta_text = String::from_utf8_lossy(&stdout_delta.stdout);
    assert!(delta_text.contains("brand-new.example.net"));
    assert!(delta_text.contains("203.0.113.77/32"));
    assert!(!delta_text.contains("existing.example.org"));

    // Merging back in-place without --overwrite must fail with exit 3.
    let no_overwrite = Command::new(emconr_bin())
        .args([
            "record",
            "--mode",
            "seccomp",
            "--merge",
            manifest_path.to_str().unwrap(),
            "--output",
            manifest_path.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            py,
        ])
        .output()
        .unwrap();
    assert_eq!(no_overwrite.status.code(), Some(3));

    // In-place merge with --overwrite appends only delta and preserves existing content.
    let in_place = Command::new(emconr_bin())
        .args([
            "record",
            "--mode",
            "seccomp",
            "--merge",
            manifest_path.to_str().unwrap(),
            "--output",
            manifest_path.to_str().unwrap(),
            "--overwrite",
            "--",
            "python3",
            "-c",
            py,
        ])
        .output()
        .unwrap();
    assert_eq!(in_place.status.code(), Some(0));
    let merged = fs::read_to_string(&manifest_path).unwrap();
    assert!(merged.contains("# Keep this header comment intact"));
    assert!(merged.contains("why = \"human-reviewed existing allowance\""));
    assert!(merged.contains("name = \"keep-me\""));
    assert!(merged.contains("brand-new.example.net"));
    assert!(merged.contains("203.0.113.77/32"));
    let parsed = Manifest::parse_toml(&merged).expect("merged EGRESS.toml must parse cleanly");
    assert_eq!(parsed.allow.len(), 3);
    assert_eq!(parsed.scenario.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn check_parallel_jobs_and_fail_fast() {
    let dir = temp_dir("check-jobs");
    let rec_dir = dir.join("receipts");
    let m_par = dir.join("par.toml");
    fs::write(
        &m_par,
        format!(
            r#"
version = 1
[[allow]]
id = "s4-dns"
host = "s4-only.example.org"
why = "used only in fourth scenario"

[[scenario]]
name = "s1"
run = [{exe:?}, "--version"]
expect = "silent"

[[scenario]]
name = "s2"
run = ["python3", "-c", "import time; time.sleep(0.15)"]
expect = "silent"

[[scenario]]
name = "s3"
run = [{exe:?}, "--version"]
expect = "silent"

[[scenario]]
name = "s4"
run = ["python3", "-c", "import socket\ntry: socket.getaddrinfo('s4-only.example.org.', 443, socket.AF_INET)\nexcept OSError: pass"]
expect = "declared"
"#,
            exe = emconr_bin()
        ),
    )
    .unwrap();

    // --jobs 0 rejected with exit 3.
    let bad_jobs = Command::new(emconr_bin())
        .args(["check", "--jobs", "0"])
        .arg(&m_par)
        .output()
        .unwrap();
    assert_eq!(bad_jobs.status.code(), Some(3));

    // --jobs 3 preserves exact manifest order cleanly and writes all receipts.
    let par_out = Command::new(emconr_bin())
        .args([
            "check",
            "--jobs",
            "3",
            "--json",
            "--strict-unused",
            "--receipt-dir",
        ])
        .arg(&rec_dir)
        .arg(&m_par)
        .output()
        .unwrap();
    assert_eq!(
        par_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&par_out.stderr)
    );
    let arr: Vec<Receipt> = serde_json::from_slice(&par_out.stdout).unwrap();
    let names: Vec<_> = arr
        .iter()
        .filter_map(|r| r.run.scenario.as_deref())
        .collect();
    assert_eq!(names, vec!["s1", "s2", "s3", "s4"]);
    for n in ["s1", "s2", "s3", "s4"] {
        assert!(rec_dir.join(format!("{n}.json")).exists());
    }

    // --fail-fast stops after s1 fails and skips unused-rule check on partial run.
    let m_ff = dir.join("ff.toml");
    fs::write(
        &m_ff,
        r#"
version = 1
[[allow]]
id = "later-rule"
host = "later.example.org"
why = "only in second scenario"

[[scenario]]
name = "first-fail"
run = ["python3", "-c", "import socket\ntry: socket.getaddrinfo('fail.example.net.', 443, socket.AF_INET)\nexcept OSError: pass"]
expect = "silent"

[[scenario]]
name = "second-skip"
run = ["python3", "-c", "import socket\ntry: socket.getaddrinfo('later.example.org.', 443, socket.AF_INET)\nexcept OSError: pass"]
expect = "declared"
"#,
    )
    .unwrap();
    let ff_out = Command::new(emconr_bin())
        .args([
            "check",
            "--jobs",
            "1",
            "--fail-fast",
            "--strict-unused",
            "--json",
        ])
        .arg(&m_ff)
        .output()
        .unwrap();
    assert_eq!(ff_out.status.code(), Some(1));
    let ff_arr: Vec<Receipt> = serde_json::from_slice(&ff_out.stdout).unwrap();
    assert_eq!(ff_arr.len(), 1);
    assert_eq!(ff_arr[0].run.scenario.as_deref(), Some("first-fail"));
    assert!(
        !String::from_utf8_lossy(&ff_out.stderr).contains("unused"),
        "fail-fast partial run must not report unused rules"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_directory_mode_and_mcp_cover_added_vanished_and_scenarios() {
    let dir = temp_dir("dir-diff");
    let old_dir = dir.join("old");
    let new_dir = dir.join("new");
    fs::create_dir_all(&old_dir).unwrap();
    fs::create_dir_all(&new_dir).unwrap();

    // Generate real silent and noisy receipts using emconr run.
    let write_rec = |out: PathBuf, py: &str| {
        let res = Command::new(emconr_bin())
            .args([
                "run",
                "--mode",
                "seccomp",
                "--receipt",
                out.to_str().unwrap(),
                "--",
                "python3",
                "-c",
                py,
            ])
            .output()
            .unwrap();
        assert!(matches!(res.status.code(), Some(0 | 1)));
    };

    write_rec(old_dir.join("unchanged.json"), "pass");
    write_rec(new_dir.join("unchanged.json"), "pass");
    write_rec(
        old_dir.join("pruned.json"),
        "import socket\ntry: socket.getaddrinfo('old.example.org.', 443, socket.AF_INET)\nexcept OSError: pass",
    );
    write_rec(new_dir.join("pruned.json"), "pass");
    write_rec(old_dir.join("removed.json"), "pass");
    write_rec(new_dir.join("added_ok.json"), "pass");

    let clean_md = Command::new(emconr_bin())
        .args(["diff", "--markdown"])
        .arg(&old_dir)
        .arg(&new_dir)
        .output()
        .unwrap();
    assert_eq!(clean_md.status.code(), Some(0));
    let md_txt = String::from_utf8_lossy(&clean_md.stdout);
    assert!(md_txt.contains("directory receipt diff"));
    assert!(md_txt.contains("`added_ok`"));
    assert!(md_txt.contains("`removed`"));
    assert!(md_txt.contains("dns:old.example.org"));

    // Mixed directory and file exits 3.
    let mixed = Command::new(emconr_bin())
        .arg("diff")
        .arg(&old_dir)
        .arg(new_dir.join("unchanged.json"))
        .output()
        .unwrap();
    assert_eq!(mixed.status.code(), Some(3));

    // Adding an undeclared failing scenario causes directory diff exit 1 and JSON parses cleanly.
    write_rec(
        new_dir.join("added_bad.json"),
        "import socket\ntry: socket.getaddrinfo('bad.example.net.', 443, socket.AF_INET)\nexcept OSError: pass",
    );
    let bad_json = Command::new(emconr_bin())
        .args(["diff", "--json"])
        .arg(&old_dir)
        .arg(&new_dir)
        .output()
        .unwrap();
    assert_eq!(bad_json.status.code(), Some(1));
    let parsed: DirectoryDiff = serde_json::from_slice(&bad_json.stdout).unwrap();
    assert!(parsed.added_scenarios.contains(&"added_bad".to_string()));

    // MCP diff_receipts on directories.
    let mut mcp = Command::new(emconr_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let mut stdout = BufReader::new(mcp.stdout.take().unwrap());
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "diff_receipts",
            "arguments": {
                "old_path": old_dir.to_str().unwrap(),
                "new_path": new_dir.to_str().unwrap()
            }
        }
    });
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    drop(stdin);
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let _ = mcp.wait();
    let rpc: Value = serde_json::from_str(&line).unwrap();
    let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_diff: DirectoryDiff = serde_json::from_str(text).unwrap();
    assert_eq!(mcp_diff.exit_code(), 1);

    let _ = fs::remove_dir_all(&dir);
}
