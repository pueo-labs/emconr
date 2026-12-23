//! Integration tests for `emconr record` and `emconr diff` (#5).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use emconr::model::{Manifest, Receipt};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("emconr-rec-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

fn write_receipt(path: &Path, body: &str) {
    fs::write(path, body).expect("write receipt");
}

#[test]
fn record_silent_command_emits_manifest_that_passes_check() {
    let dir = make_temp_dir("silent");
    let manifest = dir.join("EGRESS.toml");

    let out = Command::new(emconr_bin())
        .args([
            "record",
            "--mode",
            "seccomp",
            "--duration",
            "10s",
            "--output",
        ])
        .arg(&manifest)
        .args(["--", "python3", "-c", "pass"])
        .output()
        .expect("run emconr record");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = fs::read_to_string(&manifest).expect("read manifest");
    let parsed = Manifest::parse_toml(&text).expect("valid manifest");
    assert!(parsed.allow.is_empty());
    assert_eq!(parsed.scenario.len(), 1);
    assert!(text.contains("expect = \"silent\""));

    // Refuses overwrite without --overwrite.
    let overwrite_err = Command::new(emconr_bin())
        .args(["record", "--mode", "seccomp", "--output"])
        .arg(&manifest)
        .args(["--", "python3", "-c", "pass"])
        .output()
        .expect("run duplicate record");
    assert_eq!(overwrite_err.status.code(), Some(3));

    // Generated silent manifest passes check immediately.
    let check_out = Command::new(emconr_bin())
        .args(["check"])
        .arg(&manifest)
        .output()
        .expect("run emconr check");
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn record_noisy_command_blocks_check_until_todo_is_replaced() {
    let dir = make_temp_dir("noisy");
    let manifest = dir.join("EGRESS.toml");

    let py = concat!(
        "import socket\n",
        "try: socket.getaddrinfo('updates.example.org', 443, socket.AF_INET)\n",
        "except OSError: pass\n",
    );
    let out = Command::new(emconr_bin())
        .args([
            "record",
            "--mode",
            "seccomp",
            "--duration",
            "10s",
            "--name",
            "noisy-app",
            "--output",
        ])
        .arg(&manifest)
        .args(["--", "python3", "-c", py])
        .output()
        .expect("run emconr record");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = fs::read_to_string(&manifest).expect("read manifest");
    assert!(text.contains("updates.example.org"), "manifest:\n{text}");
    assert!(text.contains("why = \"TODO\""), "manifest:\n{text}");

    // emconr check MUST exit 3 while TODO remains.
    let blocked = Command::new(emconr_bin())
        .args(["check"])
        .arg(&manifest)
        .output()
        .expect("run emconr check on TODO manifest");
    assert_eq!(blocked.status.code(), Some(3));

    // Replacing TODO makes check pass with matches_declared (exit 0).
    let reviewed = text.replace(
        "why = \"TODO\"",
        "why = \"synthetic update lookup for record integration test\"",
    );
    fs::write(&manifest, reviewed).expect("write reviewed manifest");
    let passed = Command::new(emconr_bin())
        .args(["check"])
        .arg(&manifest)
        .output()
        .expect("run emconr check on reviewed manifest");
    assert_eq!(
        passed.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&passed.stdout),
        String::from_utf8_lossy(&passed.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_handles_unchanged_added_vanished_markdown_json_and_intoto() {
    let dir = make_temp_dir("diff");
    let old_path = dir.join("old.json");
    let same_path = dir.join("same.json");
    let added_path = dir.join("added.json");
    let vanished_path = dir.join("vanished.json");
    let intoto_path = dir.join("added-intoto.json");

    let base_receipt = r#"{
      "schema": "emconr.receipt/v1",
      "tool": { "name": "emconr", "version": "0.1.0" },
      "run": {
        "scenario": "s",
        "started_at": "2026-12-23T00:00:00Z",
        "duration_ms": 5,
        "mode": ["seccomp"],
        "kernel": "7.3.10",
        "arch": "x86_64",
        "subject_exit": 0,
        "timed_out": false
      },
      "subject": {
        "name": "app",
        "path": "./app",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "argv": "redacted"
      },
      "environment": { "names_set": [], "names_removed": [] },
      "coverage": {
        "seccomp": "active",
        "io_uring": "blocked",
        "sink": "not_requested",
        "canary": "observed",
        "supervisor": "healthy"
      },
      "process_coverage": "full_tree",
      "events": [
        {
          "seq": 1, "t_ms": 1, "pid": 1, "comm": "app", "syscall": "sendto",
          "kind": "dns_query", "family": "inet", "proto": "udp",
          "dst": { "ip": "127.0.0.53", "port": 53 },
          "dns_name": "a.example.org", "qtype": 1, "action": "faked", "declared": "r1"
        }
      ],
      "summary": { "attempts": 1, "undeclared": [], "declared_used": ["r1"] },
      "verdict": "matches_declared",
      "limits": []
    }"#;
    let added_receipt = base_receipt
        .replace(
            "\"declared\": \"r1\"\n        }",
            "\"declared\": \"r1\" },\n        { \"seq\": 2, \"t_ms\": 2, \"pid\": 1, \"comm\": \"app\", \"syscall\": \"sendto\", \"kind\": \"dns_query\", \"family\": \"inet\", \"proto\": \"udp\", \"dst\": { \"ip\": \"127.0.0.53\", \"port\": 53 }, \"dns_name\": \"new.example.com\", \"qtype\": 1, \"action\": \"faked\", \"declared\": null }",
        )
        .replace("\"verdict\": \"matches_declared\"", "\"verdict\": \"undeclared_egress\"");
    let vanished_receipt = r#"{
      "schema": "emconr.receipt/v1",
      "tool": { "name": "emconr", "version": "0.1.0" },
      "run": {
        "scenario": "s",
        "started_at": "2026-12-23T00:00:00Z",
        "duration_ms": 5,
        "mode": ["seccomp"],
        "kernel": "7.3.10",
        "arch": "x86_64",
        "subject_exit": 0,
        "timed_out": false
      },
      "subject": {
        "name": "app",
        "path": "./app",
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "argv": "redacted"
      },
      "environment": { "names_set": [], "names_removed": [] },
      "coverage": {
        "seccomp": "active",
        "io_uring": "blocked",
        "sink": "not_requested",
        "canary": "observed",
        "supervisor": "healthy"
      },
      "process_coverage": "full_tree",
      "events": [],
      "summary": { "attempts": 0, "undeclared": [], "declared_used": [] },
      "verdict": "silent",
      "limits": []
    }"#;

    write_receipt(&old_path, base_receipt);
    write_receipt(&same_path, base_receipt);
    write_receipt(&added_path, &added_receipt);
    write_receipt(&vanished_path, vanished_receipt);
    let parsed_added: Receipt = serde_json::from_str(&added_receipt).unwrap();
    fs::write(
        &intoto_path,
        serde_json::to_string_pretty(&parsed_added.wrap_intoto()).unwrap(),
    )
    .unwrap();

    // Unchanged -> exit 0.
    let same = Command::new(emconr_bin())
        .args(["diff"])
        .arg(&old_path)
        .arg(&same_path)
        .output()
        .unwrap();
    assert_eq!(same.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&same.stdout).contains("unchanged"));

    // Vanished -> exit 0 and lists pruning candidate.
    let van = Command::new(emconr_bin())
        .args(["diff"])
        .arg(&old_path)
        .arg(&vanished_path)
        .output()
        .unwrap();
    assert_eq!(van.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&van.stdout).contains("dns:a.example.org"));

    // Added (via in-toto wrapper) JSON -> exit 1.
    let add_json = Command::new(emconr_bin())
        .args(["diff", "--json"])
        .arg(&old_path)
        .arg(&intoto_path)
        .output()
        .unwrap();
    assert_eq!(add_json.status.code(), Some(1));
    let val: serde_json::Value = serde_json::from_slice(&add_json.stdout).unwrap();
    assert_eq!(val["added"][0], "dns:new.example.com");

    // Markdown table output.
    let add_md = Command::new(emconr_bin())
        .args(["diff", "--markdown"])
        .arg(&old_path)
        .arg(&added_path)
        .output()
        .unwrap();
    assert_eq!(add_md.status.code(), Some(1));
    let md = String::from_utf8_lossy(&add_md.stdout);
    assert!(md.contains("### emconr receipt diff"));
    assert!(md.contains("`dns:new.example.com`"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn record_sink_mode_captures_host_port_and_outside_loopback_end_to_end() {
    use std::net::TcpListener;

    let dir = make_temp_dir("sink-e2e");
    let manifest = dir.join("EGRESS.toml");
    let outside = TcpListener::bind("127.0.0.1:0").expect("bind outside listener");
    let port = outside.local_addr().unwrap().port();

    let py = format!(
        concat!(
            "import socket\n",
            "try:\n",
            "    infos = socket.getaddrinfo('sink-test.example.org.', 80, socket.AF_INET, socket.SOCK_STREAM)\n",
            "    if infos:\n",
            "        ip = infos[0][4][0]\n",
            "        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "        s.settimeout(1.0)\n",
            "        try:\n",
            "            s.connect((ip, 80))\n",
            "            s.sendall(b'GET / HTTP/1.1\\r\\nHost: sink-test.example.org\\r\\n\\r\\n')\n",
            "        except OSError:\n",
            "            pass\n",
            "        finally:\n",
            "            s.close()\n",
            "except OSError:\n",
            "    pass\n",
            "lo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "try: lo.connect(('127.0.0.1', {port}))\n",
            "except OSError: pass\n",
            "finally: lo.close()\n"
        ),
        port = port
    );

    let out = Command::new(emconr_bin())
        .args([
            "record",
            "--mode",
            "sink",
            "--duration",
            "10s",
            "--name",
            "sink-app",
            "--output",
        ])
        .arg(&manifest)
        .args(["--", "python3", "-c", &py])
        .output()
        .expect("run emconr record --mode sink");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = fs::read_to_string(&manifest).expect("read generated manifest");
    assert!(
        text.contains("host = \"sink-test.example.org\""),
        "missing host in manifest:\n{text}"
    );
    assert!(
        text.contains("ports = [80]"),
        "missing port 80 in manifest:\n{text}"
    );
    assert!(
        text.contains("proto = \"tcp\""),
        "missing tcp proto in manifest:\n{text}"
    );
    assert!(
        text.contains(&format!("loopback_port = {port}")),
        "missing loopback_port {port} in manifest:\n{text}"
    );
    assert!(text.contains("why = \"TODO\""));

    let blocked = Command::new(emconr_bin())
        .args(["check"])
        .arg(&manifest)
        .output()
        .expect("check TODO manifest");
    assert_eq!(blocked.status.code(), Some(3));

    let reviewed = text.replace(
        "why = \"TODO\"",
        "why = \"synthetic sink-mode end-to-end record fixture\"",
    );
    fs::write(&manifest, reviewed).expect("write reviewed manifest");
    let passed = Command::new(emconr_bin())
        .args(["check"])
        .arg(&manifest)
        .output()
        .expect("check reviewed manifest");
    assert_eq!(
        passed.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&passed.stdout),
        String::from_utf8_lossy(&passed.stderr)
    );

    drop(outside);
    let _ = fs::remove_dir_all(&dir);
}
