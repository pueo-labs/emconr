//! Integration and unit tests separating egress observation from workflow
//! acceptance, path witnesses, and server coverage (#1).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use emconr::model::{
    Expect, Manifest, PathExercised, ProcessCoverage, Receipt, RunMode, Verdict, WorkflowExpect,
    WorkflowObservations, WorkflowStatus, combined_exit_code, evaluate_workflow,
};
use emconr::report::{format_explain_event, format_receipt_text};
use emconr::runner::execute_and_build_receipt;
use emconr::supervise::{DnsMode, RunConfig};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("emconr-wf-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

fn write_manifest(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("EGRESS.toml");
    fs::write(&path, body).expect("write EGRESS.toml");
    path
}

fn run_check_json(manifest_path: &Path) -> (i32, Vec<Receipt>, String) {
    let output = Command::new(emconr_bin())
        .args(["check", "--json"])
        .arg(manifest_path)
        .output()
        .expect("run emconr check");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let receipts: Vec<Receipt> =
        serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("invalid JSON from emconr check (exit {code}): {e}\nstdout:\n{stdout}\nstderr:\n{stderr}")
        });
    (code, receipts, stderr)
}

#[test]
fn ledgerbol_style_reconciliation_good_missing_mutated_fallback_absent() {
    let dir = make_temp_dir("ledgerbol");
    let snapshot = dir.join("snapshot.json");
    let witness = dir.join("reconcile-receipt.json");
    let script = dir.join("reconcile.py");
    fs::write(&snapshot, "{\"balance\": 100, \"currency\": \"USD\"}\n").unwrap();
    fs::write(
        &script,
        concat!(
            "import json, sys\n",
            "mode = sys.argv[1]\n",
            "snap = sys.argv[2]\n",
            "out = sys.argv[3]\n",
            "if mode == 'good':\n",
            "    with open(snap, 'r') as f: _ = f.read()\n",
            "    with open(out, 'w') as f: json.dump({'ok': True}, f)\n",
            "    print('PATH=intended reconcile_ok=true')\n",
            "elif mode == 'mutate':\n",
            "    with open(snap, 'w') as f: f.write('{\"balance\": 999}\\n')\n",
            "    with open(out, 'w') as f: json.dump({'ok': True}, f)\n",
            "    print('PATH=intended reconcile_ok=true')\n",
            "elif mode == 'fallback':\n",
            "    with open(out, 'w') as f: json.dump({'ok': False}, f)\n",
            "    print('PATH=fallback used_cached_stub=true')\n",
            "elif mode == 'absent':\n",
            "    print('exited cleanly without running workflow')\n",
            "elif mode == 'refusal':\n",
            "    print('REFUSAL=expected_deny')\n",
            "    raise SystemExit(2)\n",
        ),
    )
    .unwrap();

    // 1. Good case: valid witness stdout + witness file + unchanged snapshot.
    let manifest_good = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[defaults]
duration = "10s"
mode = "seccomp"

[[scenario]]
name = "reconcile-good"
run = ["python3", "{script}", "good", "{snap}", "{out}"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_file = "{out}"
witness_stdout = "PATH=intended"
fallback_stdout = "PATH=fallback"
unchanged_files = ["{snap}"]
"#,
            script = script.display(),
            snap = snapshot.display(),
            out = witness.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_good);
    assert_eq!(code, 0);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.workflow.status, WorkflowStatus::Passed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Intended);
    assert_eq!(r.workflow.unchanged_verified, Some(true));
    assert!(
        r.workflow
            .witness
            .as_deref()
            .is_some_and(|w| w.contains("file_present:") && w.contains("stdout_witness_matched"))
    );

    // 2. Missing synthetic snapshot: network stays silent, workflow fails (exit 1).
    let missing_snap = dir.join("does-not-exist-snapshot.json");
    let witness2 = dir.join("reconcile-missing.json");
    let manifest_missing = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "reconcile-missing-snap"
run = ["python3", "{script}", "absent", "{snap}", "{out}"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
unchanged_files = ["{snap}"]
"#,
            script = script.display(),
            snap = missing_snap.display(),
            out = witness2.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_missing);
    assert_eq!(code, 1);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.workflow.status, WorkflowStatus::Failed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Absent);
    assert_eq!(r.workflow.unchanged_verified, Some(false));

    // 3. Mutated synthetic snapshot: network stays silent, workflow fails (exit 1).
    let manifest_mutate = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "reconcile-mutate"
run = ["python3", "{script}", "mutate", "{snap}", "{out}"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_file = "{out}"
witness_stdout = "PATH=intended"
unchanged_files = ["{snap}"]
"#,
            script = script.display(),
            snap = snapshot.display(),
            out = witness.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_mutate);
    assert_eq!(code, 1);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.workflow.status, WorkflowStatus::Failed);
    assert_eq!(r.workflow.unchanged_verified, Some(false));

    // Restore snapshot for remaining checks.
    fs::write(&snapshot, "{\"balance\": 100, \"currency\": \"USD\"}\n").unwrap();

    // 4. Fallback path exercised instead of intended path.
    let manifest_fallback = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "reconcile-fallback"
run = ["python3", "{script}", "fallback", "{snap}", "{out}"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_stdout = "PATH=intended"
fallback_stdout = "PATH=fallback"
"#,
            script = script.display(),
            snap = snapshot.display(),
            out = witness.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_fallback);
    assert_eq!(code, 1);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.workflow.status, WorkflowStatus::Failed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Fallback);

    // 5. Absent witness even though exit code was 0.
    let manifest_absent = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "reconcile-absent"
run = ["python3", "{script}", "absent", "{snap}", "{out}"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_stdout = "PATH=intended"
"#,
            script = script.display(),
            snap = snapshot.display(),
            out = witness.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_absent);
    assert_eq!(code, 1);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.workflow.status, WorkflowStatus::Failed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Absent);

    // 6. Expected nonzero exit (refusal test).
    let manifest_refusal = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "reconcile-refusal"
run = ["python3", "{script}", "refusal", "{snap}", "{out}"]
expect = "silent"

[scenario.workflow]
expect_exit = [2]
witness_stdout = "REFUSAL=expected_deny"
"#,
            script = script.display(),
            snap = snapshot.display(),
            out = witness.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_refusal);
    assert_eq!(code, 0);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.run.subject_exit, Some(2));
    assert_eq!(r.workflow.status, WorkflowStatus::Passed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Intended);

    // 7. Observation-only scenario remains valid and labeled not_asserted.
    let manifest_obs = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "obs-only"
run = ["python3", "{script}", "absent", "{snap}", "{out}"]
expect = "silent"
"#,
            script = script.display(),
            snap = snapshot.display(),
            out = witness.display()
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_obs);
    assert_eq!(code, 0);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.workflow.status, WorkflowStatus::NotAsserted);
    assert_eq!(r.workflow.path_exercised, PathExercised::NotAsserted);
    assert!(r.limits.iter().any(|l| l.contains("observation-only")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missed_canary_remains_inconclusive_even_when_workflow_passes() {
    let wf = WorkflowExpect {
        expect_exit: Some(vec![0]),
        witness_stdout: Some("OK".to_string()),
        ..WorkflowExpect::default()
    };
    let obs = WorkflowObservations {
        subject_exit: Some(0),
        timed_out: false,
        stdout_witness_matched: true,
        stdout_fallback_matched: false,
        witness_file_sha256: None,
        unchanged_results: Vec::new(),
        process_coverage: ProcessCoverage::FullTree,
        tree_loopback_listeners: 0,
        coverage_healthy: false,
    };
    let res = evaluate_workflow(Some(&wf), &obs);
    assert_eq!(res.status, WorkflowStatus::Passed);
    assert_eq!(combined_exit_code(Verdict::Inconclusive, &res), 2);
}

#[test]
fn server_coverage_rejects_outside_tree_stub_and_passes_owned_stub() {
    let dir = make_temp_dir("srv-cov");

    // Pre-existing harmless loopback stub outside the observed subject tree.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind outside stub");
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            let _ = conn.write_all(b"stub-reply");
        }
    });

    let client_code = format!(
        concat!(
            "import socket\n",
            "s = socket.socket()\n",
            "s.connect(('127.0.0.1', {port}))\n",
            "s.sendall(b'ping')\n",
            "reply = s.recv(32)\n",
            "s.close()\n",
            "assert reply == b'stub-reply', reply\n",
            "print('STUB_OK')\n"
        ),
        port = port
    );
    let manifest_outside = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[defaults]
loopback = "tree"
duration = "10s"

[[allow]]
id = "outside-stub"
loopback_port = {port}
proto = "tcp"
why = "harmless pre-existing synthetic stub for server coverage negative test"

[[scenario]]
name = "outside-stub-check"
run = ["python3", "-c", {code:?}]
expect = "declared"

[scenario.workflow]
expect_exit = [0]
witness_stdout = "STUB_OK"
require_server_coverage = true
"#,
            port = port,
            code = client_code
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_outside);
    let _ = handle.join();
    assert_eq!(code, 1);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::MatchesDeclared);
    assert_eq!(r.process_coverage, ProcessCoverage::ClientOnly);
    assert!(r.workflow.server_coverage_required);
    assert_eq!(r.workflow.server_coverage_met, Some(false));
    assert_eq!(r.workflow.status, WorkflowStatus::Failed);
    assert!(
        r.workflow
            .reason
            .as_deref()
            .is_some_and(|s| s.contains("client_only"))
    );

    // Affirmative fixture: owned stub started inside the observed subject tree.
    let owned_code = concat!(
        "import socket, threading\n",
        "srv = socket.socket()\n",
        "srv.bind(('127.0.0.1', 0))\n",
        "srv.listen(1)\n",
        "port = srv.getsockname()[1]\n",
        "def serve():\n",
        "    conn, _ = srv.accept()\n",
        "    _ = conn.recv(32)\n",
        "    conn.sendall(b'owned-reply')\n",
        "    conn.close()\n",
        "    srv.close()\n",
        "t = threading.Thread(target=serve)\n",
        "t.start()\n",
        "c = socket.socket()\n",
        "c.connect(('127.0.0.1', port))\n",
        "c.sendall(b'ping')\n",
        "reply = c.recv(32)\n",
        "c.close()\n",
        "t.join(timeout=2)\n",
        "assert reply == b'owned-reply', reply\n",
        "print('OWNED_STUB_OK')\n"
    );
    let manifest_owned = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[defaults]
loopback = "tree"
duration = "10s"

[[scenario]]
name = "owned-stub-check"
run = ["python3", "-c", {code:?}]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_stdout = "OWNED_STUB_OK"
require_server_coverage = true
"#,
            code = owned_code
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest_owned);
    assert_eq!(code, 0);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.process_coverage, ProcessCoverage::FullTree);
    assert!(r.workflow.server_coverage_required);
    assert_eq!(r.workflow.server_coverage_met, Some(true));
    assert_eq!(r.workflow.status, WorkflowStatus::Passed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Intended);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn workflow_stdout_capture_does_not_leak_payload_to_receipt() {
    let dir = make_temp_dir("privacy");
    let sentinel = "SUPER_SECRET_WORKFLOW_STDOUT_SENTINEL_7391";
    let manifest = write_manifest(
        &dir,
        &format!(
            r#"
version = 1
[[scenario]]
name = "privacy-check"
run = ["python3", "-c", "print('WITNESS_MARK {sentinel}')"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_stdout = "WITNESS_MARK"
"#
        ),
    );
    let (code, receipts, _) = run_check_json(&manifest);
    assert_eq!(code, 0);
    let json = serde_json::to_string(&receipts[0]).unwrap();
    assert!(!json.contains(sentinel));
    assert!(!json.contains("WITNESS_MARK"));

    // Reject empty workflow predicate table at validation time.
    let err = Manifest::parse_toml(
        r#"
version = 1
[[scenario]]
name = "empty-wf"
run = ["true"]
expect = "silent"
[scenario.workflow]
"#,
    );
    assert!(err.is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zero_listener_server_coverage_fails_even_when_quiet_and_explain_reports_incomplete_coverage() {
    let dir = make_temp_dir("srv-zero");
    let manifest_path = write_manifest(
        &dir,
        r#"
version = 1
[defaults]
loopback = "tree"
duration = "10s"

[[scenario]]
name = "quiet-no-server"
run = ["python3", "-c", "print('NO_SERVER_OK')"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
witness_stdout = "NO_SERVER_OK"
require_server_coverage = true
"#,
    );
    let (code, receipts, _) = run_check_json(&manifest_path);
    assert_eq!(code, 1);
    let r = &receipts[0];
    assert_eq!(r.verdict, Verdict::Silent);
    assert_eq!(r.process_coverage, ProcessCoverage::FullTree);
    assert!(r.workflow.server_coverage_required);
    assert_eq!(r.workflow.server_coverage_met, Some(false));
    assert_eq!(r.workflow.status, WorkflowStatus::Failed);
    assert_eq!(r.workflow.path_exercised, PathExercised::Absent);
    assert!(
        r.workflow
            .reason
            .as_deref()
            .is_some_and(|s| s.contains("no listener was started inside the observed subject tree")),
        "unexpected reason: {:?}",
        r.workflow.reason
    );

    // Faulted supervisor produces Inconclusive with explicit incomplete coverage limits + text.
    let mut cfg = RunConfig {
        argv: vec![
            "python3".to_string(),
            "-c".to_string(),
            "import socket; s=socket.socket(); \ntry: s.connect(('203.0.113.5', 80))\nexcept OSError: pass\ns.close()".to_string(),
        ],
        env_overrides: BTreeMap::new(),
        keep_ci_env: false,
        duration: Duration::from_secs(10),
        mode: RunMode::Seccomp,
        dns_mode: DnsMode::AnswerInSupervisor,
        manifest: Manifest::empty(RunMode::Seccomp, "10s".to_string()),
        run_canary: true,
        inject_handler_panic: false,
        inject_unknown_fd_fault: true,
        capture_stdout: false,
        forward_stdout: true,
        summary_interval: None,
    };
    let inc_receipt =
        execute_and_build_receipt(&cfg, None, None, None, Expect::Silent, None, false, "10s")
            .expect("faulted receipt builds cleanly");
    assert_eq!(inc_receipt.verdict, Verdict::Inconclusive);
    assert!(
        inc_receipt
            .limits
            .iter()
            .any(|l| l.contains("coverage incomplete (supervisor=faulted)")),
        "limits={:?}",
        inc_receipt.limits
    );

    let text = format_receipt_text(&inc_receipt, false);
    assert!(text.contains("INCONCLUSIVE"), "text={text}");
    assert!(
        text.contains("coverage: incomplete (supervisor=faulted)"),
        "text={text}"
    );
    assert!(!text.contains("coverage: active"), "text={text}");

    let explain = format_explain_event(&inc_receipt, None).expect("explain renders");
    assert!(explain.contains("INCONCLUSIVE"), "explain={explain}");
    assert!(
        explain.contains("coverage: incomplete (supervisor=faulted)"),
        "explain={explain}"
    );
    assert!(
        explain.contains("coverage incomplete (supervisor=faulted)"),
        "explain={explain}"
    );

    // Missed canary receipt also renders incomplete coverage rather than active.
    cfg.inject_unknown_fd_fault = false;
    let mut canary_missed =
        execute_and_build_receipt(&cfg, None, None, None, Expect::Silent, None, false, "10s")
            .expect("receipt builds");
    canary_missed.coverage.canary = "missed".to_string();
    let canary_txt = format_receipt_text(&canary_missed, false);
    assert!(
        canary_txt.contains("coverage: incomplete (canary=missed)"),
        "canary_txt={canary_txt}"
    );
    assert!(!canary_txt.contains("coverage: active"), "{canary_txt}");

    let _ = fs::remove_dir_all(&dir);
}
