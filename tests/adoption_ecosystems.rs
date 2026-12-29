//! Offline multi-ecosystem adoption integration tests covering Python
//! (`unittest` + `PYTEST_CURRENT_TEST`), Rust (`rustc --test`), and Go
//! (`go test` when installed) end-to-end flows: record, TODO gate, lint, check,
//! and directory diff regression detection (#5).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use emconr::model::{Manifest, Receipt, Verdict};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("emconr-adopt-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

fn run_emconr(cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(emconr_bin());
    cmd.current_dir(cwd).args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("execute emconr")
}

#[test]
fn python_unittest_record_review_lint_check_and_diff_regression() {
    let dir = make_temp_dir("py");
    let test_file = dir.join("test_app.py");
    fs::write(
        &test_file,
        concat!(
            "import unittest\n",
            "class AppTest(unittest.TestCase):\n",
            "    def test_pure(self):\n",
            "        self.assertEqual(2 + 2, 4)\n",
        ),
    )
    .unwrap();

    // 1. Record silent baseline test suite and verify limits note test-suite scope.
    let manifest_silent = dir.join("EGRESS.silent.toml");
    let rec_silent = run_emconr(
        &dir,
        &[
            "record",
            "--output",
            manifest_silent.to_str().unwrap(),
            "--",
            "python3",
            "-m",
            "unittest",
        ],
        &[],
    );
    assert_eq!(
        rec_silent.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&rec_silent.stderr)
    );
    let base_dir = dir.join("receipts-base");
    let chk_silent = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            base_dir.to_str().unwrap(),
            manifest_silent.to_str().unwrap(),
        ],
        &[("PYTEST_CURRENT_TEST", "test_app.py::test_pure")],
    );
    assert_eq!(chk_silent.status.code(), Some(0));
    let receipt: Receipt = serde_json::from_str(
        &fs::read_to_string(base_dir.join("recorded.json")).expect("read recorded receipt"),
    )
    .unwrap();
    assert_eq!(receipt.verdict, Verdict::Silent);
    assert!(
        receipt
            .limits
            .iter()
            .any(|l| l.contains("test-suite run covers test paths")),
        "limits={:?}",
        receipt.limits
    );

    // 2. Inject a positive-control destination, record TODO manifest, verify exit 3 gate, review, lint, check.
    fs::write(
        &test_file,
        concat!(
            "import errno, socket, unittest\n",
            "class AppTest(unittest.TestCase):\n",
            "    def test_pos_control(self):\n",
            "        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "        try:\n",
            "            s.connect(('198.51.100.7', 443))\n",
            "        except OSError as e:\n",
            "            self.assertEqual(e.errno, errno.ECONNREFUSED)\n",
            "        finally:\n",
            "            s.close()\n",
        ),
    )
    .unwrap();
    let manifest_pos = dir.join("EGRESS.pos.toml");
    let rec_pos = run_emconr(
        &dir,
        &[
            "record",
            "--output",
            manifest_pos.to_str().unwrap(),
            "--",
            "python3",
            "-m",
            "unittest",
        ],
        &[],
    );
    assert_eq!(rec_pos.status.code(), Some(0));

    let todo_chk = run_emconr(&dir, &["check", manifest_pos.to_str().unwrap()], &[]);
    assert_eq!(todo_chk.status.code(), Some(3), "TODO manifest must exit 3");

    let reviewed = fs::read_to_string(&manifest_pos).unwrap().replace(
        "why = \"TODO\"",
        "why = \"isolation positive control; must be refused\"",
    );
    fs::write(&manifest_pos, &reviewed).unwrap();
    assert!(Manifest::parse_toml(&reviewed).is_ok());

    let lint_ok = run_emconr(
        &dir,
        &["lint", "--strict", manifest_pos.to_str().unwrap()],
        &[],
    );
    assert_eq!(
        lint_ok.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&lint_ok.stdout),
        String::from_utf8_lossy(&lint_ok.stderr)
    );

    let chk_pos = run_emconr(&dir, &["check", manifest_pos.to_str().unwrap()], &[]);
    assert_eq!(chk_pos.status.code(), Some(0));

    // 3. Inject an undeclared telemetry lookup and verify directory diff catches it.
    fs::write(
        &test_file,
        concat!(
            "import socket, unittest\n",
            "class AppTest(unittest.TestCase):\n",
            "    def test_telemetry_leak(self):\n",
            "        try:\n",
            "            socket.getaddrinfo('telemetry.example.com', 443, socket.AF_INET)\n",
            "        except OSError:\n",
            "            pass\n",
        ),
    )
    .unwrap();
    let next_dir = dir.join("receipts-next");
    let chk_reg = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            next_dir.to_str().unwrap(),
            manifest_silent.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(chk_reg.status.code(), Some(1));

    let diff_out = run_emconr(
        &dir,
        &[
            "diff",
            base_dir.to_str().unwrap(),
            next_dir.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
    assert!(
        diff_txt.contains("dns:telemetry.example.com"),
        "diff_txt={diff_txt}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rust_test_binary_record_lint_check_and_diff_regression() {
    let dir = make_temp_dir("rust");
    let src = dir.join("suite.rs");
    let bin = dir.join("suite");
    fs::write(
        &src,
        "#[test]\nfn clean_math() {\n    assert_eq!(2 + 2, 4);\n}\n",
    )
    .unwrap();
    let c1 = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("compile clean rust test binary");
    assert!(
        c1.status.success(),
        "rustc stderr={}",
        String::from_utf8_lossy(&c1.stderr)
    );

    let manifest = dir.join("EGRESS.toml");
    let rec = run_emconr(
        &dir,
        &[
            "record",
            "--output",
            manifest.to_str().unwrap(),
            "--",
            bin.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(rec.status.code(), Some(0));

    let lint = run_emconr(&dir, &["lint", "--strict", manifest.to_str().unwrap()], &[]);
    assert_eq!(lint.status.code(), Some(0));

    let base_dir = dir.join("receipts-base");
    let chk_base = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            base_dir.to_str().unwrap(),
            manifest.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(chk_base.status.code(), Some(0));

    // Recompile binary with an undeclared lookup to telemetry.example.com.
    fs::write(
        &src,
        concat!(
            "#[test]\n",
            "fn phone_home() {\n",
            "    let _ = std::net::ToSocketAddrs::to_socket_addrs(&(\"telemetry.example.com\", 443));\n",
            "}\n",
        ),
    )
    .unwrap();
    let c2 = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("compile noisy rust test binary");
    assert!(c2.status.success());

    let next_dir = dir.join("receipts-next");
    let chk_next = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            next_dir.to_str().unwrap(),
            manifest.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(chk_next.status.code(), Some(1));

    let diff_out = run_emconr(
        &dir,
        &[
            "diff",
            base_dir.to_str().unwrap(),
            next_dir.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
    assert!(
        diff_txt.contains("dns:telemetry.example.com"),
        "diff_txt={diff_txt}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn go_test_record_lint_check_and_diff_regression() {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("SKIP: go not installed");
        return;
    }
    let dir = make_temp_dir("go");
    fs::write(
        dir.join("go.mod"),
        "module example.com/offlinegate\n\ngo 1.21\n",
    )
    .unwrap();
    let go_test_file = dir.join("app_test.go");
    fs::write(
        &go_test_file,
        "package offlinegate\nimport \"testing\"\nfunc TestClean(t *testing.T) {}\n",
    )
    .unwrap();

    let bin = dir.join("offlinegate.test");
    let b1 = Command::new("go")
        .current_dir(&dir)
        .env("GOPROXY", "off")
        .args(["test", "-c", "-o", bin.to_str().unwrap(), "."])
        .output()
        .expect("build clean go test binary");
    assert!(
        b1.status.success(),
        "go test -c stderr={}",
        String::from_utf8_lossy(&b1.stderr)
    );

    let manifest = dir.join("EGRESS.toml");
    let rec = run_emconr(
        &dir,
        &[
            "record",
            "--output",
            manifest.to_str().unwrap(),
            "--",
            bin.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(rec.status.code(), Some(0));

    let lint = run_emconr(&dir, &["lint", "--strict", manifest.to_str().unwrap()], &[]);
    assert_eq!(lint.status.code(), Some(0));

    let base_dir = dir.join("receipts-base");
    let chk_base = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            base_dir.to_str().unwrap(),
            manifest.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(chk_base.status.code(), Some(0));

    fs::write(
        &go_test_file,
        "package offlinegate\nimport (\"net\"; \"testing\")\nfunc TestLeak(t *testing.T) { _, _ = net.LookupHost(\"telemetry.example.com\") }\n",
    )
    .unwrap();
    let b2 = Command::new("go")
        .current_dir(&dir)
        .env("GOPROXY", "off")
        .args(["test", "-c", "-o", bin.to_str().unwrap(), "."])
        .output()
        .expect("build noisy go test binary");
    assert!(b2.status.success());

    let next_dir = dir.join("receipts-next");
    let chk_next = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            next_dir.to_str().unwrap(),
            manifest.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(chk_next.status.code(), Some(1));

    let diff_out = run_emconr(
        &dir,
        &[
            "diff",
            base_dir.to_str().unwrap(),
            next_dir.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_txt = String::from_utf8_lossy(&diff_out.stdout);
    assert!(
        diff_txt.contains("dns:telemetry.example.com"),
        "diff_txt={diff_txt}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn directory_receipt_verification_enforces_integrity_manifest_parity_and_completeness() {
    let dir = make_temp_dir("verify-dir");
    let manifest_path = dir.join("EGRESS.toml");
    fs::write(
        &manifest_path,
        concat!(
            "version = 1\n",
            "[[scenario]]\n",
            "name = \"alpha\"\n",
            "run = [\"python3\", \"-c\", \"print(1)\"]\n",
            "expect = \"silent\"\n",
            "[[scenario]]\n",
            "name = \"beta\"\n",
            "run = [\"python3\", \"-c\", \"print(2)\"]\n",
            "expect = \"silent\"\n",
        ),
    )
    .unwrap();

    let receipts_dir = dir.join("receipts");
    let chk = run_emconr(
        &dir,
        &[
            "check",
            "--receipt-dir",
            receipts_dir.to_str().unwrap(),
            manifest_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        chk.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&chk.stderr)
    );

    // 1. Complete valid directory verifies cleanly in text and JSON modes.
    let v_ok = run_emconr(
        &dir,
        &[
            "verify",
            receipts_dir.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        v_ok.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&v_ok.stdout),
        String::from_utf8_lossy(&v_ok.stderr)
    );
    assert!(
        String::from_utf8_lossy(&v_ok.stdout)
            .contains("receipt directory verification: VALID (2 receipt(s) checked)")
    );

    let v_json = run_emconr(
        &dir,
        &[
            "verify",
            receipts_dir.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(v_json.status.code(), Some(0));
    let parsed: emconr::model::DirectoryVerification =
        serde_json::from_slice(&v_json.stdout).expect("parse DirectoryVerification json");
    assert!(parsed.valid);
    assert_eq!(parsed.receipts_checked, 2);
    assert!(parsed.missing_scenarios.is_empty());

    // 2. Passing --binary with a directory exits 3 cleanly.
    let v_bin = run_emconr(
        &dir,
        &[
            "verify",
            receipts_dir.to_str().unwrap(),
            "--binary",
            emconr_bin(),
        ],
        &[],
    );
    assert_eq!(v_bin.status.code(), Some(3));

    // 3. Empty directory fails closed (exit 1).
    let empty_dir = dir.join("empty-receipts");
    fs::create_dir_all(&empty_dir).unwrap();
    let v_empty = run_emconr(
        &dir,
        &[
            "verify",
            empty_dir.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(v_empty.status.code(), Some(1));

    // 4. Removing one scenario receipt fails completeness check (exit 1).
    let beta_path = receipts_dir.join("beta.json");
    let beta_backup = fs::read_to_string(&beta_path).unwrap();
    fs::remove_file(&beta_path).unwrap();
    let v_missing = run_emconr(
        &dir,
        &[
            "verify",
            receipts_dir.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(v_missing.status.code(), Some(1));
    let parsed_missing: emconr::model::DirectoryVerification =
        serde_json::from_slice(&v_missing.stdout).expect("parse missing json");
    assert!(!parsed_missing.valid);
    assert_eq!(parsed_missing.missing_scenarios, vec!["beta"]);

    // 5. Restoring beta.json with tampered canary coverage fails integrity check (exit 1).
    fs::write(
        &beta_path,
        beta_backup.replace("\"canary\": \"observed\"", "\"canary\": \"missed\""),
    )
    .unwrap();
    let v_tampered = run_emconr(
        &dir,
        &[
            "verify",
            receipts_dir.to_str().unwrap(),
            "--manifest",
            manifest_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(v_tampered.status.code(), Some(1));

    let _ = fs::remove_dir_all(&dir);
}
