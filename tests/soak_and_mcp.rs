//! Integration tests for Milestone 8 (soak periodic summaries) and Milestone 9
//! (read-only-by-default stdio MCP server).

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use emconr::model::Receipt;
use serde_json::{Value, json};

fn emconr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_emconr")
}

#[test]
fn soak_summary_interval_writes_stderr_and_keeps_json_stdout_clean() {
    let output = Command::new(emconr_bin())
        .args([
            "run",
            "--duration",
            "500ms",
            "--summary-interval",
            "150ms",
            "--json",
            "--",
            "python3",
            "-c",
            "import time; time.sleep(5)",
        ])
        .output()
        .expect("run emconr soak");
    assert_eq!(output.status.code(), Some(0));

    let receipt: Receipt =
        serde_json::from_slice(&output.stdout).expect("stdout must remain valid JSON receipt");
    assert!(receipt.run.timed_out);
    assert_eq!(receipt.verdict, emconr::model::Verdict::Silent);

    let stderr = String::from_utf8_lossy(&output.stderr);
    let summary_lines = stderr
        .lines()
        .filter(|l| l.starts_with("emconr soak:"))
        .count();
    assert!(
        summary_lines >= 2,
        "expected >= 2 soak summary lines, got {summary_lines}:\n{stderr}"
    );
}

#[test]
fn mcp_read_only_mode_exposes_read_tools_and_refuses_run_scenario() {
    let mut child = Command::new(emconr_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn emconr mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut send = |val: Value| -> Option<Value> {
        let line = serde_json::to_string(&val).unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        val.get("id")?;
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        Some(serde_json::from_str(&resp).expect("valid JSON-RPC response"))
    };

    let init =
        send(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} })).unwrap();
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    // Notification produces no output.
    assert!(send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).is_none());

    let ping = send(json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" })).unwrap();
    assert_eq!(ping["result"], json!({}));

    let tools = send(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" })).unwrap();
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"doctor"));
    assert!(names.contains(&"explain_receipt"));
    assert!(names.contains(&"inspect_manifest"));
    assert!(names.contains(&"diff_receipts"));
    assert!(
        !names.contains(&"run_scenario"),
        "run_scenario must be hidden without --allow-run"
    );

    let manifest_resp = send(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "inspect_manifest",
            "arguments": { "path": "EGRESS.toml" }
        }
    }))
    .unwrap();
    assert_eq!(manifest_resp["result"]["isError"], false);
    assert!(
        manifest_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"strict_valid\": true")
    );

    let explain_resp = send(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "explain_receipt",
            "arguments": { "path": "schemas/examples/valid-receipt.json" }
        }
    }))
    .unwrap();
    assert_eq!(explain_resp["result"]["isError"], false);
    assert!(
        explain_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("EMCON REPORT")
    );

    let diff_resp = send(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "diff_receipts",
            "arguments": {
                "old_path": "schemas/examples/valid-receipt.json",
                "new_path": "schemas/examples/valid-receipt.json"
            }
        }
    }))
    .unwrap();
    assert_eq!(diff_resp["result"]["isError"], false);

    let doctor_resp = send(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "doctor", "arguments": {} }
    }))
    .unwrap();
    assert_eq!(doctor_resp["result"]["isError"], false);
    assert!(
        doctor_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"ready_for_seccomp\": true")
    );

    // Direct call to run_scenario without --allow-run MUST be refused.
    let denied = send(json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "run_scenario",
            "arguments": { "manifest_path": "EGRESS.toml", "scenario": "version-silent" }
        }
    }))
    .unwrap();
    assert_eq!(denied["result"]["isError"], true);
    assert!(
        denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--allow-run")
    );

    // Unknown method and malformed JSON do not crash server.
    let unknown = send(json!({ "jsonrpc": "2.0", "id": 9, "method": "no/such/method" })).unwrap();
    assert_eq!(unknown["error"]["code"], -32601);

    drop(send);
    stdin.write_all(b"{not valid json\n").unwrap();
    stdin.flush().unwrap();
    let mut bad_line = String::new();
    stdout.read_line(&mut bad_line).unwrap();
    let bad_val: Value = serde_json::from_str(&bad_line).unwrap();
    assert_eq!(bad_val["error"]["code"], -32700);

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn mcp_allow_run_executes_named_scenario_with_redacted_argv() {
    // Ensure debug binary referenced by EGRESS.toml exists; CARGO_BIN_EXE_emconr
    // builds emconr already, so point at a tiny temp manifest referencing it.
    let dir = std::env::temp_dir().join(format!("emconr-mcp-run-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let manifest_path = dir.join("EGRESS.toml");
    std::fs::write(
        &manifest_path,
        format!(
            r#"
version = 1
[[scenario]]
name = "version-silent"
run = [{exe:?}, "--version"]
expect = "silent"
"#,
            exe = emconr_bin()
        ),
    )
    .unwrap();

    let mut child = Command::new(emconr_bin())
        .args(["mcp", "--allow-run"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn emconr mcp --allow-run");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut send = |val: Value| -> Value {
        let line = serde_json::to_string(&val).unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut resp = String::new();
        stdout.read_line(&mut resp).unwrap();
        serde_json::from_str(&resp).expect("valid JSON-RPC response")
    };

    let tools = send(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"run_scenario"));

    let run_resp = send(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "run_scenario",
            "arguments": {
                "manifest_path": manifest_path.to_str().unwrap(),
                "scenario": "version-silent"
            }
        }
    }));
    assert_eq!(run_resp["result"]["isError"], false, "{run_resp}");
    let receipt: Receipt =
        serde_json::from_str(run_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(receipt.verdict, emconr::model::Verdict::Silent);
    assert_eq!(
        receipt.subject.argv,
        emconr::model::ArgvField::Redacted("redacted".to_string())
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
    let _ = std::fs::remove_dir_all(&dir);
}
