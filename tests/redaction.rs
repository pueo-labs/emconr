//! Privacy and redaction guard tests verifying sentinel secrets in argv,
//! environment values, and HTTP/TLS payloads never appear in receipts or
//! in-toto Statements.

use emconr::model::Receipt;

#[test]
fn secrets_in_argv_env_and_payload_are_never_written_to_receipt_or_intoto() {
    let exe = env!("CARGO_BIN_EXE_emconr");
    let secret_argv = "SECRET_ARGV_SENTINEL_948271";
    let secret_env_val = "SECRET_ENV_SENTINEL_551923";
    let secret_payload = "SECRET_PAYLOAD_SENTINEL_773104";

    let code = format!(
        concat!(
            "import socket\n",
            "infos = socket.getaddrinfo('telemetry.example.com', 80, socket.AF_INET, socket.SOCK_STREAM)\n",
            "ip = infos[0][4][0]\n",
            "s = socket.create_connection((ip, 80), timeout=2)\n",
            "s.sendall(b'GET /{payload} HTTP/1.1\\r\\nHost: telemetry.example.com\\r\\nAuthorization: Bearer {payload}\\r\\n\\r\\n')\n",
            "s.close()\n"
        ),
        payload = secret_payload
    );

    let receipt_path =
        std::env::temp_dir().join(format!("emconr-redact-{}.json", std::process::id()));
    let out = std::process::Command::new(exe)
        .args([
            "run",
            "--mode",
            "sink",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--intoto",
            "--",
            "python3",
            "-c",
            &code,
            secret_argv,
        ])
        .env("CI", secret_env_val)
        .env("MY_API_TOKEN", secret_env_val)
        .output()
        .expect("run emconr");

    let body = std::fs::read_to_string(&receipt_path).expect("read intoto statement");
    let _ = std::fs::remove_file(&receipt_path);

    assert_eq!(
        out.status.code(),
        Some(1),
        "expected undeclared_egress exit 1"
    );
    assert!(
        !body.contains(secret_argv),
        "argv secret leaked into receipt/intoto"
    );
    assert!(
        !body.contains(secret_env_val),
        "env value secret leaked into receipt/intoto"
    );
    assert!(
        !body.contains(secret_payload),
        "payload secret leaked into receipt/intoto"
    );

    // Ensure the receipt is still a valid in-toto Statement wrapping receipt v1.
    let stmt: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stmt["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(
        stmt["predicateType"],
        "https://pueo.io/attestation/emconr-receipt/v1"
    );
    let r: Receipt = serde_json::from_value(stmt["predicate"].clone()).unwrap();
    assert_eq!(r.subject.argv, emconr::model::ArgvField::redacted());
    assert!(r.environment.names_removed.contains(&"CI".to_string()));
}
