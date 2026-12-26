use emconr::model::{Manifest, RECEIPT_SCHEMA_V1, Receipt};

#[test]
fn schemas_are_valid_json_objects() {
    let m_schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/egress-manifest.v1.schema.json")).unwrap();
    assert_eq!(m_schema["properties"]["version"]["const"], 1);

    let r_schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/receipt.v1.schema.json")).unwrap();
    assert_eq!(r_schema["properties"]["schema"]["const"], RECEIPT_SCHEMA_V1);
}

#[test]
fn valid_and_invalid_manifests() {
    let valid = include_str!("../EGRESS.toml");
    let m = Manifest::parse_toml(valid).unwrap();
    m.validate(true).unwrap();

    let example = include_str!("../schemas/examples/valid-egress.toml");
    let em = Manifest::parse_toml(example).unwrap();
    em.validate(true).unwrap();

    for bad in [
        "version = 2\n",
        "version = 1\nunknown_key = true\n",
        "version = 1\n[[allow]]\nid = \"a\"\nwhy = \"missing target\"\n",
        "version = 1\n[[allow]]\nid = \"a\"\nhost = \"bad*mid.example.com\"\nwhy = \"bad\"\n",
        "version = 1\n[[allow]]\nid = \"a\"\ncidr = \"999.0.0.1/24\"\nwhy = \"bad\"\n",
        "version = 1\n[[scenario]]\nname = \"s\"\nrun = []\nexpect = \"silent\"\n",
    ] {
        assert!(
            Manifest::parse_toml(bad).is_err(),
            "expected error for: {bad}"
        );
    }
}

#[test]
fn receipt_example_round_trips_and_matches_schema_keys() {
    let sample = r#"{
      "schema": "emconr.receipt/v1",
      "tool": { "name": "emconr", "version": "0.1.0" },
      "run": {
        "scenario": "offline-default",
        "started_at": "2026-12-22T12:00:00Z",
        "duration_ms": 15,
        "mode": ["seccomp"],
        "kernel": "7.3.10",
        "arch": "x86_64",
        "subject_exit": 0,
        "timed_out": false
      },
      "subject": {
        "name": "myapp",
        "path": "./myapp",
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
      "limits": ["only paths exercised in this run are covered (elapsed 15 ms, configured timeout 60s)"]
    }"#;
    let r: Receipt = serde_json::from_str(sample).unwrap();
    let stmt = r.wrap_intoto();
    assert_eq!(
        stmt.predicate_type,
        "https://pueo.io/attestation/emconr-receipt/v1"
    );

    let ex: Receipt =
        serde_json::from_str(include_str!("../schemas/examples/valid-receipt.json")).unwrap();
    assert_eq!(ex.schema, RECEIPT_SCHEMA_V1);
}

fn assert_value_matches_schema_props(
    val: &serde_json::Value,
    schema: &serde_json::Value,
    path: &str,
) {
    match (val, schema.get("type")) {
        (serde_json::Value::Object(map), _) => {
            if let Some(required) = schema.get("required").and_then(|v| v.as_array()) {
                for req in required {
                    let key = req.as_str().expect("required key string");
                    assert!(
                        map.contains_key(key),
                        "missing required key '{key}' at {path}"
                    );
                }
            }
            if let Some(props) = schema.get("properties").and_then(|v| v.as_object()) {
                for (k, v) in map {
                    let sub_schema = props
                        .get(k)
                        .unwrap_or_else(|| panic!("undocumented serialized key '{k}' at {path}"));
                    assert_value_matches_schema_props(v, sub_schema, &format!("{path}.{k}"));
                }
            }
        }
        (serde_json::Value::Array(items), _) => {
            if let Some(item_schema) = schema.get("items") {
                for (idx, item) in items.iter().enumerate() {
                    assert_value_matches_schema_props(item, item_schema, &format!("{path}[{idx}]"));
                }
            }
        }
        _ => {}
    }
}

#[test]
fn fully_populated_receipt_and_manifest_match_json_schemas() {
    use emconr::model::{
        AllowRule, ArgvField, Coverage, DefaultsConfig, DstAddr, EnvironmentInfo, Event,
        EventAction, EventKind, Expect, FakeIpMapping, LoopbackPolicy, ManifestInfo, PathExercised,
        ProcessCoverage, Proto, RunInfo, RunMode, Scenario, SubjectConfig, SubjectInfo,
        SummaryInfo, ToolInfo, UnixPolicy, Verdict, WorkflowExpect, WorkflowResult, WorkflowStatus,
    };

    let receipt = Receipt {
        schema: RECEIPT_SCHEMA_V1.to_string(),
        tool: ToolInfo {
            name: "emconr".to_string(),
            version: "0.1.0".to_string(),
        },
        run: RunInfo {
            scenario: Some("full-check".to_string()),
            started_at: "2026-12-23T12:00:00Z".to_string(),
            duration_ms: 42,
            mode: vec!["seccomp".to_string(), "sink".to_string()],
            kernel: "7.3.10".to_string(),
            arch: "x86_64".to_string(),
            subject_exit: Some(0),
            timed_out: false,
        },
        subject: SubjectInfo {
            name: Some("sample".to_string()),
            path: "./sample.py".to_string(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            interpreter: Some("python3".to_string()),
            argv: ArgvField::Args(vec!["./sample.py".to_string()]),
        },
        manifest: Some(ManifestInfo {
            path: "EGRESS.toml".to_string(),
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        }),
        environment: EnvironmentInfo {
            names_set: vec!["DO_NOT_TRACK".to_string()],
            names_removed: vec!["CI".to_string()],
        },
        coverage: Coverage {
            seccomp: "active".to_string(),
            io_uring: "blocked".to_string(),
            sink: "active".to_string(),
            canary: "observed".to_string(),
            supervisor: "healthy".to_string(),
        },
        process_coverage: ProcessCoverage::FullTree,
        events: vec![Event {
            seq: 1,
            t_ms: 4,
            pid: 123,
            comm: "python3".to_string(),
            syscall: "connect".to_string(),
            kind: EventKind::Egress,
            family: "inet".to_string(),
            proto: Some("tcp".to_string()),
            dst: Some(DstAddr {
                ip: "198.18.0.10".to_string(),
                port: 443,
            }),
            dns_name: Some("example.org".to_string()),
            qtype: Some(1),
            sni: Some("example.org".to_string()),
            http_host: Some("example.org".to_string()),
            unix_path: Some("/run/example.sock".to_string()),
            bytes: Some(128),
            tree_owned: Some(false),
            ppid: Some(1),
            caller_module: Some("libc.so.6".to_string()),
            action: EventAction::Sunk,
            declared: Some("rule-1".to_string()),
        }],
        fake_ip_map: vec![FakeIpMapping {
            name: "example.org".to_string(),
            ip: "198.18.0.10".to_string(),
        }],
        summary: SummaryInfo {
            attempts: 1,
            undeclared: vec![],
            declared_used: vec!["rule-1".to_string()],
        },
        verdict: Verdict::MatchesDeclared,
        workflow: WorkflowResult {
            status: WorkflowStatus::Passed,
            path_exercised: PathExercised::Intended,
            witness: Some("stdout_witness_matched".to_string()),
            unchanged_verified: Some(true),
            server_coverage_required: true,
            server_coverage_met: Some(true),
            reason: Some("ok".to_string()),
        },
        limits: vec!["limit".to_string()],
    };
    let r_schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/receipt.v1.schema.json")).unwrap();
    let r_val = serde_json::to_value(&receipt).unwrap();
    assert_value_matches_schema_props(&r_val, &r_schema, "receipt");

    let mut env_map = std::collections::BTreeMap::new();
    env_map.insert("DO_NOT_TRACK".to_string(), "1".to_string());
    let manifest = Manifest {
        version: 1,
        subject: SubjectConfig {
            name: Some("sample".to_string()),
        },
        defaults: DefaultsConfig {
            loopback: LoopbackPolicy::Tree,
            unix: UnixPolicy::Allow,
            duration: "30s".to_string(),
            summary_interval: Some("10s".to_string()),
            mode: RunMode::Both,
            strip_ci_env: true,
        },
        allow: vec![AllowRule {
            id: "all-fields".to_string(),
            host: Some("example.org".to_string()),
            cidr: Some("203.0.113.0/24".to_string()),
            unix_path: Some("/run/example.sock".to_string()),
            loopback_port: Some(8765),
            ports: Some(vec![443]),
            proto: Some(Proto::Tcp),
            why: "schema parity fixture".to_string(),
        }],
        scenario: vec![Scenario {
            name: "full".to_string(),
            run: vec!["./sample.py".to_string()],
            env: env_map,
            expect: Expect::Declared,
            duration: Some("20s".to_string()),
            summary_interval: Some("5s".to_string()),
            mode: Some(RunMode::Sink),
            workflow: Some(WorkflowExpect {
                expect_exit: Some(vec![0]),
                witness_file: Some("out.json".to_string()),
                witness_stdout: Some("OK".to_string()),
                fallback_stdout: Some("FALLBACK".to_string()),
                unchanged_files: vec!["snap.json".to_string()],
                require_server_coverage: true,
            }),
        }],
    };
    let m_schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/egress-manifest.v1.schema.json")).unwrap();
    let m_val = serde_json::to_value(&manifest).unwrap();
    assert_value_matches_schema_props(&m_val, &m_schema, "manifest");
}
