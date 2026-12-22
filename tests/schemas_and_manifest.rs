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
      "limits": ["covers code paths exercised during 60s"]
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
