use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::manifest::{Expect, Manifest};
use super::receipt::{RECEIPT_SCHEMA_V1, Receipt, sha256_bytes};
use super::verdict::{PathExercised, Verdict, WorkflowStatus, evaluate_verdict};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptVerification {
    pub valid: bool,
    pub checks: Vec<VerifyCheck>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioVerification {
    pub scenario: String,
    pub verification: ReceiptVerification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryVerification {
    pub valid: bool,
    pub receipts_checked: usize,
    pub scenarios: Vec<ScenarioVerification>,
    pub missing_scenarios: Vec<String>,
    pub errors: Vec<String>,
}

/// Performs offline integrity and policy verification on a parsed receipt,
/// optionally checking manifest digest, policy re-evaluation parity, and
/// subject binary SHA-256.
pub fn verify_receipt(
    receipt: &Receipt,
    manifest_opt: Option<(&Manifest, &[u8])>,
    binary_sha256: Option<&str>,
) -> ReceiptVerification {
    let mut checks = Vec::new();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let mut record_check = |name: &str, passed: bool, detail: String| {
        if !passed {
            errors.push(format!("{name}: {detail}"));
        }
        checks.push(VerifyCheck {
            name: name.to_string(),
            passed,
            detail,
        });
    };

    // 1. Schema and timestamp.
    let schema_ok =
        receipt.schema == RECEIPT_SCHEMA_V1 && !receipt.run.started_at.trim().is_empty();
    record_check(
        "schema_and_timestamp",
        schema_ok,
        if schema_ok {
            format!(
                "schema={} started_at={}",
                receipt.schema, receipt.run.started_at
            )
        } else {
            format!(
                "expected schema {RECEIPT_SCHEMA_V1} and non-empty started_at (got '{}', '{}')",
                receipt.schema, receipt.run.started_at
            )
        },
    );

    // 2. Monotonic event sequence numbers 1..=N.
    let mut seq_mismatch = None;
    for (idx, ev) in receipt.events.iter().enumerate() {
        let want = (idx + 1) as u64;
        if ev.seq != want {
            seq_mismatch = Some((idx, ev.seq, want));
            break;
        }
    }
    record_check(
        "event_sequence",
        seq_mismatch.is_none(),
        match seq_mismatch {
            None => format!("{} event(s) sequentially numbered", receipt.events.len()),
            Some((idx, got, want)) => {
                format!("events[{idx}].seq is {got}, expected {want}")
            }
        },
    );

    // 3. Summary attempts count matches non-local events.
    let non_local_count = receipt
        .events
        .iter()
        .filter(|e| e.kind.is_non_local())
        .count();
    let attempts_ok = non_local_count == receipt.summary.attempts;
    record_check(
        "summary_attempts",
        attempts_ok,
        format!(
            "summary.attempts={} non_local_events={non_local_count}",
            receipt.summary.attempts
        ),
    );

    // 4. Unhealthy coverage must never yield silent or matches_declared.
    let sink_required = receipt.run.mode.iter().any(|m| m == "sink");
    let coverage_healthy = receipt.coverage.is_healthy(sink_required);
    let coverage_ok = coverage_healthy || receipt.verdict == Verdict::Inconclusive;
    record_check(
        "coverage_consistency",
        coverage_ok,
        if coverage_ok {
            format!(
                "coverage_healthy={coverage_healthy} verdict={}",
                receipt.verdict.as_str()
            )
        } else {
            format!(
                "coverage is unhealthy (sink_required={sink_required}) but verdict is '{}' instead of 'inconclusive'",
                receipt.verdict.as_str()
            )
        },
    );

    // 5. Silent verdict requires zero non-local attempts.
    let silent_ok = receipt.verdict != Verdict::Silent
        || (receipt.summary.attempts == 0 && non_local_count == 0);
    record_check(
        "silent_zero_attempts",
        silent_ok,
        if silent_ok {
            "silent consistency holds".to_string()
        } else {
            format!(
                "verdict is 'silent' but receipt contains {non_local_count} non-local event(s) (summary.attempts={})",
                receipt.summary.attempts
            )
        },
    );

    // 6. Summary undeclared consistency.
    let undeclared_ok = match receipt.verdict {
        Verdict::MatchesDeclared => receipt.summary.undeclared.is_empty(),
        Verdict::Silent => receipt.summary.undeclared.is_empty(),
        Verdict::UndeclaredEgress => {
            !receipt.summary.undeclared.is_empty() || receipt.summary.attempts > 0
        }
        Verdict::Inconclusive => true,
    };
    record_check(
        "summary_undeclared_consistency",
        undeclared_ok,
        format!(
            "verdict={} undeclared_count={}",
            receipt.verdict.as_str(),
            receipt.summary.undeclared.len()
        ),
    );

    // 7. Workflow acceptance internal consistency.
    let wf = &receipt.workflow;
    let workflow_ok = match wf.status {
        WorkflowStatus::Passed => {
            wf.path_exercised == PathExercised::Intended
                && wf.unchanged_verified != Some(false)
                && (!wf.server_coverage_required
                    || (wf.server_coverage_met == Some(true) && coverage_healthy))
        }
        WorkflowStatus::NotAsserted => {
            wf.path_exercised == PathExercised::NotAsserted && !wf.server_coverage_required
        }
        WorkflowStatus::Failed => {
            matches!(
                wf.path_exercised,
                PathExercised::Fallback | PathExercised::Absent
            )
        }
    };
    record_check(
        "workflow_consistency",
        workflow_ok,
        if workflow_ok {
            format!(
                "workflow.status={} path_exercised={}",
                wf.status.as_str(),
                wf.path_exercised.as_str()
            )
        } else {
            format!(
                "inconsistent workflow result: status={} path_exercised={} unchanged_verified={:?} server_coverage_required={} server_coverage_met={:?} coverage_healthy={coverage_healthy}",
                wf.status.as_str(),
                wf.path_exercised.as_str(),
                wf.unchanged_verified,
                wf.server_coverage_required,
                wf.server_coverage_met
            )
        },
    );

    // 8 & 9. Optional manifest digest, verdict re-evaluation, and workflow parity.
    if let Some((manifest, raw)) = manifest_opt {
        let actual_sha = sha256_bytes(raw);
        if let Some(ref mi) = receipt.manifest {
            let digest_ok = mi.sha256 == actual_sha;
            record_check(
                "manifest_digest",
                digest_ok,
                if digest_ok {
                    format!("manifest sha256 matches ({actual_sha})")
                } else {
                    format!(
                        "manifest sha256 mismatch: receipt={} actual={actual_sha}",
                        mi.sha256
                    )
                },
            );
        } else {
            warnings.push(
                "receipt does not record manifest metadata; skipped digest comparison".to_string(),
            );
        }

        let matched_scenario = receipt
            .run
            .scenario
            .as_deref()
            .and_then(|name| manifest.scenario.iter().find(|s| s.name == name));
        let scenario_expect = matched_scenario.map(|s| s.expect);
        if let Some(name) = receipt.run.scenario.as_deref()
            && matched_scenario.is_none()
        {
            warnings.push(format!(
                "scenario '{name}' not found in manifest; inferring expect from verdict"
            ));
        }

        let parity_ok = match scenario_expect {
            Some(expect) => {
                let reeval = evaluate_verdict(
                    &receipt.events,
                    &receipt.coverage,
                    manifest,
                    expect,
                    sink_required,
                );
                reeval.verdict == receipt.verdict
            }
            None => match receipt.verdict {
                Verdict::Silent | Verdict::Inconclusive => {
                    evaluate_verdict(
                        &receipt.events,
                        &receipt.coverage,
                        manifest,
                        Expect::Silent,
                        sink_required,
                    )
                    .verdict
                        == receipt.verdict
                }
                Verdict::MatchesDeclared => {
                    evaluate_verdict(
                        &receipt.events,
                        &receipt.coverage,
                        manifest,
                        Expect::Declared,
                        sink_required,
                    )
                    .verdict
                        == Verdict::MatchesDeclared
                }
                Verdict::UndeclaredEgress => {
                    evaluate_verdict(
                        &receipt.events,
                        &receipt.coverage,
                        manifest,
                        Expect::Declared,
                        sink_required,
                    )
                    .verdict
                        == Verdict::UndeclaredEgress
                        || evaluate_verdict(
                            &receipt.events,
                            &receipt.coverage,
                            manifest,
                            Expect::Silent,
                            sink_required,
                        )
                        .verdict
                            == Verdict::UndeclaredEgress
                }
            },
        };
        record_check(
            "manifest_verdict_parity",
            parity_ok,
            if parity_ok {
                "re-evaluated verdict matches receipt against manifest".to_string()
            } else {
                format!(
                    "manifest re-evaluation disagrees with receipt verdict '{}'",
                    receipt.verdict.as_str()
                )
            },
        );

        if let Some(sc) = matched_scenario
            && let Some(expected_wf) = &sc.workflow
        {
            let wf_parity_ok = receipt.workflow.status != WorkflowStatus::NotAsserted
                && receipt.workflow.server_coverage_required == expected_wf.require_server_coverage;
            record_check(
                "manifest_workflow_parity",
                wf_parity_ok,
                if wf_parity_ok {
                    format!(
                        "scenario '{}' workflow acceptance evaluated (status={})",
                        sc.name,
                        receipt.workflow.status.as_str()
                    )
                } else {
                    format!(
                        "scenario '{}' requires [scenario.workflow] acceptance (require_server_coverage={}) but receipt recorded status={} server_coverage_required={}",
                        sc.name,
                        expected_wf.require_server_coverage,
                        receipt.workflow.status.as_str(),
                        receipt.workflow.server_coverage_required
                    )
                },
            );
        }
    }

    // 10. Optional subject binary digest check.
    if let Some(expected_bin_sha) = binary_sha256 {
        let bin_ok = receipt.subject.sha256 == expected_bin_sha;
        record_check(
            "binary_digest",
            bin_ok,
            if bin_ok {
                format!("subject sha256 matches ({expected_bin_sha})")
            } else {
                format!(
                    "subject sha256 mismatch: receipt={} actual={expected_bin_sha}",
                    receipt.subject.sha256
                )
            },
        );
    }

    ReceiptVerification {
        valid: errors.is_empty(),
        checks,
        errors,
        warnings,
    }
}

/// Verifies every receipt in a scenario-keyed directory map, failing closed on
/// an empty map, any invalid receipt, or any manifest scenario missing a
/// corresponding receipt when `manifest_opt` is provided.
pub fn verify_receipt_map(
    receipts: &BTreeMap<String, Receipt>,
    manifest_opt: Option<(&Manifest, &[u8])>,
) -> DirectoryVerification {
    let mut scenarios = Vec::with_capacity(receipts.len());
    let mut errors = Vec::new();
    let mut missing_scenarios = Vec::new();

    if receipts.is_empty() {
        errors.push("receipt directory contains no receipt JSON files".to_string());
    }

    for (name, receipt) in receipts {
        let verification = verify_receipt(receipt, manifest_opt, None);
        if !verification.valid {
            for err in &verification.errors {
                errors.push(format!("scenario '{name}': {err}"));
            }
        }
        scenarios.push(ScenarioVerification {
            scenario: name.clone(),
            verification,
        });
    }

    if let Some((manifest, _)) = manifest_opt {
        for sc in &manifest.scenario {
            if !receipts.contains_key(&sc.name) {
                missing_scenarios.push(sc.name.clone());
                errors.push(format!(
                    "manifest scenario '{}' has no receipt in directory",
                    sc.name
                ));
            }
        }
    }

    DirectoryVerification {
        valid: errors.is_empty(),
        receipts_checked: receipts.len(),
        scenarios,
        missing_scenarios,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::{DstAddr, Event, EventAction, EventKind};
    use crate::model::receipt::{
        ArgvField, EnvironmentInfo, ManifestInfo, RunInfo, SubjectInfo, SummaryInfo, ToolInfo,
    };
    use crate::model::verdict::{Coverage, ProcessCoverage, WorkflowResult};

    fn sample_receipt() -> Receipt {
        Receipt {
            schema: RECEIPT_SCHEMA_V1.to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: Some("s1".to_string()),
                started_at: "2026-12-24T00:00:00Z".to_string(),
                duration_ms: 10,
                mode: vec!["seccomp".to_string()],
                kernel: "6.18.0".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(0),
                timed_out: false,
            },
            subject: SubjectInfo {
                name: Some("app".to_string()),
                path: "./app".to_string(),
                sha256: "deadbeef".to_string(),
                interpreter: None,
                argv: ArgvField::redacted(),
            },
            manifest: None,
            environment: EnvironmentInfo {
                names_set: vec![],
                names_removed: vec![],
            },
            coverage: Coverage {
                seccomp: "active".to_string(),
                io_uring: "blocked".to_string(),
                sink: "not_requested".to_string(),
                canary: "observed".to_string(),
                supervisor: "healthy".to_string(),
            },
            process_coverage: ProcessCoverage::FullTree,
            events: vec![],
            fake_ip_map: vec![],
            summary: SummaryInfo {
                attempts: 0,
                undeclared: vec![],
                declared_used: vec![],
            },
            verdict: Verdict::Silent,
            workflow: WorkflowResult::not_asserted(),
            limits: vec![],
        }
    }

    #[test]
    fn rejects_tampered_silent_and_unhealthy_receipts() {
        let ok = verify_receipt(&sample_receipt(), None, None);
        assert!(ok.valid, "{ok:?}");

        let mut tampered_silent = sample_receipt();
        tampered_silent.events.push(Event {
            seq: 1,
            t_ms: 1,
            pid: 1,
            comm: "app".to_string(),
            syscall: "connect".to_string(),
            kind: EventKind::Egress,
            family: "inet".to_string(),
            proto: Some("tcp".to_string()),
            dst: Some(DstAddr {
                ip: "203.0.113.5".to_string(),
                port: 443,
            }),
            dns_name: None,
            qtype: None,
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: None,
            tree_owned: None,
            ppid: None,
            caller_module: None,
            action: EventAction::Denied,
            declared: None,
        });
        assert!(!verify_receipt(&tampered_silent, None, None).valid);

        let mut tampered_cov = sample_receipt();
        tampered_cov.coverage.canary = "missed".to_string();
        assert!(!verify_receipt(&tampered_cov, None, None).valid);

        let manifest_raw =
            b"version = 1\n[[scenario]]\nname = \"s1\"\nrun = [\"true\"]\nexpect = \"silent\"\n";
        let manifest = Manifest::parse_toml(std::str::from_utf8(manifest_raw).unwrap()).unwrap();
        let mut with_m = sample_receipt();
        with_m.manifest = Some(ManifestInfo {
            path: "EGRESS.toml".to_string(),
            sha256: sha256_bytes(manifest_raw),
        });
        assert!(verify_receipt(&with_m, Some((&manifest, manifest_raw)), Some("deadbeef")).valid);
        assert!(!verify_receipt(&with_m, Some((&manifest, manifest_raw)), Some("wrong")).valid);
    }

    fn allowed_egress_event(seq: u64, ip: &str, declared: Option<&str>) -> Event {
        Event {
            seq,
            t_ms: seq,
            pid: 1,
            comm: "app".to_string(),
            syscall: "connect".to_string(),
            kind: EventKind::Egress,
            family: "inet".to_string(),
            proto: Some("tcp".to_string()),
            dst: Some(DstAddr {
                ip: ip.to_string(),
                port: 443,
            }),
            dns_name: None,
            qtype: None,
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: None,
            tree_owned: None,
            ppid: None,
            caller_module: None,
            action: EventAction::Denied,
            declared: declared.map(str::to_string),
        }
    }

    #[test]
    fn verifies_edge_cases_manifest_parity_and_tamper_guards() {
        // Empty started_at must fail schema_and_timestamp.
        let mut empty_ts = sample_receipt();
        empty_ts.run.started_at = "   ".to_string();
        let v_ts = verify_receipt(&empty_ts, None, None);
        assert!(!v_ts.valid);
        assert!(
            v_ts.checks
                .iter()
                .any(|c| c.name == "schema_and_timestamp" && !c.passed)
        );

        // Silent receipt with nonzero summary.attempts must fail silent_zero_attempts.
        let mut bad_silent_summary = sample_receipt();
        bad_silent_summary.summary.attempts = 1;
        let v_ss = verify_receipt(&bad_silent_summary, None, None);
        assert!(!v_ss.valid);
        assert!(
            v_ss.checks
                .iter()
                .any(|c| c.name == "silent_zero_attempts" && !c.passed)
        );

        // UndeclaredEgress with 0 attempts and empty undeclared must fail consistency.
        let mut zero_undeclared = sample_receipt();
        zero_undeclared.verdict = Verdict::UndeclaredEgress;
        let v_zu = verify_receipt(&zero_undeclared, None, None);
        assert!(!v_zu.valid);
        assert!(
            v_zu.checks
                .iter()
                .any(|c| c.name == "summary_undeclared_consistency" && !c.passed)
        );

        // Multi-event monotonic sequence check and non-monotonic rejection.
        let manifest_raw = br#"
version = 1
[[allow]]
id = "r1"
cidr = "203.0.113.5/32"
ports = [443]
proto = "tcp"
why = "synthetic allowed IP"

[[scenario]]
name = "s1"
run = ["true"]
expect = "declared"

[[scenario]]
name = "other"
run = ["true"]
expect = "silent"
"#;
        let manifest = Manifest::parse_toml(std::str::from_utf8(manifest_raw).unwrap()).unwrap();

        let mut two_events = sample_receipt();
        two_events.run.scenario = None;
        two_events.verdict = Verdict::MatchesDeclared;
        two_events.summary.attempts = 2;
        two_events.summary.declared_used = vec!["r1".to_string()];
        two_events.events = vec![
            allowed_egress_event(1, "203.0.113.5", Some("r1")),
            allowed_egress_event(2, "203.0.113.5", Some("r1")),
        ];
        let v_two = verify_receipt(&two_events, Some((&manifest, manifest_raw)), None);
        assert!(v_two.valid, "{v_two:?}");
        assert!(
            v_two
                .warnings
                .iter()
                .any(|w| w.contains("skipped digest comparison"))
        );

        two_events.events[1].seq = 9;
        let v_bad_seq = verify_receipt(&two_events, None, None);
        assert!(!v_bad_seq.valid);
        assert!(
            v_bad_seq
                .checks
                .iter()
                .any(|c| c.name == "event_sequence" && !c.passed)
        );

        // Ad-hoc UndeclaredEgress for a declared rule under expect=silent passes consistency & parity.
        let mut adhoc_silent_viol = sample_receipt();
        adhoc_silent_viol.run.scenario = None;
        adhoc_silent_viol.verdict = Verdict::UndeclaredEgress;
        adhoc_silent_viol.summary.attempts = 1;
        adhoc_silent_viol.summary.declared_used = vec!["r1".to_string()];
        adhoc_silent_viol.events = vec![allowed_egress_event(1, "203.0.113.5", None)];
        let v_asv = verify_receipt(&adhoc_silent_viol, Some((&manifest, manifest_raw)), None);
        assert!(v_asv.valid, "{v_asv:?}");

        // Ad-hoc UndeclaredEgress with zero events must fail manifest_verdict_parity.
        let mut tampered_adhoc = sample_receipt();
        tampered_adhoc.run.scenario = None;
        tampered_adhoc.verdict = Verdict::UndeclaredEgress;
        let v_ta = verify_receipt(&tampered_adhoc, Some((&manifest, manifest_raw)), None);
        assert!(!v_ta.valid);
        assert!(
            v_ta.checks
                .iter()
                .any(|c| c.name == "manifest_verdict_parity" && !c.passed)
        );

        // Unknown scenario name emits warning and resolves parity cleanly.
        let mut missing_scen = sample_receipt();
        missing_scen.run.scenario = Some("unknown".to_string());
        let v_ms = verify_receipt(&missing_scen, Some((&manifest, manifest_raw)), None);
        assert!(v_ms.valid, "{v_ms:?}");
        assert!(
            v_ms.warnings
                .iter()
                .any(|w| w.contains("scenario 'unknown' not found"))
        );

        // Named scenario 's1' expects declared; receipt claiming silent with allowed egress
        // must fail manifest parity, whereas named 'other' expects silent.
        let mut wrong_named = sample_receipt();
        wrong_named.run.scenario = Some("s1".to_string());
        wrong_named.verdict = Verdict::MatchesDeclared;
        wrong_named.summary.attempts = 1;
        wrong_named.events = vec![allowed_egress_event(1, "203.0.113.5", Some("r1"))];
        assert!(verify_receipt(&wrong_named, Some((&manifest, manifest_raw)), None).valid);
        wrong_named.run.scenario = Some("other".to_string());
        assert!(!verify_receipt(&wrong_named, Some((&manifest, manifest_raw)), None).valid);
    }

    #[test]
    fn verify_receipt_map_enforces_non_empty_and_manifest_scenario_completeness() {
        let manifest_raw = br#"
version = 1
[[scenario]]
name = "s1"
run = ["true"]
expect = "silent"

[[scenario]]
name = "s2"
run = ["true"]
expect = "silent"
"#;
        let manifest = Manifest::parse_toml(std::str::from_utf8(manifest_raw).unwrap()).unwrap();
        let sha = sha256_bytes(manifest_raw);

        // 1. Empty map fails closed.
        let empty: BTreeMap<String, Receipt> = BTreeMap::new();
        let v_empty = verify_receipt_map(&empty, Some((&manifest, manifest_raw)));
        assert!(!v_empty.valid);
        assert_eq!(v_empty.receipts_checked, 0);
        assert_eq!(v_empty.missing_scenarios, vec!["s1", "s2"]);

        // 2. Partial directory (missing s2) fails closed.
        let mut r1 = sample_receipt();
        r1.run.scenario = Some("s1".to_string());
        r1.manifest = Some(ManifestInfo {
            path: "EGRESS.toml".to_string(),
            sha256: sha.clone(),
        });
        let mut partial = BTreeMap::new();
        partial.insert("s1".to_string(), r1.clone());
        let v_partial = verify_receipt_map(&partial, Some((&manifest, manifest_raw)));
        assert!(!v_partial.valid);
        assert_eq!(v_partial.missing_scenarios, vec!["s2"]);

        // 3. Complete valid directory passes.
        let mut r2 = sample_receipt();
        r2.run.scenario = Some("s2".to_string());
        r2.manifest = Some(ManifestInfo {
            path: "EGRESS.toml".to_string(),
            sha256: sha,
        });
        let mut complete = partial;
        complete.insert("s2".to_string(), r2);
        let v_ok = verify_receipt_map(&complete, Some((&manifest, manifest_raw)));
        assert!(v_ok.valid, "{v_ok:?}");
        assert_eq!(v_ok.receipts_checked, 2);
        assert!(v_ok.missing_scenarios.is_empty());

        // 4. Tampering one receipt fails the whole directory verification.
        complete.get_mut("s2").unwrap().coverage.canary = "missed".to_string();
        let v_bad = verify_receipt_map(&complete, Some((&manifest, manifest_raw)));
        assert!(!v_bad.valid);
        assert!(v_bad.errors.iter().any(|e| e.contains("scenario 's2'")));
    }

    #[test]
    fn rejects_forged_workflow_status_and_missing_manifest_workflow_assertion() {
        // 1. Passed workflow with fallback path is inconsistent.
        let mut forged_fallback = sample_receipt();
        forged_fallback.workflow.status = WorkflowStatus::Passed;
        forged_fallback.workflow.path_exercised = PathExercised::Fallback;
        let v_fb = verify_receipt(&forged_fallback, None, None);
        assert!(!v_fb.valid);
        assert!(
            v_fb.checks
                .iter()
                .any(|c| c.name == "workflow_consistency" && !c.passed)
        );

        // 2. Passed workflow with unchanged_verified=false is inconsistent.
        let mut forged_unchanged = sample_receipt();
        forged_unchanged.workflow.status = WorkflowStatus::Passed;
        forged_unchanged.workflow.path_exercised = PathExercised::Intended;
        forged_unchanged.workflow.unchanged_verified = Some(false);
        assert!(!verify_receipt(&forged_unchanged, None, None).valid);

        // 3. Passed workflow requiring server coverage without met=true fails.
        let mut forged_srv = sample_receipt();
        forged_srv.workflow.status = WorkflowStatus::Passed;
        forged_srv.workflow.path_exercised = PathExercised::Intended;
        forged_srv.workflow.server_coverage_required = true;
        forged_srv.workflow.server_coverage_met = Some(false);
        assert!(!verify_receipt(&forged_srv, None, None).valid);

        // 4. Manifest scenario with [scenario.workflow] rejects receipt whose
        //    workflow status was stripped back to not_asserted.
        let manifest_raw = br#"
version = 1
[[scenario]]
name = "s1"
run = ["true"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
require_server_coverage = true
"#;
        let manifest = Manifest::parse_toml(std::str::from_utf8(manifest_raw).unwrap()).unwrap();
        let mut stripped = sample_receipt();
        stripped.manifest = Some(ManifestInfo {
            path: "EGRESS.toml".to_string(),
            sha256: sha256_bytes(manifest_raw),
        });
        let v_stripped = verify_receipt(&stripped, Some((&manifest, manifest_raw)), None);
        assert!(!v_stripped.valid);
        assert!(
            v_stripped
                .checks
                .iter()
                .any(|c| c.name == "manifest_workflow_parity" && !c.passed)
        );

        // 5. Consistent passed workflow with matching server coverage passes.
        stripped.workflow.status = WorkflowStatus::Passed;
        stripped.workflow.path_exercised = PathExercised::Intended;
        stripped.workflow.server_coverage_required = true;
        stripped.workflow.server_coverage_met = Some(true);
        let v_ok = verify_receipt(&stripped, Some((&manifest, manifest_raw)), None);
        assert!(v_ok.valid, "{v_ok:?}");
    }
}
