use serde_json::json;

use crate::model::{Receipt, Verdict, WorkflowStatus};

/// Formats an `emconr check` run as SARIF 2.1.0 JSON for GitHub Code Scanning
/// and CI static/egress diagnostics.
pub fn format_check_sarif(
    receipts: &[Receipt],
    manifest_path: &str,
    unused_rules: &[String],
) -> String {
    let manifest_uri = normalize_sarif_uri(manifest_path);
    let mut results = Vec::new();

    for r in receipts {
        let scenario = r.run.scenario.as_deref().unwrap_or("-");
        if r.verdict == Verdict::Inconclusive {
            results.push(json!({
                "ruleId": "emconr/inconclusive-coverage",
                "level": "error",
                "message": {
                    "text": format!(
                        "Scenario '{scenario}' ended inconclusive (seccomp={}, io_uring={}, sink={}, canary={}, supervisor={})",
                        r.coverage.seccomp,
                        r.coverage.io_uring,
                        r.coverage.sink,
                        r.coverage.canary,
                        r.coverage.supervisor
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": manifest_uri }
                    }
                }],
                "properties": {
                    "scenario": scenario,
                    "verdict": r.verdict.as_str(),
                    "seccomp": r.coverage.seccomp,
                    "io_uring": r.coverage.io_uring,
                    "sink": r.coverage.sink,
                    "canary": r.coverage.canary,
                    "supervisor": r.coverage.supervisor
                }
            }));
        }

        if r.verdict == Verdict::UndeclaredEgress {
            if r.summary.undeclared.is_empty() {
                results.push(json!({
                    "ruleId": "emconr/undeclared-egress",
                    "level": "error",
                    "message": {
                        "text": format!("Scenario '{scenario}' ended with undeclared_egress verdict")
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": manifest_uri }
                        }
                    }],
                    "properties": {
                        "scenario": scenario,
                        "verdict": r.verdict.as_str()
                    }
                }));
            }
            for target in &r.summary.undeclared {
                let sample = r
                    .events
                    .iter()
                    .find(|ev| ev.kind.is_non_local() && ev.display_target() == *target);
                let mut props = serde_json::Map::new();
                props.insert("scenario".to_string(), json!(scenario));
                props.insert("verdict".to_string(), json!(r.verdict.as_str()));
                props.insert("target".to_string(), json!(target));
                let detail = if let Some(ev) = sample {
                    props.insert("syscall".to_string(), json!(ev.syscall));
                    props.insert("comm".to_string(), json!(ev.comm));
                    if let Some(ref m) = ev.caller_module {
                        props.insert("caller_module".to_string(), json!(m));
                        format!(
                            "Scenario '{scenario}' attempted undeclared egress to '{target}' ({} via {} in {m})",
                            ev.syscall, ev.comm
                        )
                    } else {
                        format!(
                            "Scenario '{scenario}' attempted undeclared egress to '{target}' ({} via {})",
                            ev.syscall, ev.comm
                        )
                    }
                } else {
                    format!("Scenario '{scenario}' attempted undeclared egress to '{target}'")
                };

                results.push(json!({
                    "ruleId": "emconr/undeclared-egress",
                    "level": "error",
                    "message": { "text": detail },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": manifest_uri }
                        }
                    }],
                    "properties": props
                }));
            }
        }

        if r.workflow.status == WorkflowStatus::Failed {
            let reason = r
                .workflow
                .reason
                .as_deref()
                .unwrap_or("workflow acceptance predicates failed");
            results.push(json!({
                "ruleId": "emconr/workflow-failed",
                "level": "error",
                "message": {
                    "text": format!(
                        "Scenario '{scenario}' failed workflow acceptance (path={}): {reason}",
                        r.workflow.path_exercised.as_str()
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": manifest_uri }
                    }
                }],
                "properties": {
                    "scenario": scenario,
                    "path_exercised": r.workflow.path_exercised.as_str(),
                    "server_coverage_required": r.workflow.server_coverage_required,
                    "server_coverage_met": r.workflow.server_coverage_met
                }
            }));
        }
    }

    for rule_id in unused_rules {
        results.push(json!({
            "ruleId": "emconr/unused-allow-rule",
            "level": "warning",
            "message": {
                "text": format!("Allow rule '{rule_id}' in {manifest_uri} was not exercised by any scenario")
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": manifest_uri }
                }
            }],
            "properties": {
                "allow_id": rule_id
            }
        }));
    }

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "emconr",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/pueo-labs/emconr",
                    "rules": [
                        {
                            "id": "emconr/undeclared-egress",
                            "name": "UndeclaredEgress",
                            "shortDescription": { "text": "Program attempted network egress not declared in EGRESS.toml" },
                            "defaultConfiguration": { "level": "error" }
                        },
                        {
                            "id": "emconr/inconclusive-coverage",
                            "name": "InconclusiveCoverage",
                            "shortDescription": { "text": "Harness coverage was incomplete; run cannot pass" },
                            "defaultConfiguration": { "level": "error" }
                        },
                        {
                            "id": "emconr/workflow-failed",
                            "name": "WorkflowFailed",
                            "shortDescription": { "text": "Scenario workflow acceptance predicates failed" },
                            "defaultConfiguration": { "level": "error" }
                        },
                        {
                            "id": "emconr/unused-allow-rule",
                            "name": "UnusedAllowRule",
                            "shortDescription": { "text": "Declared allow rule was never exercised across scenarios" },
                            "defaultConfiguration": { "level": "warning" }
                        }
                    ]
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

fn normalize_sarif_uri(path: &str) -> String {
    let slash = path.replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ArgvField, Coverage, DstAddr, EnvironmentInfo, Event, EventAction, EventKind,
        ProcessCoverage, RECEIPT_SCHEMA_V1, RunInfo, SubjectInfo, SummaryInfo, ToolInfo,
        WorkflowResult,
    };

    #[test]
    fn emits_valid_sarif_2_1_0_with_undeclared_and_unused_rules() {
        let receipt = Receipt {
            schema: RECEIPT_SCHEMA_V1.to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: Some("probe".to_string()),
                started_at: "2026-12-24T00:00:00Z".to_string(),
                duration_ms: 10,
                mode: vec!["seccomp".to_string()],
                kernel: "6.18.0".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(1),
                timed_out: false,
            },
            subject: SubjectInfo {
                name: Some("app".to_string()),
                path: "./app".to_string(),
                sha256: "abc".to_string(),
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
            events: vec![Event {
                seq: 1,
                t_ms: 1,
                pid: 42,
                comm: "curl".to_string(),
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
                ppid: Some(1),
                caller_module: Some("libcurl.so.4".to_string()),
                action: EventAction::Denied,
                declared: None,
            }],
            fake_ip_map: vec![],
            summary: SummaryInfo {
                attempts: 1,
                undeclared: vec!["203.0.113.5:443".to_string()],
                declared_used: vec![],
            },
            verdict: Verdict::UndeclaredEgress,
            workflow: WorkflowResult::not_asserted(),
            limits: vec![],
        };

        let raw = format_check_sarif(
            std::slice::from_ref(&receipt),
            "./EGRESS.toml",
            &["stale-rule".to_string()],
        );
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "emconr/undeclared-egress");
        assert_eq!(results[0]["properties"]["caller_module"], "libcurl.so.4");
        assert_eq!(results[1]["ruleId"], "emconr/unused-allow-rule");
        assert_eq!(results[1]["level"], "warning");

        let mut empty_undeclared = receipt;
        empty_undeclared.summary.undeclared.clear();
        let fallback_raw = format_check_sarif(&[empty_undeclared], "EGRESS.toml", &[]);
        let fb: serde_json::Value = serde_json::from_str(&fallback_raw).unwrap();
        let fb_results = fb["runs"][0]["results"].as_array().unwrap();
        assert_eq!(fb_results.len(), 1);
        assert_eq!(fb_results[0]["ruleId"], "emconr/undeclared-egress");
    }
}
