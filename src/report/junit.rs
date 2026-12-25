use crate::model::{Receipt, Verdict, WorkflowStatus};

/// Formats an `emconr check` run as JUnit XML with one `<testcase>` per scenario.
pub fn format_check_junit(receipts: &[Receipt]) -> String {
    let mut errors = 0usize;
    let mut failures = 0usize;
    let mut total_ms = 0u64;

    for r in receipts {
        total_ms = total_ms.saturating_add(r.run.duration_ms);
        if r.verdict == Verdict::Inconclusive {
            errors += 1;
        } else if r.verdict == Verdict::UndeclaredEgress
            || r.workflow.status == WorkflowStatus::Failed
        {
            failures += 1;
        }
    }

    let total_s = (total_ms as f64) / 1000.0;
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<testsuites>\n");
    out.push_str(&format!(
        "  <testsuite name=\"emconr\" tests=\"{}\" failures=\"{failures}\" errors=\"{errors}\" time=\"{total_s:.3}\">\n",
        receipts.len()
    ));

    for (idx, r) in receipts.iter().enumerate() {
        let fallback_name = format!("scenario-{}", idx + 1);
        let name = r.run.scenario.as_deref().unwrap_or(&fallback_name);
        let dur_s = (r.run.duration_ms as f64) / 1000.0;
        out.push_str(&format!(
            "    <testcase classname=\"emconr\" name=\"{}\" time=\"{dur_s:.3}\"",
            xml_escape(name)
        ));

        if r.verdict == Verdict::Inconclusive {
            let msg = format!(
                "inconclusive harness coverage: seccomp={} io_uring={} sink={} canary={} supervisor={}",
                r.coverage.seccomp,
                r.coverage.io_uring,
                r.coverage.sink,
                r.coverage.canary,
                r.coverage.supervisor
            );
            out.push_str(">\n");
            out.push_str(&format!(
                "      <error type=\"inconclusive\" message=\"{}\" />\n",
                xml_escape(&msg)
            ));
            out.push_str("    </testcase>\n");
        } else if r.verdict == Verdict::UndeclaredEgress {
            let msg = format!(
                "undeclared egress targets: {}",
                r.summary.undeclared.join(", ")
            );
            out.push_str(">\n");
            out.push_str(&format!(
                "      <failure type=\"undeclared_egress\" message=\"{}\" />\n",
                xml_escape(&msg)
            ));
            out.push_str("    </testcase>\n");
        } else if r.workflow.status == WorkflowStatus::Failed {
            let msg = format!(
                "workflow acceptance failed (path={}): {}",
                r.workflow.path_exercised.as_str(),
                r.workflow.reason.as_deref().unwrap_or("predicate failed")
            );
            out.push_str(">\n");
            out.push_str(&format!(
                "      <failure type=\"workflow_failed\" message=\"{}\" />\n",
                xml_escape(&msg)
            ));
            out.push_str("    </testcase>\n");
        } else {
            out.push_str(" />\n");
        }
    }

    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ArgvField, Coverage, EnvironmentInfo, PathExercised, ProcessCoverage, RECEIPT_SCHEMA_V1,
        RunInfo, SubjectInfo, SummaryInfo, ToolInfo, WorkflowResult,
    };

    fn make_receipt(name: &str, verdict: Verdict) -> Receipt {
        Receipt {
            schema: RECEIPT_SCHEMA_V1.to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: Some(name.to_string()),
                started_at: "2026-12-24T00:00:00Z".to_string(),
                duration_ms: 25,
                mode: vec!["seccomp".to_string()],
                kernel: "6.18.0".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(0),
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
            events: vec![],
            fake_ip_map: vec![],
            summary: SummaryInfo {
                attempts: 0,
                undeclared: if verdict == Verdict::UndeclaredEgress {
                    vec!["bad&host<1>".to_string()]
                } else {
                    vec![]
                },
                declared_used: vec![],
            },
            verdict,
            workflow: WorkflowResult {
                status: WorkflowStatus::NotAsserted,
                path_exercised: PathExercised::NotAsserted,
                witness: None,
                unchanged_verified: None,
                server_coverage_required: false,
                server_coverage_met: None,
                reason: None,
            },
            limits: vec![],
        }
    }

    #[test]
    fn emits_escaped_junit_xml_for_pass_fail_and_error() {
        let xml = format_check_junit(&[
            make_receipt("ok", Verdict::Silent),
            make_receipt("fail&\"name\"", Verdict::UndeclaredEgress),
            make_receipt("err", Verdict::Inconclusive),
        ]);
        assert!(xml.contains("<testsuite name=\"emconr\" tests=\"3\" failures=\"1\" errors=\"1\""));
        assert!(xml.contains("name=\"fail&amp;&quot;name&quot;\""));
        assert!(xml.contains("bad&amp;host&lt;1&gt;"));
        assert!(xml.contains("<error type=\"inconclusive\""));
    }
}
