//! Static policy linter for `EGRESS.toml` manifests (with optional receipt
//! cross-checking for unused `[[allow]]` rules).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::manifest::{AllowRule, Cidr, Expect, LoopbackPolicy, Manifest, Proto};
use super::receipt::Receipt;
use super::{
    is_builtin_delegation_socket, is_builtin_resolver_socket, looks_like_test_suite,
    normalize_unix_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    pub severity: LintSeverity,
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub valid: bool,
    pub findings: Vec<LintFinding>,
    pub errors: usize,
    pub warnings: usize,
    pub info: usize,
}

/// Evaluates static policy hygiene checks against `manifest`, and optionally
/// flags `[[allow]]` rules unused across `receipts` when non-empty.
pub fn lint_manifest(manifest: &Manifest, receipts: &[Receipt]) -> LintReport {
    let mut findings = Vec::new();

    if !manifest.defaults.strip_ci_env {
        findings.push(LintFinding {
            severity: LintSeverity::Warning,
            code: "ci-env-unstripped".to_string(),
            rule_id: None,
            scenario: None,
            message: "defaults.strip_ci_env is false; telemetry gated behind CI env markers may stay silent".to_string(),
        });
    }

    if manifest.defaults.loopback == LoopbackPolicy::Allow {
        findings.push(LintFinding {
            severity: LintSeverity::Warning,
            code: "loopback-allow-all".to_string(),
            rule_id: None,
            scenario: None,
            message: "defaults.loopback is 'allow'; outside-tree loopback proxies and local servers are reachable".to_string(),
        });
    }

    if manifest.scenario.is_empty() {
        findings.push(LintFinding {
            severity: LintSeverity::Warning,
            code: "no-scenarios".to_string(),
            rule_id: None,
            scenario: None,
            message: "manifest defines no [[scenario]] entries".to_string(),
        });
    } else {
        if manifest
            .scenario
            .iter()
            .all(|sc| looks_like_test_suite(&sc.run))
        {
            findings.push(LintFinding {
                severity: LintSeverity::Info,
                code: "test-suite-only-scenarios".to_string(),
                rule_id: None,
                scenario: None,
                message: "all scenarios invoke test runners; add an installed-executable user workflow scenario with [scenario.workflow] witnesses".to_string(),
            });
        }
        if manifest.scenario.iter().all(|sc| sc.workflow.is_none()) {
            findings.push(LintFinding {
                severity: LintSeverity::Info,
                code: "no-workflow-acceptance".to_string(),
                rule_id: None,
                scenario: None,
                message: "no scenario defines [scenario.workflow] acceptance witnesses; runs are observation-only and do not verify functional success".to_string(),
            });
        }
    }

    if manifest.allow.is_empty() {
        for sc in &manifest.scenario {
            if sc.expect == Expect::Declared {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    code: "declared-without-allows".to_string(),
                    rule_id: None,
                    scenario: Some(sc.name.clone()),
                    message: format!(
                        "scenario '{}' expects 'declared' egress but manifest defines no [[allow]] rules",
                        sc.name
                    ),
                });
            }
        }
    }

    for (j, rule) in manifest.allow.iter().enumerate() {
        if let Some(ref cidr_s) = rule.cidr
            && let Ok(cidr) = Cidr::parse(cidr_s)
        {
            let too_broad = match cidr {
                Cidr::V4 { prefix, .. } => prefix < 8,
                Cidr::V6 { prefix, .. } => prefix < 16,
            };
            if too_broad {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    code: "broad-cidr".to_string(),
                    rule_id: Some(rule.id.clone()),
                    scenario: None,
                    message: format!(
                        "allow rule '{}' specifies overly broad CIDR '{cidr_s}'",
                        rule.id
                    ),
                });
            }
        }

        if let Some(ref unix_path) = rule.unix_path
            && (is_builtin_resolver_socket(unix_path) || is_builtin_delegation_socket(unix_path))
        {
            findings.push(LintFinding {
                severity: LintSeverity::Info,
                code: "builtin-delegation-allowed".to_string(),
                rule_id: Some(rule.id.clone()),
                scenario: None,
                message: format!(
                    "allow rule '{}' explicitly opens built-in delegation socket '{}'",
                    rule.id,
                    normalize_unix_path(unix_path)
                ),
            });
        }

        for earlier in &manifest.allow[..j] {
            if rule_shadows(earlier, rule) {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    code: "shadowed-rule".to_string(),
                    rule_id: Some(rule.id.clone()),
                    scenario: None,
                    message: format!(
                        "allow rule '{}' is shadowed by earlier rule '{}'",
                        rule.id, earlier.id
                    ),
                });
                break;
            }
        }
    }

    if !receipts.is_empty() {
        let mut used = BTreeSet::new();
        for r in receipts {
            for id in &r.summary.declared_used {
                used.insert(id.as_str());
            }
        }
        for rule in &manifest.allow {
            if !used.contains(rule.id.as_str()) {
                findings.push(LintFinding {
                    severity: LintSeverity::Warning,
                    code: "unused-allow-rule".to_string(),
                    rule_id: Some(rule.id.clone()),
                    scenario: None,
                    message: format!(
                        "allow rule '{}' was not exercised by any supplied receipt",
                        rule.id
                    ),
                });
            }
        }
    }

    let errors = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let info = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Info)
        .count();

    LintReport {
        valid: errors == 0,
        findings,
        errors,
        warnings,
        info,
    }
}

fn rule_shadows(earlier: &AllowRule, later: &AllowRule) -> bool {
    if !ports_cover(earlier.ports.as_deref(), later.ports.as_deref()) {
        return false;
    }
    if !proto_covers(earlier.proto, later.proto) {
        return false;
    }
    if let (Some(eh), Some(lh)) = (&earlier.host, &later.host) {
        return host_pattern_covers(earlier, eh, lh);
    }
    if let (Some(ec), Some(lc)) = (&earlier.cidr, &later.cidr)
        && let (Ok(c1), Ok(c2)) = (Cidr::parse(ec), Cidr::parse(lc))
    {
        return c1.contains_cidr(c2);
    }
    if let (Some(eu), Some(lu)) = (&earlier.unix_path, &later.unix_path) {
        return normalize_unix_path(eu) == normalize_unix_path(lu);
    }
    if let (Some(el), Some(ll)) = (earlier.loopback_port, later.loopback_port) {
        return el == ll;
    }
    false
}

fn ports_cover(earlier: Option<&[u16]>, later: Option<&[u16]>) -> bool {
    match (earlier, later) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(ep), Some(lp)) => lp.iter().all(|p| ep.contains(p)),
    }
}

fn proto_covers(earlier: Option<Proto>, later: Option<Proto>) -> bool {
    match (earlier, later) {
        (None, _) => true,
        (Some(p1), Some(p2)) => p1 == p2,
        (Some(_), None) => false,
    }
}

fn host_pattern_covers(earlier: &AllowRule, eh: &str, lh: &str) -> bool {
    let e_norm = eh.trim_end_matches('.').to_ascii_lowercase();
    let l_norm = lh.trim_end_matches('.').to_ascii_lowercase();
    if e_norm == l_norm {
        return true;
    }
    if let Some(suf) = e_norm.strip_prefix("*.") {
        if let Some(lsuf) = l_norm.strip_prefix("*.") {
            return lsuf == suf
                || lsuf
                    .strip_suffix(suf)
                    .is_some_and(|prefix| prefix.len() >= 2 && prefix.ends_with('.'));
        }
        return earlier.matches_host(&l_norm);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::receipt::{
        ArgvField, EnvironmentInfo, RECEIPT_SCHEMA_V1, RunInfo, SubjectInfo, SummaryInfo, ToolInfo,
    };
    use crate::model::verdict::{Coverage, ProcessCoverage, Verdict, WorkflowResult};

    fn receipt_using(ids: Vec<&str>) -> Receipt {
        Receipt {
            schema: RECEIPT_SCHEMA_V1.to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: Some("s1".to_string()),
                started_at: "2026-12-25T00:00:00Z".to_string(),
                duration_ms: 1,
                mode: vec!["seccomp".to_string()],
                kernel: "6.18.0".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(0),
                timed_out: false,
            },
            subject: SubjectInfo {
                name: None,
                path: "true".to_string(),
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
                undeclared: vec![],
                declared_used: ids.into_iter().map(str::to_string).collect(),
            },
            verdict: Verdict::Silent,
            workflow: WorkflowResult::not_asserted(),
            limits: vec![],
        }
    }

    #[test]
    fn clean_manifest_reports_zero_warnings() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "ok-v4"
cidr = "203.0.113.0/24"
why = "synthetic"

[[allow]]
id = "ok-v6"
cidr = "2001:db8::/32"
why = "synthetic v6"

[[scenario]]
name = "s"
run = ["true"]
expect = "silent"

[scenario.workflow]
expect_exit = [0]
"#,
        )
        .unwrap();
        let rep = lint_manifest(&m, &[]);
        assert!(rep.valid);
        assert_eq!(rep.errors, 0);
        assert_eq!(rep.warnings, 0);
        assert_eq!(rep.info, 0);
    }

    #[test]
    fn flags_test_suite_only_and_observation_only_manifests_as_info() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[scenario]]
name = "unit-tests"
run = ["cargo", "test", "--locked", "--offline"]
expect = "silent"
"#,
        )
        .unwrap();
        let rep = lint_manifest(&m, &[]);
        assert!(rep.valid);
        assert_eq!(rep.errors, 0);
        assert_eq!(rep.warnings, 0);
        assert_eq!(rep.info, 2);
        let codes: Vec<_> = rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"test-suite-only-scenarios"), "{codes:?}");
        assert!(codes.contains(&"no-workflow-acceptance"), "{codes:?}");
        assert!(
            rep.findings
                .iter()
                .all(|f| f.severity == LintSeverity::Info)
        );
    }

    #[test]
    fn flags_broad_cidr_boundaries_defaults_and_empty_scenarios() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[defaults]
strip_ci_env = false
loopback = "allow"

[[allow]]
id = "broad4"
cidr = "10.0.0.0/7"
why = "too broad"

[[allow]]
id = "edge4"
cidr = "10.0.0.0/8"
why = "boundary ok"

[[allow]]
id = "broad6"
cidr = "2000::/15"
why = "too broad v6"

[[allow]]
id = "edge6"
cidr = "2000::/16"
why = "boundary v6 ok"

[[allow]]
id = "docker"
unix_path = "/var/run/docker.sock"
why = "explicit container opt-in"
"#,
        )
        .unwrap();
        let rep = lint_manifest(&m, &[]);
        let codes: Vec<_> = rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&"ci-env-unstripped"));
        assert!(codes.contains(&"loopback-allow-all"));
        assert!(codes.contains(&"no-scenarios"));
        assert_eq!(
            rep.findings
                .iter()
                .filter(|f| f.code == "broad-cidr")
                .map(|f| f.rule_id.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("broad4"), Some("broad6")]
        );
        assert_eq!(
            rep.findings
                .iter()
                .filter(|f| f.code == "builtin-delegation-allowed")
                .count(),
            1
        );
        assert!(rep.valid);
        assert_eq!(rep.errors, 0);
        assert_eq!(rep.warnings, 7);
        assert_eq!(rep.info, 1);
    }

    #[test]
    fn detects_shadowed_rules_respecting_ports_and_proto() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "wild-all"
host = "*.example.org"
ports = [443, 8443]
why = "broad wildcard"

[[allow]]
id = "sub-covered"
host = "api.example.org"
ports = [443]
proto = "tcp"
why = "covered"

[[allow]]
id = "wild-sub-covered"
host = "*.v1.example.org"
ports = [443]
why = "nested wildcard covered"

[[allow]]
id = "other-port-not-shadowed"
host = "api.example.org"
ports = [80]
why = "different port"

[[allow]]
id = "cidr-broad"
cidr = "198.51.100.0/24"
proto = "tcp"
why = "broad cidr"

[[allow]]
id = "cidr-different-proto-ok"
cidr = "198.51.100.4/32"
proto = "udp"
why = "different proto"

[[allow]]
id = "cidr-shadowed"
cidr = "198.51.100.5/32"
proto = "tcp"
why = "same proto narrower"

[[allow]]
id = "lb1"
loopback_port = 8080
why = "first"

[[allow]]
id = "lb2"
loopback_port = 8080
proto = "tcp"
why = "second"

[[allow]]
id = "ux1"
unix_path = "/tmp/test.sock"
why = "u1"

[[allow]]
id = "ux2"
unix_path = "/tmp//test.sock"
why = "u2"

[[scenario]]
name = "s"
run = ["true"]
expect = "declared"
"#,
        )
        .unwrap();

        let rep = lint_manifest(&m, &[receipt_using(vec!["wild-all"])]);
        let shadowed: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.code == "shadowed-rule")
            .filter_map(|f| f.rule_id.as_deref())
            .collect();
        assert_eq!(
            shadowed,
            vec![
                "sub-covered",
                "wild-sub-covered",
                "cidr-shadowed",
                "lb2",
                "ux2"
            ]
        );

        let unused: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.code == "unused-allow-rule")
            .filter_map(|f| f.rule_id.as_deref())
            .collect();
        assert!(unused.contains(&"sub-covered"));
        assert!(!unused.contains(&"wild-all"));
    }

    #[test]
    fn flags_declared_scenario_without_allow_rules() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[scenario]]
name = "need-allow"
run = ["true"]
expect = "declared"
"#,
        )
        .unwrap();
        let rep = lint_manifest(&m, &[]);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.code == "declared-without-allows"
                    && f.scenario.as_deref() == Some("need-allow"))
        );
    }

    #[test]
    fn host_pattern_covers_respects_boundaries_and_non_overlapping_wildcards() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "w1"
host = "*.example.org"
why = "wild"

[[allow]]
id = "w-same"
host = "*.example.org"
why = "exact duplicate wildcard is shadowed"

[[allow]]
id = "w-not-dot-boundary"
host = "*.notexample.org"
why = "lacks leading dot before example.org so not shadowed"

[[allow]]
id = "w-other"
host = "distinct.test.net"
why = "distinct host"

[[allow]]
id = "exact-upper"
host = "Case.Test.ORG"
why = "exact mixed case"

[[allow]]
id = "exact-shadowed"
host = "case.test.org."
why = "exact case-insensitive duplicate is shadowed"

[[allow]]
id = "exact-narrow"
host = "narrow.other.net"
why = "exact before wildcard"

[[allow]]
id = "wild-after-exact"
host = "*.other.net"
why = "wildcard after exact is not shadowed"

[[scenario]]
name = "s"
run = ["true"]
expect = "declared"
"#,
        )
        .unwrap();
        let rep = lint_manifest(&m, &[]);
        let shadowed: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.code == "shadowed-rule")
            .filter_map(|f| f.rule_id.as_deref())
            .collect();
        assert_eq!(shadowed, vec!["w-same", "exact-shadowed"]);

        let wild = AllowRule {
            id: "w".to_string(),
            host: Some("*.example.org".to_string()),
            cidr: None,
            unix_path: None,
            loopback_port: None,
            ports: None,
            proto: None,
            why: "w".to_string(),
        };
        assert!(!host_pattern_covers(
            &wild,
            "*.example.org",
            "*..example.org"
        ));
        assert!(host_pattern_covers(
            &wild,
            "*.example.org",
            "*.a.example.org"
        ));
    }
}
