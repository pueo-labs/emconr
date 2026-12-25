use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::event::{Event, EventKind};
use super::manifest::{Expect, Manifest, WorkflowExpect, parse_ip_str};
use super::{followed_by_dns_from_same_pid, is_fallback_resolver_socket};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Silent,
    MatchesDeclared,
    UndeclaredEgress,
    Inconclusive,
}

impl Verdict {
    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Silent | Verdict::MatchesDeclared => 0,
            Verdict::UndeclaredEgress => 1,
            Verdict::Inconclusive => 2,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Silent => "silent",
            Verdict::MatchesDeclared => "matches_declared",
            Verdict::UndeclaredEgress => "undeclared_egress",
            Verdict::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessCoverage {
    FullTree,
    ClientOnly,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowStatus {
    Passed,
    Failed,
    #[default]
    NotAsserted,
}

impl WorkflowStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkflowStatus::Passed => "passed",
            WorkflowStatus::Failed => "failed",
            WorkflowStatus::NotAsserted => "not_asserted",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathExercised {
    Intended,
    Fallback,
    Absent,
    #[default]
    NotAsserted,
}

impl PathExercised {
    pub fn as_str(self) -> &'static str {
        match self {
            PathExercised::Intended => "intended",
            PathExercised::Fallback => "fallback",
            PathExercised::Absent => "absent",
            PathExercised::NotAsserted => "not_asserted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowResult {
    pub status: WorkflowStatus,
    pub path_exercised: PathExercised,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unchanged_verified: Option<bool>,
    pub server_coverage_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_coverage_met: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl WorkflowResult {
    pub fn not_asserted() -> Self {
        Self {
            status: WorkflowStatus::NotAsserted,
            path_exercised: PathExercised::NotAsserted,
            witness: None,
            unchanged_verified: None,
            server_coverage_required: false,
            server_coverage_met: None,
            reason: None,
        }
    }
}

impl Default for WorkflowResult {
    fn default() -> Self {
        Self::not_asserted()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowObservations {
    pub subject_exit: Option<i32>,
    pub timed_out: bool,
    pub stdout_witness_matched: bool,
    pub stdout_fallback_matched: bool,
    pub witness_file_sha256: Option<String>,
    pub unchanged_results: Vec<(String, bool)>,
    pub process_coverage: ProcessCoverage,
    pub tree_loopback_listeners: usize,
    pub coverage_healthy: bool,
}

/// Evaluates workflow acceptance independently from the network observation
/// verdict. Never inspects or stores raw stdout payload bytes.
pub fn evaluate_workflow(
    expect: Option<&WorkflowExpect>,
    obs: &WorkflowObservations,
) -> WorkflowResult {
    let Some(wf) = expect else {
        return WorkflowResult::not_asserted();
    };

    let mut reasons = Vec::new();
    let mut witnesses = Vec::new();
    let mut fallback_detected = false;

    if let Some(codes) = &wf.expect_exit {
        let matched = obs.subject_exit.is_some_and(|c| codes.contains(&c));
        if !matched {
            reasons.push(format!(
                "subject exit {:?} did not match expected {:?}",
                obs.subject_exit, codes
            ));
        }
    }

    if wf.witness_file.is_some() {
        match &obs.witness_file_sha256 {
            Some(sha) => {
                let short: String = sha.chars().take(12).collect();
                witnesses.push(format!("file_present:{short}"));
            }
            None => {
                reasons.push("witness file missing or empty".to_string());
            }
        }
    }

    if wf.fallback_stdout.is_some() && obs.stdout_fallback_matched && !obs.stdout_witness_matched {
        fallback_detected = true;
        witnesses.push("stdout_fallback_matched".to_string());
        reasons.push("alternate fallback path exercised instead of intended path".to_string());
    }

    if wf.witness_stdout.is_some() {
        if obs.stdout_witness_matched {
            witnesses.push("stdout_witness_matched".to_string());
        } else if !fallback_detected {
            reasons.push("intended stdout witness was not observed".to_string());
        }
    }

    let unchanged_verified = if wf.unchanged_files.is_empty() {
        None
    } else {
        let mut all_ok = obs.unchanged_results.len() == wf.unchanged_files.len();
        for (path, ok) in &obs.unchanged_results {
            if !ok {
                all_ok = false;
                reasons.push(format!("unchanged file missing or modified: {path}"));
            }
        }
        if obs.unchanged_results.len() != wf.unchanged_files.len() {
            reasons.push("unchanged file verification set was incomplete".to_string());
        }
        Some(all_ok)
    };

    let server_coverage_met = if wf.require_server_coverage {
        if !obs.coverage_healthy {
            reasons.push(
                "scenario requires server coverage, but harness coverage is incomplete".to_string(),
            );
            Some(false)
        } else if obs.process_coverage == ProcessCoverage::ClientOnly {
            reasons.push(
                "scenario requires server coverage, but only client_only coverage was observed (outside-tree loopback listener)"
                    .to_string(),
            );
            Some(false)
        } else if obs.tree_loopback_listeners == 0 {
            reasons.push(
                "scenario requires server coverage, but no listener was started inside the observed subject tree"
                    .to_string(),
            );
            Some(false)
        } else {
            witnesses.push("tree_listener_observed".to_string());
            Some(true)
        }
    } else {
        None
    };

    let (status, path_exercised) = if fallback_detected {
        (WorkflowStatus::Failed, PathExercised::Fallback)
    } else if reasons.is_empty() {
        (WorkflowStatus::Passed, PathExercised::Intended)
    } else {
        (WorkflowStatus::Failed, PathExercised::Absent)
    };

    WorkflowResult {
        status,
        path_exercised,
        witness: if witnesses.is_empty() {
            None
        } else {
            Some(witnesses.join(", "))
        },
        unchanged_verified,
        server_coverage_required: wf.require_server_coverage,
        server_coverage_met,
        reason: if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        },
    }
}

/// Combined CI exit code across network observation and workflow acceptance.
/// Incomplete harness coverage (`inconclusive`) always exits 2 even if the
/// workflow acceptance predicate passed.
pub fn combined_exit_code(verdict: Verdict, workflow: &WorkflowResult) -> i32 {
    match verdict {
        Verdict::Inconclusive => 2,
        Verdict::UndeclaredEgress => 1,
        Verdict::Silent | Verdict::MatchesDeclared => {
            if workflow.status == WorkflowStatus::Failed {
                1
            } else {
                0
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub seccomp: String,
    pub io_uring: String,
    pub sink: String,
    pub canary: String,
    pub supervisor: String,
}

impl Coverage {
    /// Returns human-readable descriptors for every unhealthy coverage field,
    /// or an empty vector when harness coverage is complete.
    pub fn failure_reasons(&self, sink_required: bool) -> Vec<String> {
        let mut out = Vec::new();
        if self.seccomp != "active" {
            out.push(format!("seccomp={}", self.seccomp));
        }
        if self.io_uring != "blocked" {
            out.push(format!("io_uring={}", self.io_uring));
        }
        if sink_required && self.sink != "active" {
            out.push(format!("sink={}", self.sink));
        }
        if self.canary != "observed" {
            out.push(format!("canary={}", self.canary));
        }
        if self.supervisor != "healthy" {
            out.push(format!("supervisor={}", self.supervisor));
        }
        out
    }

    pub fn is_healthy(&self, sink_required: bool) -> bool {
        self.failure_reasons(sink_required).is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictEvaluation {
    pub verdict: Verdict,
    pub process_coverage: ProcessCoverage,
    pub attempts: usize,
    pub undeclared: Vec<String>,
    pub declared_used: Vec<String>,
    pub annotated_events: Vec<Event>,
}

/// Pure function evaluating events, coverage, manifest rules, and scenario
/// expectation. Never returns `silent` or `matches_declared` if harness
/// coverage is incomplete or any non-local attempt occurred under `silent`.
pub fn evaluate_verdict(
    events: &[Event],
    coverage: &Coverage,
    manifest: &Manifest,
    expect: Expect,
    sink_required: bool,
) -> VerdictEvaluation {
    let mut annotated = events.to_vec();
    let mut undeclared = BTreeSet::new();
    let mut declared_used = BTreeSet::new();
    let mut process_coverage = ProcessCoverage::FullTree;
    let mut attempts = 0usize;

    for idx in 0..annotated.len() {
        let ev_kind = annotated[idx].kind;
        if !ev_kind.is_non_local() {
            annotated[idx].declared = None;
            continue;
        }

        attempts += 1;
        let matched_rule_ids = match_event_rules(&annotated[idx], manifest);

        if let Some(first_id) = matched_rule_ids.first().cloned() {
            let target = annotated[idx].display_target();
            annotated[idx].declared = Some(first_id);
            for id in matched_rule_ids {
                declared_used.insert(id);
            }
            if ev_kind == EventKind::DelegatedLoopback {
                process_coverage = ProcessCoverage::ClientOnly;
            }
            if expect == Expect::Silent {
                undeclared.insert(target);
            }
            continue;
        }

        let target = annotated[idx].display_target();
        let ev_pid = annotated[idx].pid;
        let is_fallback_resolver = ev_kind == EventKind::DelegatedResolver
            && annotated[idx]
                .unix_path
                .as_deref()
                .is_some_and(is_fallback_resolver_socket);
        annotated[idx].declared = None;

        // In expect = "declared" only, refused fallback-capable resolver sockets
        // (systemd-resolved or nscd) do not add an extra undeclared failure if
        // the next non-fallback event from the same pid is a captured DNS query.
        if expect == Expect::Declared
            && is_fallback_resolver
            && followed_by_dns_from_same_pid(&annotated[idx + 1..], ev_pid)
        {
            continue;
        }

        undeclared.insert(target);
    }

    let verdict = if !coverage.is_healthy(sink_required) {
        Verdict::Inconclusive
    } else if attempts == 0 {
        Verdict::Silent
    } else if expect == Expect::Silent {
        Verdict::UndeclaredEgress
    } else if undeclared.is_empty() {
        Verdict::MatchesDeclared
    } else {
        Verdict::UndeclaredEgress
    };

    VerdictEvaluation {
        verdict,
        process_coverage,
        attempts,
        undeclared: undeclared.into_iter().collect(),
        declared_used: declared_used.into_iter().collect(),
        annotated_events: annotated,
    }
}

fn match_event_rules(ev: &Event, manifest: &Manifest) -> Vec<String> {
    let port = ev.dst.as_ref().map(|d| d.port);
    let proto = ev.proto.as_deref();
    let ip = ev.dst.as_ref().and_then(|d| parse_ip_str(&d.ip));

    if ev.kind == EventKind::Egress {
        let hosts = ev.observed_hosts();
        if !hosts.is_empty() {
            let mut matched_ids = Vec::new();
            for host in &hosts {
                let rule_id = manifest.allow.iter().find_map(|rule| {
                    if rule.matches_host(host) && rule.matches_port_and_proto(port, proto) {
                        Some(rule.id.clone())
                    } else if let (Some(host_ip), Some(dst_ip)) = (parse_ip_str(host), ip)
                        && host_ip == dst_ip
                        && rule.matches_ip(dst_ip)
                        && rule.matches_port_and_proto(port, proto)
                    {
                        Some(rule.id.clone())
                    } else {
                        None
                    }
                });
                match rule_id {
                    Some(id) => {
                        if !matched_ids.contains(&id) {
                            matched_ids.push(id);
                        }
                    }
                    None => return Vec::new(),
                }
            }
            return matched_ids;
        }
    }

    for rule in &manifest.allow {
        match ev.kind {
            EventKind::DnsQuery => {
                if let Some(name) = &ev.dns_name
                    && rule.matches_host(name)
                {
                    return vec![rule.id.clone()];
                }
            }
            EventKind::DelegatedResolver => {
                if let Some(path) = &ev.unix_path
                    && rule.matches_unix(path)
                {
                    return vec![rule.id.clone()];
                }
            }
            EventKind::DelegatedLoopback => {
                if let Some(p) = port
                    && rule.matches_loopback_port(p, proto)
                {
                    return vec![rule.id.clone()];
                }
                if let Some(addr) = ip
                    && rule.matches_ip(addr)
                    && rule.matches_port_and_proto(port, proto)
                {
                    return vec![rule.id.clone()];
                }
            }
            EventKind::NonLoopbackListen => {
                if let Some(addr) = ip
                    && rule.matches_ip(addr)
                    && rule.matches_port_and_proto(port, proto)
                {
                    return vec![rule.id.clone()];
                }
            }
            EventKind::Egress => {
                if let Some(addr) = ip
                    && rule.matches_ip(addr)
                    && rule.matches_port_and_proto(port, proto)
                {
                    return vec![rule.id.clone()];
                }
                if let Some(path) = &ev.unix_path
                    && rule.matches_unix(path)
                {
                    return vec![rule.id.clone()];
                }
            }
            EventKind::LocalUnix | EventKind::LocalLoopback => {}
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::{DstAddr, EventAction};
    use crate::model::manifest::RunMode;

    fn healthy_coverage() -> Coverage {
        Coverage {
            seccomp: "active".to_string(),
            io_uring: "blocked".to_string(),
            sink: "not_requested".to_string(),
            canary: "observed".to_string(),
            supervisor: "healthy".to_string(),
        }
    }

    fn base_event(seq: u64, kind: EventKind) -> Event {
        Event {
            seq,
            t_ms: 10,
            pid: 100,
            comm: "subj".to_string(),
            syscall: "connect".to_string(),
            kind,
            family: "inet".to_string(),
            proto: Some("tcp".to_string()),
            dst: None,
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
        }
    }

    #[test]
    fn false_pass_guard_unhealthy_coverage_is_always_inconclusive() {
        let m = Manifest::empty(RunMode::Seccomp, "60s".to_string());
        for (bad, expected_reason) in [
            (
                Coverage {
                    seccomp: "missing".to_string(),
                    ..healthy_coverage()
                },
                "seccomp=missing",
            ),
            (
                Coverage {
                    io_uring: "open".to_string(),
                    ..healthy_coverage()
                },
                "io_uring=open",
            ),
            (
                Coverage {
                    canary: "missed".to_string(),
                    ..healthy_coverage()
                },
                "canary=missed",
            ),
            (
                Coverage {
                    supervisor: "faulted".to_string(),
                    ..healthy_coverage()
                },
                "supervisor=faulted",
            ),
        ] {
            assert_eq!(bad.failure_reasons(false), vec![expected_reason]);
            let res = evaluate_verdict(&[], &bad, &m, Expect::Silent, false);
            assert_eq!(res.verdict, Verdict::Inconclusive);
            assert_eq!(res.verdict.exit_code(), 2);
        }

        assert!(healthy_coverage().failure_reasons(false).is_empty());
        assert_eq!(
            healthy_coverage().failure_reasons(true),
            vec!["sink=not_requested"]
        );
        let res = evaluate_verdict(&[], &healthy_coverage(), &m, Expect::Silent, true);
        assert_eq!(res.verdict, Verdict::Inconclusive);
    }

    #[test]
    fn silent_fails_even_on_declared_attempt() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "updates"
host = "updates.example.org"
ports = [443]
proto = "tcp"
why = "update check"
"#,
        )
        .unwrap();
        let mut ev = base_event(1, EventKind::DnsQuery);
        ev.proto = Some("udp".to_string());
        ev.dns_name = Some("updates.example.org".to_string());
        ev.dst = Some(DstAddr {
            ip: "127.0.0.53".to_string(),
            port: 53,
        });
        let res = evaluate_verdict(&[ev], &healthy_coverage(), &m, Expect::Silent, false);
        assert_eq!(res.verdict, Verdict::UndeclaredEgress);
        assert_eq!(res.verdict.exit_code(), 1);
    }

    #[test]
    fn resolver_refusal_never_silent_and_allows_declared_dns_fallback() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "updates"
host = "updates.example.org"
ports = [443]
proto = "tcp"
why = "update check"
"#,
        )
        .unwrap();

        let mut r = base_event(1, EventKind::DelegatedResolver);
        r.family = "unix".to_string();
        r.proto = None;
        r.unix_path = Some("/run/systemd/resolve/io.systemd.Resolve".to_string());

        // Under expect = "silent", resolver refusal is undeclared egress.
        let s = evaluate_verdict(
            std::slice::from_ref(&r),
            &healthy_coverage(),
            &m,
            Expect::Silent,
            false,
        );
        assert_eq!(s.verdict, Verdict::UndeclaredEgress);

        // Under expect = "declared" without fallback DNS query, still undeclared.
        let d_alone = evaluate_verdict(
            std::slice::from_ref(&r),
            &healthy_coverage(),
            &m,
            Expect::Declared,
            false,
        );
        assert_eq!(d_alone.verdict, Verdict::UndeclaredEgress);

        // With fallback DNS query for declared host from same pid, matches_declared.
        let mut q = base_event(2, EventKind::DnsQuery);
        q.proto = Some("udp".to_string());
        q.dns_name = Some("updates.example.org".to_string());
        q.dst = Some(DstAddr {
            ip: "127.0.0.53".to_string(),
            port: 53,
        });
        let d_fb = evaluate_verdict(
            &[r, q.clone()],
            &healthy_coverage(),
            &m,
            Expect::Declared,
            false,
        );
        assert_eq!(d_fb.verdict, Verdict::MatchesDeclared);

        // Avahi refusal is never exempted by fallback.
        let mut avahi = base_event(1, EventKind::DelegatedResolver);
        avahi.family = "unix".to_string();
        avahi.proto = None;
        avahi.unix_path = Some("/run/avahi-daemon/socket".to_string());
        let d_avahi = evaluate_verdict(
            &[avahi, q],
            &healthy_coverage(),
            &m,
            Expect::Declared,
            false,
        );
        assert_eq!(d_avahi.verdict, Verdict::UndeclaredEgress);
    }

    #[test]
    fn declared_outside_loopback_sets_client_only_coverage() {
        let m = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "local-stub"
loopback_port = 8765
proto = "tcp"
why = "pre-existing synthetic test stub"
"#,
        )
        .unwrap();
        let mut ev = base_event(1, EventKind::DelegatedLoopback);
        ev.dst = Some(DstAddr {
            ip: "127.0.0.1".to_string(),
            port: 8765,
        });
        let res = evaluate_verdict(&[ev], &healthy_coverage(), &m, Expect::Declared, false);
        assert_eq!(res.verdict, Verdict::MatchesDeclared);
        assert_eq!(res.process_coverage, ProcessCoverage::ClientOnly);
    }

    #[test]
    fn verdict_workflow_and_path_status_as_str_match_expected() {
        assert_eq!(Verdict::Silent.as_str(), "silent");
        assert_eq!(Verdict::MatchesDeclared.as_str(), "matches_declared");
        assert_eq!(Verdict::UndeclaredEgress.as_str(), "undeclared_egress");
        assert_eq!(Verdict::Inconclusive.as_str(), "inconclusive");

        assert_eq!(WorkflowStatus::Passed.as_str(), "passed");
        assert_eq!(WorkflowStatus::Failed.as_str(), "failed");
        assert_eq!(WorkflowStatus::NotAsserted.as_str(), "not_asserted");

        assert_eq!(PathExercised::Intended.as_str(), "intended");
        assert_eq!(PathExercised::Fallback.as_str(), "fallback");
        assert_eq!(PathExercised::Absent.as_str(), "absent");
        assert_eq!(PathExercised::NotAsserted.as_str(), "not_asserted");
    }

    #[test]
    fn evaluate_workflow_and_combined_exit_code_cover_all_guards() {
        let base_obs = WorkflowObservations {
            subject_exit: Some(0),
            timed_out: false,
            stdout_witness_matched: true,
            stdout_fallback_matched: false,
            witness_file_sha256: Some("0123456789abcdef".to_string()),
            unchanged_results: vec![("keep.txt".to_string(), true)],
            process_coverage: ProcessCoverage::FullTree,
            tree_loopback_listeners: 1,
            coverage_healthy: true,
        };

        // None -> not asserted, exit follows network verdict.
        let none_wf = evaluate_workflow(None, &base_obs);
        assert_eq!(none_wf.status, WorkflowStatus::NotAsserted);
        assert_eq!(none_wf.path_exercised, PathExercised::NotAsserted);
        assert_eq!(combined_exit_code(Verdict::Silent, &none_wf), 0);
        assert_eq!(combined_exit_code(Verdict::MatchesDeclared, &none_wf), 0);
        assert_eq!(combined_exit_code(Verdict::UndeclaredEgress, &none_wf), 1);
        assert_eq!(combined_exit_code(Verdict::Inconclusive, &none_wf), 2);

        let full_wf = WorkflowExpect {
            expect_exit: Some(vec![0]),
            witness_file: Some("out.bin".to_string()),
            witness_stdout: Some("OK".to_string()),
            fallback_stdout: Some("FALLBACK".to_string()),
            unchanged_files: vec!["keep.txt".to_string()],
            require_server_coverage: true,
        };
        let passed = evaluate_workflow(Some(&full_wf), &base_obs);
        assert_eq!(passed.status, WorkflowStatus::Passed);
        assert_eq!(passed.path_exercised, PathExercised::Intended);
        assert_eq!(passed.unchanged_verified, Some(true));
        assert_eq!(passed.server_coverage_met, Some(true));
        assert!(passed.reason.is_none());
        assert_eq!(combined_exit_code(Verdict::Silent, &passed), 0);
        assert_eq!(combined_exit_code(Verdict::Inconclusive, &passed), 2);
        assert_eq!(combined_exit_code(Verdict::UndeclaredEgress, &passed), 1);

        // Both witness and fallback matching does not misclassify as fallback.
        let both_stdout = WorkflowObservations {
            stdout_fallback_matched: true,
            ..base_obs.clone()
        };
        let both_res = evaluate_workflow(Some(&full_wf), &both_stdout);
        assert_eq!(both_res.status, WorkflowStatus::Passed);
        assert_eq!(both_res.path_exercised, PathExercised::Intended);

        // Fallback alone without intended witness triggers Fallback failure.
        let fb_obs = WorkflowObservations {
            stdout_witness_matched: false,
            stdout_fallback_matched: true,
            ..base_obs.clone()
        };
        let fb_res = evaluate_workflow(Some(&full_wf), &fb_obs);
        assert_eq!(fb_res.status, WorkflowStatus::Failed);
        assert_eq!(fb_res.path_exercised, PathExercised::Fallback);
        assert!(
            fb_res
                .witness
                .as_deref()
                .is_some_and(|w| w.contains("stdout_fallback_matched"))
        );
        assert!(
            fb_res
                .reason
                .as_deref()
                .is_some_and(|r| !r.contains("intended stdout witness was not observed"))
        );
        assert_eq!(combined_exit_code(Verdict::Silent, &fb_res), 1);

        // Missing intended witness without fallback reports Absent + witness reason.
        let absent_obs = WorkflowObservations {
            stdout_witness_matched: false,
            stdout_fallback_matched: false,
            witness_file_sha256: None,
            subject_exit: Some(7),
            ..base_obs.clone()
        };
        let absent_res = evaluate_workflow(Some(&full_wf), &absent_obs);
        assert_eq!(absent_res.status, WorkflowStatus::Failed);
        assert_eq!(absent_res.path_exercised, PathExercised::Absent);
        let r = absent_res.reason.as_deref().unwrap_or("");
        assert!(r.contains("intended stdout witness was not observed"));
        assert!(r.contains("witness file missing or empty"));
        assert!(r.contains("did not match expected"));

        // Unchanged file mismatch, empty results, and incomplete set.
        let bad_unchanged = WorkflowObservations {
            unchanged_results: vec![("keep.txt".to_string(), false)],
            ..base_obs.clone()
        };
        assert_eq!(
            evaluate_workflow(Some(&full_wf), &bad_unchanged).unchanged_verified,
            Some(false)
        );
        let empty_unchanged = WorkflowObservations {
            unchanged_results: vec![],
            ..base_obs.clone()
        };
        let emp_res = evaluate_workflow(Some(&full_wf), &empty_unchanged);
        assert_eq!(emp_res.unchanged_verified, Some(false));
        assert!(
            emp_res
                .reason
                .as_deref()
                .is_some_and(|s| s.contains("incomplete"))
        );

        // Server coverage guards: unhealthy coverage, client_only, zero listeners.
        for bad_cov in [
            WorkflowObservations {
                coverage_healthy: false,
                ..base_obs.clone()
            },
            WorkflowObservations {
                process_coverage: ProcessCoverage::ClientOnly,
                ..base_obs.clone()
            },
            WorkflowObservations {
                tree_loopback_listeners: 0,
                ..base_obs
            },
        ] {
            let res = evaluate_workflow(Some(&full_wf), &bad_cov);
            assert_eq!(res.status, WorkflowStatus::Failed);
            assert_eq!(res.server_coverage_met, Some(false));
        }
    }
}
