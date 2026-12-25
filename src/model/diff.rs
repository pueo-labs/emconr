use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::event::{Event, EventKind};
use super::normalize_unix_path;
use super::receipt::Receipt;
use super::verdict::{ProcessCoverage, Verdict, WorkflowStatus};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptDiff {
    pub old_verdict: Verdict,
    pub new_verdict: Verdict,
    pub old_process_coverage: ProcessCoverage,
    pub new_process_coverage: ProcessCoverage,
    pub old_workflow_status: WorkflowStatus,
    pub new_workflow_status: WorkflowStatus,
    pub added: Vec<String>,
    pub vanished: Vec<String>,
    pub unchanged: Vec<String>,
    pub verdict_changed: bool,
}

impl ReceiptDiff {
    /// Exits 1 when new destinations appeared or when a previously clean run
    /// regressed to `undeclared_egress` or `inconclusive`. Vanished
    /// destinations return 0 and are highlighted for pruning.
    pub fn exit_code(&self) -> i32 {
        let old_clean = matches!(self.old_verdict, Verdict::Silent | Verdict::MatchesDeclared);
        let new_bad = matches!(
            self.new_verdict,
            Verdict::UndeclaredEgress | Verdict::Inconclusive
        );
        if !self.added.is_empty() || (old_clean && new_bad) {
            1
        } else {
            0
        }
    }
}

/// Computes canonical destination differences between two local receipts.
pub fn diff_receipts(old: &Receipt, new: &Receipt) -> ReceiptDiff {
    let old_set = extract_destinations(&old.events);
    let new_set = extract_destinations(&new.events);

    let added: Vec<String> = new_set.difference(&old_set).cloned().collect();
    let vanished: Vec<String> = old_set.difference(&new_set).cloned().collect();
    let unchanged: Vec<String> = old_set.intersection(&new_set).cloned().collect();

    ReceiptDiff {
        old_verdict: old.verdict,
        new_verdict: new.verdict,
        old_process_coverage: old.process_coverage,
        new_process_coverage: new.process_coverage,
        old_workflow_status: old.workflow.status,
        new_workflow_status: new.workflow.status,
        added,
        vanished,
        unchanged,
        verdict_changed: old.verdict != new.verdict,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioDiffEntry {
    pub scenario: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<ReceiptDiff>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_verdict: Option<Verdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_verdict: Option<Verdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryDiff {
    pub entries: Vec<ScenarioDiffEntry>,
    pub added_scenarios: Vec<String>,
    pub removed_scenarios: Vec<String>,
}

impl DirectoryDiff {
    /// Exits 1 if any shared scenario regressed or added destinations, or if
    /// any newly added scenario ended `undeclared_egress` or `inconclusive`.
    pub fn exit_code(&self) -> i32 {
        for entry in &self.entries {
            if let Some(ref d) = entry.diff
                && d.exit_code() != 0
            {
                return 1;
            }
            if entry.status == "added_scenario"
                && matches!(
                    entry.new_verdict,
                    Some(Verdict::UndeclaredEgress | Verdict::Inconclusive)
                )
            {
                return 1;
            }
        }
        0
    }
}

/// Compares matched scenario receipts across two directory snapshots.
pub fn diff_receipt_maps(
    old: &BTreeMap<String, Receipt>,
    new: &BTreeMap<String, Receipt>,
) -> DirectoryDiff {
    let mut all_names = BTreeSet::new();
    all_names.extend(old.keys().cloned());
    all_names.extend(new.keys().cloned());

    let mut entries = Vec::new();
    let mut added_scenarios = Vec::new();
    let mut removed_scenarios = Vec::new();

    for name in all_names {
        match (old.get(&name), new.get(&name)) {
            (Some(o), Some(n)) => {
                let d = diff_receipts(o, n);
                let unchanged = d.added.is_empty() && d.vanished.is_empty() && !d.verdict_changed;
                entries.push(ScenarioDiffEntry {
                    scenario: name,
                    status: if unchanged { "unchanged" } else { "changed" }.to_string(),
                    diff: Some(d),
                    old_verdict: None,
                    new_verdict: None,
                });
            }
            (None, Some(n)) => {
                added_scenarios.push(name.clone());
                entries.push(ScenarioDiffEntry {
                    scenario: name,
                    status: "added_scenario".to_string(),
                    diff: None,
                    old_verdict: None,
                    new_verdict: Some(n.verdict),
                });
            }
            (Some(o), None) => {
                removed_scenarios.push(name.clone());
                entries.push(ScenarioDiffEntry {
                    scenario: name,
                    status: "removed_scenario".to_string(),
                    diff: None,
                    old_verdict: Some(o.verdict),
                    new_verdict: None,
                });
            }
            (None, None) => {}
        }
    }

    DirectoryDiff {
        entries,
        added_scenarios,
        removed_scenarios,
    }
}

fn extract_destinations(events: &[Event]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for ev in events {
        if !ev.kind.is_non_local() {
            continue;
        }
        let proto = ev.proto.as_deref().unwrap_or("any").to_ascii_lowercase();
        let key = match ev.kind {
            EventKind::DnsQuery => {
                if let Some(name) = &ev.dns_name {
                    format!("dns:{}", name.trim_end_matches('.').to_ascii_lowercase())
                } else if let Some(dst) = &ev.dst {
                    format!("ip:{proto}:{}:{}", dst.ip, dst.port)
                } else {
                    continue;
                }
            }
            EventKind::DelegatedResolver => {
                if let Some(path) = &ev.unix_path {
                    format!("unix:{}", normalize_unix_path(path))
                } else {
                    continue;
                }
            }
            EventKind::DelegatedLoopback => {
                if let Some(dst) = &ev.dst {
                    format!("loopback:{proto}:{}", dst.port)
                } else {
                    continue;
                }
            }
            EventKind::NonLoopbackListen => {
                if let Some(dst) = &ev.dst {
                    format!("listen:{proto}:{}:{}", dst.ip, dst.port)
                } else {
                    continue;
                }
            }
            EventKind::Egress => {
                let hosts = ev.observed_hosts();
                if !hosts.is_empty() {
                    let port = ev.dst.as_ref().map_or(0, |d| d.port);
                    for name in hosts {
                        out.insert(format!(
                            "host:{proto}:{}:{port}",
                            name.trim_end_matches('.').to_ascii_lowercase()
                        ));
                    }
                    continue;
                } else if let Some(dst) = &ev.dst {
                    format!("ip:{proto}:{}:{}", dst.ip, dst.port)
                } else if let Some(path) = &ev.unix_path {
                    format!("unix:{}", normalize_unix_path(path))
                } else {
                    continue;
                }
            }
            EventKind::LocalUnix | EventKind::LocalLoopback => continue,
        };
        out.insert(key);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::{DstAddr, EventAction};
    use crate::model::receipt::{
        ArgvField, EnvironmentInfo, Receipt, RunInfo, SubjectInfo, SummaryInfo, ToolInfo,
    };
    use crate::model::verdict::{Coverage, WorkflowResult};

    fn blank_receipt(verdict: Verdict, events: Vec<Event>) -> Receipt {
        Receipt {
            schema: "emconr.receipt/v1".to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: None,
                started_at: "2026-12-23T00:00:00Z".to_string(),
                duration_ms: 10,
                mode: vec!["seccomp".to_string()],
                kernel: "7.3.10".to_string(),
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
                names_set: Vec::new(),
                names_removed: Vec::new(),
            },
            coverage: Coverage {
                seccomp: "active".to_string(),
                io_uring: "blocked".to_string(),
                sink: "not_requested".to_string(),
                canary: "observed".to_string(),
                supervisor: "healthy".to_string(),
            },
            process_coverage: ProcessCoverage::FullTree,
            events,
            fake_ip_map: Vec::new(),
            summary: SummaryInfo {
                attempts: 0,
                undeclared: Vec::new(),
                declared_used: Vec::new(),
            },
            verdict,
            workflow: WorkflowResult::not_asserted(),
            limits: Vec::new(),
        }
    }

    fn dns_ev(name: &str) -> Event {
        Event {
            seq: 1,
            t_ms: 1,
            pid: 1,
            comm: "app".to_string(),
            syscall: "sendto".to_string(),
            kind: EventKind::DnsQuery,
            family: "inet".to_string(),
            proto: Some("udp".to_string()),
            dst: Some(DstAddr {
                ip: "127.0.0.53".to_string(),
                port: 53,
            }),
            dns_name: Some(name.to_string()),
            qtype: Some(1),
            sni: None,
            http_host: None,
            unix_path: None,
            bytes: Some(30),
            tree_owned: None,
            ppid: None,
            caller_module: None,
            action: EventAction::Faked,
            declared: None,
        }
    }

    #[test]
    fn detects_added_vanished_and_regression_exit_codes() {
        let old = blank_receipt(Verdict::MatchesDeclared, vec![dns_ev("old.example.org")]);
        let same = blank_receipt(Verdict::MatchesDeclared, vec![dns_ev("OLD.example.org.")]);
        let d_same = diff_receipts(&old, &same);
        assert!(d_same.added.is_empty());
        assert!(d_same.vanished.is_empty());
        assert!(!d_same.verdict_changed);
        assert_eq!(d_same.exit_code(), 0);

        let vanished = blank_receipt(Verdict::Silent, vec![]);
        let d_van = diff_receipts(&old, &vanished);
        assert_eq!(d_van.vanished, vec!["dns:old.example.org"]);
        assert!(d_van.verdict_changed);
        assert_eq!(d_van.exit_code(), 0);

        let added = blank_receipt(
            Verdict::UndeclaredEgress,
            vec![dns_ev("old.example.org"), dns_ev("new.example.org")],
        );
        let d_add = diff_receipts(&old, &added);
        assert_eq!(d_add.added, vec!["dns:new.example.org"]);
        assert!(d_add.verdict_changed);
        assert_eq!(d_add.exit_code(), 1);

        let inc = blank_receipt(Verdict::Inconclusive, vec![]);
        assert_eq!(diff_receipts(&old, &inc).exit_code(), 1);

        let mut lit_ev = dns_ev("ignored");
        lit_ev.kind = EventKind::Egress;
        lit_ev.proto = Some("tcp".to_string());
        lit_ev.dns_name = None;
        lit_ev.dst = Some(DstAddr {
            ip: "203.0.113.5".to_string(),
            port: 443,
        });
        let lit_r = blank_receipt(Verdict::UndeclaredEgress, vec![lit_ev]);
        let d_lit = diff_receipts(&vanished, &lit_r);
        assert_eq!(d_lit.added, vec!["ip:tcp:203.0.113.5:443"]);
    }

    #[test]
    fn diffs_directory_receipt_maps_across_added_removed_and_changed() {
        let mut old = BTreeMap::new();
        old.insert(
            "unchanged".to_string(),
            blank_receipt(Verdict::Silent, vec![]),
        );
        old.insert(
            "verdict-only".to_string(),
            blank_receipt(Verdict::Silent, vec![]),
        );
        old.insert(
            "pruned".to_string(),
            blank_receipt(Verdict::MatchesDeclared, vec![dns_ev("old.example.org")]),
        );
        old.insert(
            "removed".to_string(),
            blank_receipt(Verdict::Silent, vec![]),
        );

        let mut new = BTreeMap::new();
        new.insert(
            "unchanged".to_string(),
            blank_receipt(Verdict::Silent, vec![]),
        );
        new.insert(
            "verdict-only".to_string(),
            blank_receipt(Verdict::MatchesDeclared, vec![]),
        );
        new.insert("pruned".to_string(), blank_receipt(Verdict::Silent, vec![]));
        new.insert(
            "added-ok".to_string(),
            blank_receipt(Verdict::Silent, vec![]),
        );

        let dir_diff = diff_receipt_maps(&old, &new);
        assert_eq!(dir_diff.added_scenarios, vec!["added-ok"]);
        assert_eq!(dir_diff.removed_scenarios, vec!["removed"]);
        let by_name: BTreeMap<_, _> = dir_diff
            .entries
            .iter()
            .map(|e| (e.scenario.as_str(), e.status.as_str()))
            .collect();
        assert_eq!(by_name["unchanged"], "unchanged");
        assert_eq!(by_name["verdict-only"], "changed");
        assert_eq!(by_name["pruned"], "changed");
        assert_eq!(by_name["added-ok"], "added_scenario");
        assert_eq!(by_name["removed"], "removed_scenario");
        assert_eq!(dir_diff.exit_code(), 0);

        let mut new_bad = new.clone();
        new_bad.insert(
            "added-bad".to_string(),
            blank_receipt(Verdict::UndeclaredEgress, vec![dns_ev("bad.example.org")]),
        );
        let dir_diff_bad = diff_receipt_maps(&old, &new_bad);
        assert_eq!(dir_diff_bad.exit_code(), 1);
    }
}
