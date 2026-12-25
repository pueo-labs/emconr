use std::collections::BTreeSet;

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
        assert_eq!(d_same.exit_code(), 0);

        let vanished = blank_receipt(Verdict::Silent, vec![]);
        let d_van = diff_receipts(&old, &vanished);
        assert_eq!(d_van.vanished, vec!["dns:old.example.org"]);
        assert_eq!(d_van.exit_code(), 0);

        let added = blank_receipt(
            Verdict::UndeclaredEgress,
            vec![dns_ev("old.example.org"), dns_ev("new.example.org")],
        );
        let d_add = diff_receipts(&old, &added);
        assert_eq!(d_add.added, vec!["dns:new.example.org"]);
        assert_eq!(d_add.exit_code(), 1);

        let inc = blank_receipt(Verdict::Inconclusive, vec![]);
        assert_eq!(diff_receipts(&old, &inc).exit_code(), 1);
    }
}
