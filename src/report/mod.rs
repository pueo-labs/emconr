use std::io::IsTerminal;

use crate::model::{EventKind, Receipt, ReceiptDiff, Verdict, WorkflowStatus};
use crate::supervise::doctor::DoctorReport;

pub fn should_use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

pub fn format_receipt_text(receipt: &Receipt, use_color: bool) -> String {
    let (green, amber, red, dim, reset) = if use_color {
        ("\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let subj = receipt
        .subject
        .name
        .as_deref()
        .unwrap_or(&receipt.subject.path);
    let sha_short: String = receipt.subject.sha256.chars().take(12).collect();
    let modes = receipt.run.mode.join("+");
    let dur_s = receipt.run.duration_ms as f64 / 1000.0;

    let mut out = String::new();
    out.push_str(&format!(
        "{green}EMCON REPORT{reset}  {subj}  sha256:{sha_short}  {dur_s:.3}s  mode: {modes}\n"
    ));

    for ev in &receipt.events {
        if !ev.kind.is_non_local() {
            continue;
        }
        let kind_label = match ev.kind {
            EventKind::DnsQuery => "DNS",
            EventKind::DelegatedResolver => "RESOLV",
            EventKind::DelegatedLoopback => "LOOPBACK",
            EventKind::NonLoopbackListen => "LISTEN",
            EventKind::Egress => match ev.action {
                crate::model::EventAction::Sunk => "SUNK",
                _ => "EGRESS",
            },
            EventKind::LocalUnix | EventKind::LocalLoopback => "LOCAL",
        };
        let proto_port = match (&ev.proto, &ev.dst) {
            (Some(p), Some(d)) => format!("{p} :{}", d.port),
            (Some(p), None) => p.clone(),
            (None, Some(d)) => format!(":{}", d.port),
            (None, None) => ev.family.clone(),
        };
        let target = ev.display_target();
        let status = match &ev.declared {
            Some(id) => format!("{green}declared ({id}){reset}"),
            None => format!("{red}undeclared{reset}"),
        };
        out.push_str(&format!(
            "  {kind_label:<8}  {proto_port:<10}  {target:<38}  {status}\n"
        ));
    }

    let verdict_line = match receipt.verdict {
        Verdict::Silent => format!("{green}SILENT{reset}"),
        Verdict::MatchesDeclared => {
            format!(
                "{green}MATCHES DECLARED{reset} ({} rule(s))",
                receipt.summary.declared_used.len()
            )
        }
        Verdict::UndeclaredEgress => format!(
            "{red}UNDECLARED EGRESS{reset} ({} target(s))",
            receipt.summary.undeclared.len()
        ),
        Verdict::Inconclusive => format!("{amber}INCONCLUSIVE{reset}"),
    };
    out.push_str(&format!(
        "  verdict: {verdict_line}  coverage: {}  process: {}\n",
        receipt.coverage.seccomp,
        match receipt.process_coverage {
            crate::model::ProcessCoverage::FullTree => "full_tree",
            crate::model::ProcessCoverage::ClientOnly => "client_only",
        }
    ));
    if receipt.workflow.status != WorkflowStatus::NotAsserted {
        let wf_color = match receipt.workflow.status {
            WorkflowStatus::Passed => green,
            WorkflowStatus::Failed => red,
            WorkflowStatus::NotAsserted => dim,
        };
        let mut extra = String::new();
        if receipt.workflow.server_coverage_required {
            let met = match receipt.workflow.server_coverage_met {
                Some(true) => "met",
                Some(false) => "not_met",
                None => "unknown",
            };
            extra.push_str(&format!("  server_coverage: {met}"));
        }
        if let Some(reason) = &receipt.workflow.reason {
            extra.push_str(&format!("  reason: {reason}"));
        }
        out.push_str(&format!(
            "  workflow: {wf_color}{}{reset}  path: {}{extra}\n",
            receipt.workflow.status.as_str(),
            receipt.workflow.path_exercised.as_str(),
        ));
    }
    if !receipt.environment.names_removed.is_empty() {
        out.push_str(&format!(
            "  {dim}ci markers removed: {}{reset}\n",
            receipt.environment.names_removed.join(", ")
        ));
    }
    if let Some(code) = receipt.run.subject_exit {
        out.push_str(&format!("  {dim}subject exit: {code}{reset}\n"));
    }
    out
}

pub fn format_doctor_text(report: &DoctorReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("kernel: {}\n", report.kernel));
    out.push_str(&format!("arch: {}\n", report.arch));
    out.push_str(&format!("seccomp: {}\n", yes_no(report.seccomp_available)));
    out.push_str(&format!(
        "seccomp new_listener: {}\n",
        yes_no(report.new_listener_supported)
    ));
    out.push_str(&format!(
        "seccomp wait_killable_recv: {}\n",
        yes_no(report.wait_killable_recv_supported)
    ));
    out.push_str(&format!(
        "pidfd_getfd: {}\n",
        yes_no(report.pidfd_getfd_supported)
    ));
    out.push_str(&format!(
        "yama ptrace_scope: {}\n",
        report
            .yama_ptrace_scope
            .map_or_else(|| "unavailable".to_string(), |v| v.to_string())
    ));
    out.push_str(&format!(
        "user namespace (unshare -Urn): {}\n",
        yes_no(report.userns_available)
    ));
    out.push_str(&format!(
        "/dev/net/tun: {}\n",
        yes_no(report.tun_device_exists)
    ));
    out.push_str(&format!(
        "apparmor_restrict_unprivileged_userns: {}\n",
        report
            .apparmor_restrict_unprivileged_userns
            .map_or_else(|| "not present".to_string(), |v| v.to_string())
    ));
    out.push_str(&format!(
        "io_uring blocked: {}\n",
        yes_no(report.io_uring_blocked)
    ));
    out.push_str(&format!(
        "canary self-test: {} ({})\n",
        if report.canary_observed {
            "PASS"
        } else {
            "FAIL"
        },
        report.canary_detail
    ));
    out.push_str(&format!(
        "ready for seccomp mode: {}\n",
        yes_no(report.ready_for_seccomp)
    ));
    out.push_str(&format!(
        "ready for unprivileged sink mode: {}\n",
        yes_no(report.ready_for_seccomp)
    ));
    out
}

pub fn format_explain_event(receipt: &Receipt, event_seq: Option<u64>) -> Result<String, String> {
    if let Some(seq) = event_seq {
        let ev = receipt
            .events
            .iter()
            .find(|e| e.seq == seq)
            .ok_or_else(|| format!("event seq {seq} not found in receipt"))?;
        let mut out = String::new();
        out.push_str(&format!(
            "Event #{seq} at {}ms by {} (pid {})\n",
            ev.t_ms, ev.comm, ev.pid
        ));
        out.push_str(&format!(
            "  syscall: {}  kind: {:?}  action: {:?}\n",
            ev.syscall, ev.kind, ev.action
        ));
        out.push_str(&format!("  target: {}\n", ev.display_target()));
        if let Some(id) = &ev.declared {
            out.push_str(&format!("  status: matched allow rule '{id}'\n"));
        } else if ev.kind.is_non_local() {
            out.push_str("  status: undeclared egress attempt\n");
        } else {
            out.push_str("  status: allowed local activity\n");
        }
        return Ok(out);
    }

    let mut out = format_receipt_text(receipt, false);
    out.push_str("Limits:\n");
    for lim in &receipt.limits {
        out.push_str(&format!("  - {lim}\n"));
    }
    Ok(out)
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

pub fn format_diff_text(diff: &ReceiptDiff) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "verdict: {} -> {}\n",
        diff.old_verdict.as_str(),
        diff.new_verdict.as_str()
    ));
    out.push_str(&format!(
        "workflow: {} -> {}\n",
        diff.old_workflow_status.as_str(),
        diff.new_workflow_status.as_str()
    ));
    if diff.added.is_empty() && diff.vanished.is_empty() {
        out.push_str("destinations: unchanged\n");
        return out;
    }
    if !diff.added.is_empty() {
        out.push_str("added destinations:\n");
        for d in &diff.added {
            out.push_str(&format!("  + {d}\n"));
        }
    }
    if !diff.vanished.is_empty() {
        out.push_str("vanished destinations (candidates to prune from EGRESS.toml):\n");
        for d in &diff.vanished {
            out.push_str(&format!("  - {d}\n"));
        }
    }
    out
}

pub fn format_diff_markdown(diff: &ReceiptDiff) -> String {
    let mut out = String::new();
    out.push_str("### emconr receipt diff\n\n");
    out.push_str("| Field | Before | After |\n");
    out.push_str("| --- | --- | --- |\n");
    out.push_str(&format!(
        "| Verdict | `{}` | `{}` |\n",
        diff.old_verdict.as_str(),
        diff.new_verdict.as_str()
    ));
    out.push_str(&format!(
        "| Workflow | `{}` | `{}` |\n",
        diff.old_workflow_status.as_str(),
        diff.new_workflow_status.as_str()
    ));
    out.push_str(&format!(
        "| Added | - | {} |\n",
        if diff.added.is_empty() {
            "none".to_string()
        } else {
            diff.added
                .iter()
                .map(|d| format!("`{d}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    out.push_str(&format!(
        "| Vanished | {} | - |\n",
        if diff.vanished.is_empty() {
            "none".to_string()
        } else {
            diff.vanished
                .iter()
                .map(|d| format!("`{d}`"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));
    out
}

pub fn format_check_markdown(receipts: &[Receipt]) -> String {
    let mut out = String::new();
    out.push_str("### emconr check summary\n\n");
    out.push_str("| Scenario | Verdict | Workflow | Process | Attempts | Undeclared |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- |\n");
    for r in receipts {
        let scenario = r.run.scenario.as_deref().unwrap_or("-");
        let process = match r.process_coverage {
            crate::model::ProcessCoverage::FullTree => "full_tree",
            crate::model::ProcessCoverage::ClientOnly => "client_only",
        };
        let undeclared = if r.summary.undeclared.is_empty() {
            "none".to_string()
        } else {
            r.summary
                .undeclared
                .iter()
                .map(|u| format!("`{u}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "| `{scenario}` | `{}` | `{}` | `{process}` | {} | {undeclared} |\n",
            r.verdict.as_str(),
            r.workflow.status.as_str(),
            r.summary.attempts,
        ));
    }
    out
}
