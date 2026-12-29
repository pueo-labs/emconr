pub mod junit;
pub mod sarif;

pub use junit::format_check_junit;
pub use sarif::format_check_sarif;

use std::collections::BTreeSet;
use std::io::IsTerminal;

use crate::model::{
    DirectoryDiff, DirectoryVerification, EventKind, LintReport, LintSeverity, Receipt,
    ReceiptDiff, ReceiptVerification, Verdict, WorkflowStatus, format_allow_blocks_from_receipt,
};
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
    let sink_required = receipt.run.mode.iter().any(|m| m == "sink");
    let cov_failures = receipt.coverage.failure_reasons(sink_required);
    let coverage_label = if cov_failures.is_empty() {
        "active".to_string()
    } else {
        format!("incomplete ({})", cov_failures.join(", "))
    };
    out.push_str(&format!(
        "  verdict: {verdict_line}  coverage: {coverage_label}  process: {}\n",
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
        "process_vm_writev: {}\n",
        yes_no(report.process_vm_writev_supported)
    ));
    out.push_str(&format!(
        "ipv6 loopback: {}\n",
        yes_no(report.ipv6_loopback_available)
    ));
    out.push_str(&format!(
        "close_range: {}\n",
        yes_no(report.close_range_supported)
    ));
    out.push_str(&format!(
        "landlock abi: {}\n",
        report
            .landlock_abi
            .map_or_else(|| "unavailable".to_string(), |v| format!("v{v}"))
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
        yes_no(report.ready_for_sink)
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
        if ev.ppid.is_some() || ev.caller_module.is_some() {
            let ppid_s = ev
                .ppid
                .map_or_else(|| "unknown".to_string(), |p| p.to_string());
            let mod_s = ev.caller_module.as_deref().unwrap_or("unknown");
            out.push_str(&format!("  ppid: {ppid_s}  caller_module: {mod_s}\n"));
        }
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
    let mut attrs = BTreeSet::new();
    let mut saw_session_dbus = false;
    let mut saw_allowed_system_dbus = false;
    for ev in &receipt.events {
        if let Some(path) = &ev.unix_path {
            if path.contains("system_bus_socket")
                && ev.action == crate::model::EventAction::AllowedLocal
            {
                saw_allowed_system_dbus = true;
            } else if ev.kind == EventKind::LocalUnix
                && ((path.starts_with("/run/user/") && path.ends_with("/bus"))
                    || path.contains("/dbus/")
                    || path.contains("system_bus_socket"))
            {
                saw_session_dbus = true;
            }
        }
        if ev.kind.is_non_local() && (ev.ppid.is_some() || ev.caller_module.is_some()) {
            let ppid_s = ev.ppid.map_or_else(|| "?".to_string(), |p| p.to_string());
            let mod_s = ev.caller_module.as_deref().unwrap_or("unknown");
            attrs.insert(format!(
                "{} (pid={}, ppid={}, module={})",
                ev.comm, ev.pid, ppid_s, mod_s
            ));
        }
    }
    if !attrs.is_empty() {
        out.push_str("Process / Module Attribution:\n");
        for item in &attrs {
            out.push_str(&format!("  - {item}\n"));
        }
    }
    if saw_allowed_system_dbus {
        out.push_str(
            "Warning: subject connected to explicitly allowed system D-Bus socket; system D-Bus services (such as org.freedesktop.resolve1) can delegate egress outside the supervised tree.\n",
        );
    }
    if saw_session_dbus {
        out.push_str(
            "Warning: subject contacted a session D-Bus / portal socket; session D-Bus and desktop portal delegation remain a documented limit.\n",
        );
    }
    if !receipt.summary.undeclared.is_empty() {
        let suggestions = format_allow_blocks_from_receipt(receipt, true);
        if !suggestions.is_empty() {
            out.push_str("Suggested [[allow]] entries (review and replace TODO before adding to EGRESS.toml):\n");
            for block in suggestions {
                out.push_str(&block);
                out.push_str("\n\n");
            }
        }
    }
    out.push_str("Limits:\n");
    for lim in &receipt.limits {
        out.push_str(&format!("  - {lim}\n"));
    }
    Ok(out)
}

pub fn format_verify_text(v: &ReceiptVerification) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "receipt verification: {}\n",
        if v.valid { "VALID" } else { "INVALID" }
    ));
    for check in &v.checks {
        let status = if check.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!("  [{status}] {}: {}\n", check.name, check.detail));
    }
    for warn in &v.warnings {
        out.push_str(&format!("  [WARN] {warn}\n"));
    }
    out
}

pub fn format_dir_verify_text(v: &DirectoryVerification) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "receipt directory verification: {} ({} receipt(s) checked)\n",
        if v.valid { "VALID" } else { "INVALID" },
        v.receipts_checked
    ));
    for entry in &v.scenarios {
        let status = if entry.verification.valid {
            "VALID"
        } else {
            "INVALID"
        };
        out.push_str(&format!("  [{status}] scenario '{}'\n", entry.scenario));
        for check in &entry.verification.checks {
            if !check.passed {
                out.push_str(&format!("    [FAIL] {}: {}\n", check.name, check.detail));
            }
        }
        for warn in &entry.verification.warnings {
            out.push_str(&format!("    [WARN] {warn}\n"));
        }
    }
    for missing in &v.missing_scenarios {
        out.push_str(&format!(
            "  [FAIL] missing receipt for manifest scenario '{missing}'\n"
        ));
    }
    if v.receipts_checked == 0 {
        out.push_str("  [FAIL] receipt directory contains no receipt JSON files\n");
    }
    out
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

pub fn format_unused_rules_text(unused_rules: &[String]) -> String {
    if unused_rules.is_empty() {
        return String::new();
    }
    format!("unused [[allow]] rule(s): {}\n", unused_rules.join(", "))
}

pub fn format_unused_rules_markdown(unused_rules: &[String]) -> String {
    if unused_rules.is_empty() {
        return String::new();
    }
    let formatted: Vec<String> = unused_rules.iter().map(|id| format!("`{id}`")).collect();
    format!("\nUnused `[[allow]]` rules: {}\n", formatted.join(", "))
}

pub fn format_lint_text(report: &LintReport) -> String {
    let mut out = String::new();
    if report.errors == 0 && report.warnings == 0 {
        if report.info == 0 {
            out.push_str("manifest lint: OK (0 errors, 0 warnings)\n");
        } else {
            out.push_str(&format!(
                "manifest lint: OK (0 errors, 0 warnings, {} info)\n",
                report.info
            ));
        }
    } else {
        out.push_str(&format!(
            "manifest lint: {} error(s), {} warning(s), {} info\n",
            report.errors, report.warnings, report.info
        ));
    }
    for f in &report.findings {
        let level = match f.severity {
            LintSeverity::Error => "ERROR",
            LintSeverity::Warning => "WARN",
            LintSeverity::Info => "INFO",
        };
        let mut scope = String::new();
        if let Some(ref r) = f.rule_id {
            scope.push_str(&format!(" rule={r}"));
        }
        if let Some(ref s) = f.scenario {
            scope.push_str(&format!(" scenario={s}"));
        }
        out.push_str(&format!(
            "  [{level}] [{}]{}: {}\n",
            f.code, scope, f.message
        ));
    }
    out
}

pub fn format_dir_diff_text(dir_diff: &DirectoryDiff) -> String {
    let mut out = String::new();
    if dir_diff.entries.is_empty() {
        out.push_str("directory diff: no receipts found\n");
        return out;
    }
    for entry in &dir_diff.entries {
        match entry.status.as_str() {
            "added_scenario" => {
                let v = entry.new_verdict.map_or("unknown", Verdict::as_str);
                out.push_str(&format!("scenario {}: added ({v})\n", entry.scenario));
            }
            "removed_scenario" => {
                let v = entry.old_verdict.map_or("unknown", Verdict::as_str);
                out.push_str(&format!("scenario {}: removed ({v})\n", entry.scenario));
            }
            _ => {
                out.push_str(&format!("scenario {}:\n", entry.scenario));
                if let Some(ref d) = entry.diff {
                    for line in format_diff_text(d).lines() {
                        out.push_str(&format!("  {line}\n"));
                    }
                }
            }
        }
    }
    out
}

pub fn format_dir_diff_markdown(dir_diff: &DirectoryDiff) -> String {
    let mut out = String::new();
    out.push_str("### emconr directory receipt diff\n\n");
    out.push_str("| Scenario | Status | Verdict | Added | Vanished |\n");
    out.push_str("| --- | --- | --- | --- | --- |\n");
    for entry in &dir_diff.entries {
        let (verdict_col, added_col, vanished_col) = match entry.status.as_str() {
            "added_scenario" => (
                format!(
                    "`none` -> `{}`",
                    entry.new_verdict.map_or("unknown", Verdict::as_str)
                ),
                "-".to_string(),
                "-".to_string(),
            ),
            "removed_scenario" => (
                format!(
                    "`{}` -> `none`",
                    entry.old_verdict.map_or("unknown", Verdict::as_str)
                ),
                "-".to_string(),
                "-".to_string(),
            ),
            _ => match &entry.diff {
                Some(d) => (
                    format!(
                        "`{}` -> `{}`",
                        d.old_verdict.as_str(),
                        d.new_verdict.as_str()
                    ),
                    if d.added.is_empty() {
                        "none".to_string()
                    } else {
                        d.added
                            .iter()
                            .map(|x| format!("`{x}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    if d.vanished.is_empty() {
                        "none".to_string()
                    } else {
                        d.vanished
                            .iter()
                            .map(|x| format!("`{x}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                ),
                None => ("-".to_string(), "-".to_string(), "-".to_string()),
            },
        };
        out.push_str(&format!(
            "| `{}` | `{}` | {verdict_col} | {added_col} | {vanished_col} |\n",
            entry.scenario, entry.status
        ));
    }
    out
}
