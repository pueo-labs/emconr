use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use super::event::EventKind;
use super::manifest::{Expect, Manifest, Proto, RunMode, is_fake_ip, parse_ip_str};
use super::receipt::Receipt;
use super::verdict::evaluate_verdict;
use super::{followed_by_dns_from_same_pid, is_fallback_resolver_socket, normalize_unix_path};

#[derive(Default)]
struct HostEntry {
    ports: BTreeSet<u16>,
    protos: BTreeSet<Proto>,
}

#[derive(Default)]
struct CidrEntry {
    cidr: String,
    ports: BTreeSet<u16>,
    protos: BTreeSet<Proto>,
}

/// Formats deduplicated `[[allow]]` TOML blocks with `why = "TODO"` for every
/// non-local destination present in `receipt`. When `undeclared_only` is true,
/// events that already matched a manifest rule are skipped.
pub fn format_allow_blocks_from_receipt(receipt: &Receipt, undeclared_only: bool) -> Vec<String> {
    format_allow_blocks_inner(receipt, undeclared_only, BTreeSet::new())
}

/// Formats new `[[allow]]` TOML blocks with `why = "TODO"` only for destinations
/// in `receipt` not already permitted by `existing`, initializing slug tracking
/// with existing rule IDs so emitted IDs never collide.
pub fn format_delta_allow_blocks(receipt: &Receipt, existing: &Manifest) -> Vec<String> {
    let sink_required = receipt.run.mode.iter().any(|m| m == "sink");
    let eval = evaluate_verdict(
        &receipt.events,
        &receipt.coverage,
        existing,
        Expect::Declared,
        sink_required,
    );
    let mut annotated = receipt.clone();
    annotated.events = eval.annotated_events;
    let initial_ids: BTreeSet<String> = existing.allow.iter().map(|r| r.id.clone()).collect();
    format_allow_blocks_inner(&annotated, true, initial_ids)
}

fn format_allow_blocks_inner(
    receipt: &Receipt,
    undeclared_only: bool,
    mut used_ids: BTreeSet<String>,
) -> Vec<String> {
    let mut hosts: BTreeMap<String, HostEntry> = BTreeMap::new();
    let mut cidrs: BTreeMap<String, CidrEntry> = BTreeMap::new();
    let mut loopbacks: BTreeSet<(u16, Option<Proto>)> = BTreeSet::new();
    let mut unix_paths: BTreeSet<String> = BTreeSet::new();
    let allocated_fake_ips: BTreeSet<IpAddr> = receipt
        .fake_ip_map
        .iter()
        .filter_map(|m| parse_ip_str(&m.ip))
        .collect();

    let events = &receipt.events;
    for (idx, ev) in events.iter().enumerate() {
        if !ev.kind.is_non_local() {
            continue;
        }
        if undeclared_only && ev.declared.is_some() {
            continue;
        }
        let proto = match ev.proto.as_deref() {
            Some(p) if p.eq_ignore_ascii_case("tcp") => Some(Proto::Tcp),
            Some(p) if p.eq_ignore_ascii_case("udp") => Some(Proto::Udp),
            _ => None,
        };
        let port = ev.dst.as_ref().map(|d| d.port).filter(|&p| p > 0);
        let parsed_ip = ev.dst.as_ref().and_then(|d| parse_ip_str(&d.ip));

        match ev.kind {
            EventKind::DnsQuery => {
                if let Some(name) = &ev.dns_name {
                    let key = normalize_host(name);
                    if !key.is_empty() {
                        hosts.entry(key).or_default();
                    }
                }
            }
            EventKind::DelegatedResolver => {
                if let Some(path) = &ev.unix_path {
                    let norm = normalize_unix_path(path);
                    let fallback_followed = is_fallback_resolver_socket(&norm)
                        && followed_by_dns_from_same_pid(&events[idx + 1..], ev.pid);
                    if !fallback_followed {
                        unix_paths.insert(norm);
                    }
                }
            }
            EventKind::DelegatedLoopback => {
                if let Some(p) = port {
                    loopbacks.insert((p, proto));
                }
            }
            EventKind::NonLoopbackListen => {
                if let Some(ip) = parsed_ip {
                    let cidr = single_ip_cidr(ip);
                    let entry = cidrs.entry(cidr.clone()).or_insert_with(|| CidrEntry {
                        cidr,
                        ..CidrEntry::default()
                    });
                    if let Some(p) = port {
                        entry.ports.insert(p);
                    }
                    if let Some(pr) = proto {
                        entry.protos.insert(pr);
                    }
                }
            }
            EventKind::Egress => {
                let obs_hosts = ev.observed_hosts();
                if !obs_hosts.is_empty() {
                    let mut added_host = false;
                    for name in obs_hosts {
                        let key = normalize_host(name);
                        if !key.is_empty() {
                            let entry = hosts.entry(key).or_default();
                            if let Some(p) = port {
                                entry.ports.insert(p);
                            }
                            if let Some(pr) = proto {
                                entry.protos.insert(pr);
                            }
                            added_host = true;
                        }
                    }
                    if added_host {
                        continue;
                    }
                }
                if let Some(ip) = parsed_ip {
                    // Only collapse fake IPs allocated during this run; stale cached
                    // 198.18.0.0/15 addresses from previous runs must stay explicit CIDRs.
                    if is_fake_ip(ip) && allocated_fake_ips.contains(&ip) {
                        continue;
                    }
                    let cidr = single_ip_cidr(ip);
                    let entry = cidrs.entry(cidr.clone()).or_insert_with(|| CidrEntry {
                        cidr,
                        ..CidrEntry::default()
                    });
                    if let Some(p) = port {
                        entry.ports.insert(p);
                    }
                    if let Some(pr) = proto {
                        entry.protos.insert(pr);
                    }
                } else if let Some(path) = &ev.unix_path {
                    unix_paths.insert(normalize_unix_path(path));
                }
            }
            EventKind::LocalUnix | EventKind::LocalLoopback => {}
        }
    }

    let mut allow_blocks = Vec::new();

    for (host, entry) in &hosts {
        let id = unique_slug(&mut used_ids, host, "host");
        let mut lines = vec![
            "[[allow]]".to_string(),
            format!("id = {}", toml_str(&id)),
            format!("host = {}", toml_str(host)),
        ];
        if !entry.ports.is_empty() {
            let ports: Vec<String> = entry.ports.iter().map(u16::to_string).collect();
            lines.push(format!("ports = [{}]", ports.join(", ")));
        }
        if entry.protos.len() == 1
            && let Some(pr) = entry.protos.iter().next()
        {
            lines.push(format!("proto = {}", toml_str(pr.as_str())));
        }
        lines.push("why = \"TODO\"".to_string());
        allow_blocks.push(lines.join("\n"));
    }

    for entry in cidrs.values() {
        let id = unique_slug(&mut used_ids, &entry.cidr, "ip");
        let mut lines = vec![
            "[[allow]]".to_string(),
            format!("id = {}", toml_str(&id)),
            format!("cidr = {}", toml_str(&entry.cidr)),
        ];
        if !entry.ports.is_empty() {
            let ports: Vec<String> = entry.ports.iter().map(u16::to_string).collect();
            lines.push(format!("ports = [{}]", ports.join(", ")));
        }
        if entry.protos.len() == 1
            && let Some(pr) = entry.protos.iter().next()
        {
            lines.push(format!("proto = {}", toml_str(pr.as_str())));
        }
        lines.push("why = \"TODO\"".to_string());
        allow_blocks.push(lines.join("\n"));
    }

    for (port, proto) in &loopbacks {
        let id = unique_slug(&mut used_ids, &format!("loopback-{port}"), "loopback");
        let mut lines = vec![
            "[[allow]]".to_string(),
            format!("id = {}", toml_str(&id)),
            format!("loopback_port = {port}"),
        ];
        if let Some(pr) = proto {
            lines.push(format!("proto = {}", toml_str(pr.as_str())));
        }
        lines.push("why = \"TODO\"".to_string());
        allow_blocks.push(lines.join("\n"));
    }

    for path in &unix_paths {
        let id = unique_slug(&mut used_ids, path, "unix");
        let lines = [
            "[[allow]]".to_string(),
            format!("id = {}", toml_str(&id)),
            format!("unix_path = {}", toml_str(path)),
            "why = \"TODO\"".to_string(),
        ];
        allow_blocks.push(lines.join("\n"));
    }

    allow_blocks
}

/// Generates a starter `EGRESS.toml` v1 from a recorded receipt. Every emitted
/// `[[allow]]` carries `why = "TODO"` so `emconr check` exits 3 until a human
/// reviewer replaces each placeholder reason.
pub fn generate_starter_manifest(
    receipt: &Receipt,
    subject_name: &str,
    scenario_name: &str,
    argv: &[String],
    mode: RunMode,
    duration: &str,
) -> String {
    let allow_blocks = format_allow_blocks_from_receipt(receipt, false);

    let expect = if allow_blocks.is_empty() {
        "silent"
    } else {
        "declared"
    };
    let mode_str = match mode {
        RunMode::Seccomp => "seccomp",
        RunMode::Sink => "sink",
        RunMode::Both => "both",
    };
    let argv_toml: Vec<String> = argv.iter().map(|s| toml_str(s)).collect();

    let mut out = String::new();
    out.push_str("# Generated by `emconr record`.\n");
    out.push_str(
        "# Review every [[allow]] entry and replace why = \"TODO\" before running `emconr check`.\n",
    );
    out.push_str("# `emconr check` exits 3 while any TODO reason remains.\n");
    out.push_str(
        "# Note: wrapping a test suite checks test paths only; default user flows need their own scenario.\n",
    );
    out.push_str(
        "# Note: pytest sets PYTEST_CURRENT_TEST itself, which can disable telemetry in some libraries.\n\n",
    );
    out.push_str("version = 1\n\n");
    out.push_str("[subject]\n");
    out.push_str(&format!("name = {}\n\n", toml_str(subject_name)));
    out.push_str("[defaults]\n");
    out.push_str("loopback = \"tree\"\n");
    out.push_str(&format!("duration = {}\n", toml_str(duration)));
    out.push_str(&format!("mode = {}\n\n", toml_str(mode_str)));

    for block in allow_blocks {
        out.push_str(&block);
        out.push_str("\n\n");
    }

    out.push_str("[[scenario]]\n");
    out.push_str(&format!("name = {}\n", toml_str(scenario_name)));
    out.push_str(&format!("run = [{}]\n", argv_toml.join(", ")));
    out.push_str(&format!("expect = {}\n", toml_str(expect)));
    out
}

fn normalize_host(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn single_ip_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    }
}

fn unique_slug(used: &mut BTreeSet<String>, raw: &str, fallback_prefix: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = true;
    for ch in raw.trim_start_matches('/').chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug = fallback_prefix.to_string();
    }
    if slug.len() > 48 {
        slug.truncate(48);
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if used.insert(slug.clone()) {
        return slug;
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{slug}-{n}");
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

fn toml_str(s: &str) -> String {
    // JSON string escaping is valid for TOML basic strings for printable text,
    // and escapes quotes, backslashes, and control characters safely.
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Manifest;
    use crate::model::event::{DstAddr, Event, EventAction, FakeIpMapping};
    use crate::model::receipt::{
        ArgvField, EnvironmentInfo, Receipt, RunInfo, SubjectInfo, SummaryInfo, ToolInfo,
    };
    use crate::model::verdict::{Coverage, ProcessCoverage, Verdict, WorkflowResult};

    #[test]
    fn generates_valid_manifest_with_todo_and_omits_fallback_resolver() {
        let events = vec![
            Event {
                seq: 1,
                t_ms: 1,
                pid: 10,
                comm: "app".to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::DelegatedResolver,
                family: "unix".to_string(),
                proto: None,
                dst: None,
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: Some("/run/systemd/resolve/io.systemd.Resolve".to_string()),
                bytes: None,
                tree_owned: None,
                ppid: None,
                caller_module: None,
                action: EventAction::Denied,
                declared: None,
            },
            Event {
                seq: 2,
                t_ms: 2,
                pid: 10,
                comm: "app".to_string(),
                syscall: "sendto".to_string(),
                kind: EventKind::DnsQuery,
                family: "inet".to_string(),
                proto: Some("udp".to_string()),
                dst: Some(DstAddr {
                    ip: "127.0.0.53".to_string(),
                    port: 53,
                }),
                dns_name: Some("updates.example.org".to_string()),
                qtype: Some(1),
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: Some(32),
                tree_owned: None,
                ppid: None,
                caller_module: None,
                action: EventAction::Faked,
                declared: None,
            },
            Event {
                seq: 3,
                t_ms: 3,
                pid: 10,
                comm: "app".to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::Egress,
                family: "inet".to_string(),
                proto: Some("tcp".to_string()),
                dst: Some(DstAddr {
                    ip: "198.18.0.10".to_string(),
                    port: 443,
                }),
                dns_name: Some("updates.example.org".to_string()),
                qtype: None,
                sni: Some("updates.example.org".to_string()),
                http_host: None,
                unix_path: None,
                bytes: Some(120),
                tree_owned: None,
                ppid: None,
                caller_module: None,
                action: EventAction::Sunk,
                declared: None,
            },
            Event {
                seq: 4,
                t_ms: 4,
                pid: 10,
                comm: "app".to_string(),
                syscall: "connect".to_string(),
                kind: EventKind::DelegatedLoopback,
                family: "inet".to_string(),
                proto: Some("tcp".to_string()),
                dst: Some(DstAddr {
                    ip: "127.0.0.1".to_string(),
                    port: 8765,
                }),
                dns_name: None,
                qtype: None,
                sni: None,
                http_host: None,
                unix_path: None,
                bytes: None,
                tree_owned: Some(false),
                ppid: None,
                caller_module: None,
                action: EventAction::Denied,
                declared: None,
            },
        ];
        let receipt = Receipt {
            schema: "emconr.receipt/v1".to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: None,
                started_at: "2026-12-23T00:00:00Z".to_string(),
                duration_ms: 10,
                mode: vec!["seccomp".to_string(), "sink".to_string()],
                kernel: "7.3.10".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(0),
                timed_out: false,
            },
            subject: SubjectInfo {
                name: Some("demo".to_string()),
                path: "demo".to_string(),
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
                sink: "active".to_string(),
                canary: "observed".to_string(),
                supervisor: "healthy".to_string(),
            },
            process_coverage: ProcessCoverage::FullTree,
            events,
            fake_ip_map: vec![FakeIpMapping {
                name: "updates.example.org".to_string(),
                ip: "198.18.0.10".to_string(),
            }],
            summary: SummaryInfo {
                attempts: 4,
                undeclared: Vec::new(),
                declared_used: Vec::new(),
            },
            verdict: Verdict::UndeclaredEgress,
            workflow: WorkflowResult::not_asserted(),
            limits: Vec::new(),
        };

        let toml_out = generate_starter_manifest(
            &receipt,
            "demo",
            "recorded",
            &["./demo".to_string(), "--test".to_string()],
            RunMode::Sink,
            "60s",
        );
        assert!(toml_out.contains("why = \"TODO\""));
        assert!(!toml_out.contains("io.systemd.Resolve"));
        assert!(!toml_out.contains("198.18.0.10"));
        let parsed = Manifest::parse_toml(&toml_out).expect("must parse cleanly");
        assert_eq!(parsed.allow.len(), 2);
        assert!(
            parsed.validate(true).is_err(),
            "TODO must fail strict check"
        );
    }

    #[test]
    fn delta_allow_blocks_skips_covered_and_avoids_id_collisions() {
        let existing = Manifest::parse_toml(
            r#"
version = 1
[[allow]]
id = "updates-example-org"
host = "updates.example.org"
why = "already declared"
"#,
        )
        .unwrap();

        let receipt = Receipt {
            schema: "emconr.receipt/v1".to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: None,
                started_at: "2026-12-25T00:00:00Z".to_string(),
                duration_ms: 10,
                mode: vec!["seccomp".to_string()],
                kernel: "6.18.0".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(0),
                timed_out: false,
            },
            subject: SubjectInfo {
                name: Some("demo".to_string()),
                path: "demo".to_string(),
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
            events: vec![
                Event {
                    seq: 1,
                    t_ms: 1,
                    pid: 10,
                    comm: "app".to_string(),
                    syscall: "sendto".to_string(),
                    kind: EventKind::DnsQuery,
                    family: "inet".to_string(),
                    proto: Some("udp".to_string()),
                    dst: Some(DstAddr {
                        ip: "127.0.0.53".to_string(),
                        port: 53,
                    }),
                    dns_name: Some("updates.example.org".to_string()),
                    qtype: Some(1),
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: Some(32),
                    tree_owned: None,
                    ppid: None,
                    caller_module: None,
                    action: EventAction::Faked,
                    declared: None,
                },
                Event {
                    seq: 2,
                    t_ms: 2,
                    pid: 10,
                    comm: "app".to_string(),
                    syscall: "sendto".to_string(),
                    kind: EventKind::DnsQuery,
                    family: "inet".to_string(),
                    proto: Some("udp".to_string()),
                    dst: Some(DstAddr {
                        ip: "127.0.0.53".to_string(),
                        port: 53,
                    }),
                    dns_name: Some("new.example.org".to_string()),
                    qtype: Some(1),
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: Some(32),
                    tree_owned: None,
                    ppid: None,
                    caller_module: None,
                    action: EventAction::Faked,
                    declared: None,
                },
            ],
            fake_ip_map: Vec::new(),
            summary: SummaryInfo {
                attempts: 2,
                undeclared: vec![],
                declared_used: vec![],
            },
            verdict: Verdict::UndeclaredEgress,
            workflow: WorkflowResult::not_asserted(),
            limits: Vec::new(),
        };

        let delta = format_delta_allow_blocks(&receipt, &existing);
        assert_eq!(delta.len(), 1);
        assert!(delta[0].contains("new.example.org"));
        assert!(!delta[0].contains("updates.example.org"));
    }

    #[test]
    fn stale_cached_fake_ip_not_in_fake_ip_map_is_emitted_as_cidr() {
        let receipt = Receipt {
            schema: "emconr.receipt/v1".to_string(),
            tool: ToolInfo {
                name: "emconr".to_string(),
                version: "0.1.0".to_string(),
            },
            run: RunInfo {
                scenario: None,
                started_at: "2026-12-25T00:00:00Z".to_string(),
                duration_ms: 10,
                mode: vec!["seccomp".to_string(), "sink".to_string()],
                kernel: "6.18.0".to_string(),
                arch: "x86_64".to_string(),
                subject_exit: Some(0),
                timed_out: false,
            },
            subject: SubjectInfo {
                name: Some("demo".to_string()),
                path: "demo".to_string(),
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
                sink: "active".to_string(),
                canary: "observed".to_string(),
                supervisor: "healthy".to_string(),
            },
            process_coverage: ProcessCoverage::FullTree,
            events: vec![
                Event {
                    seq: 1,
                    t_ms: 1,
                    pid: 10,
                    comm: "app".to_string(),
                    syscall: "sendto".to_string(),
                    kind: EventKind::DnsQuery,
                    family: "inet".to_string(),
                    proto: Some("udp".to_string()),
                    dst: Some(DstAddr {
                        ip: "127.0.0.53".to_string(),
                        port: 53,
                    }),
                    dns_name: Some("fresh.example.com".to_string()),
                    qtype: Some(1),
                    sni: None,
                    http_host: None,
                    unix_path: None,
                    bytes: Some(32),
                    tree_owned: None,
                    ppid: None,
                    caller_module: None,
                    action: EventAction::Faked,
                    declared: None,
                },
                Event {
                    seq: 2,
                    t_ms: 2,
                    pid: 10,
                    comm: "app".to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::Egress,
                    family: "inet".to_string(),
                    proto: Some("tcp".to_string()),
                    dst: Some(DstAddr {
                        ip: "198.18.0.10".to_string(),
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
                    action: EventAction::Sunk,
                    declared: None,
                },
                Event {
                    seq: 3,
                    t_ms: 3,
                    pid: 10,
                    comm: "app".to_string(),
                    syscall: "connect".to_string(),
                    kind: EventKind::Egress,
                    family: "inet".to_string(),
                    proto: Some("tcp".to_string()),
                    dst: Some(DstAddr {
                        ip: "198.18.0.99".to_string(),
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
                    action: EventAction::Sunk,
                    declared: None,
                },
            ],
            fake_ip_map: vec![FakeIpMapping {
                name: "fresh.example.com".to_string(),
                ip: "198.18.0.10".to_string(),
            }],
            summary: SummaryInfo {
                attempts: 3,
                undeclared: vec![],
                declared_used: vec![],
            },
            verdict: Verdict::UndeclaredEgress,
            workflow: WorkflowResult::not_asserted(),
            limits: Vec::new(),
        };

        let blocks = format_allow_blocks_from_receipt(&receipt, false);
        assert!(
            blocks.iter().any(|b| b.contains("fresh.example.com")),
            "expected DNS host block: {blocks:?}"
        );
        assert!(
            !blocks.iter().any(|b| b.contains("198.18.0.10")),
            "allocated fake IP must collapse: {blocks:?}"
        );
        assert!(
            blocks.iter().any(|b| b.contains("198.18.0.99/32")),
            "stale cached fake IP not in fake_ip_map must emit /32 CIDR: {blocks:?}"
        );
    }
}
