pub mod diff;
pub mod event;
pub mod lint;
pub mod manifest;
pub mod receipt;
pub mod record;
pub mod verdict;
pub mod verify;

pub use diff::{DirectoryDiff, ReceiptDiff, ScenarioDiffEntry, diff_receipt_maps, diff_receipts};
pub use event::{DstAddr, Event, EventAction, EventKind, FakeIpMapping};
pub use lint::{LintFinding, LintReport, LintSeverity, lint_manifest};
pub use manifest::{
    AllowRule, Cidr, DefaultsConfig, Expect, LoopbackPolicy, Manifest, ManifestError, Proto,
    RunMode, Scenario, SubjectConfig, UnixPolicy, WorkflowExpect, parse_duration,
};
pub use receipt::{
    ArgvField, EMCONR_PREDICATE_TYPE_V1, EnvironmentInfo, INTOTO_STATEMENT_V1, InTotoStatement,
    InTotoSubject, ManifestInfo, RECEIPT_SCHEMA_V1, Receipt, RunInfo, SubjectInfo, SummaryInfo,
    ToolInfo, sha256_bytes, sha256_file,
};
pub use record::{
    format_allow_blocks_from_receipt, format_delta_allow_blocks, generate_starter_manifest,
};
pub use verdict::{
    Coverage, PathExercised, ProcessCoverage, Verdict, VerdictEvaluation, WorkflowObservations,
    WorkflowResult, WorkflowStatus, combined_exit_code, evaluate_verdict, evaluate_workflow,
};
pub use verify::{
    DirectoryVerification, ReceiptVerification, ScenarioVerification, VerifyCheck, verify_receipt,
    verify_receipt_map,
};

/// Built-in delegating resolver and forwarding Unix sockets that are refused
/// and recorded by default even when `defaults.unix = "allow"`.
pub const BUILTIN_REFUSED_RESOLVER_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/nscd/socket",
    "/run/avahi-daemon/socket",
];

/// Built-in container, orchestrator, and system bus Unix sockets that can
/// delegate egress outside the supervised process tree and are refused by
/// default unless explicitly declared via `allow[].unix_path`.
pub const BUILTIN_REFUSED_DELEGATION_SOCKETS: &[&str] = &[
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/containerd/containerd.sock",
    "/run/crio/crio.sock",
    "/run/dbus/system_bus_socket",
];

/// Resolver sockets whose refusal may fall back to a captured DNS query from
/// the same pid in `expect = "declared"` runs without generating a separate
/// undeclared failure for the socket refusal itself.
pub const FALLBACK_CAPABLE_RESOLVER_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/nscd/socket",
];

/// Normalizes a filesystem Unix socket path by collapsing duplicate slashes,
/// resolving `.` and `..` lexically, stripping trailing slashes (except root),
/// and mapping `/var/run/...` to `/run/...`. Abstract socket paths beginning
/// with `@` are returned unchanged.
pub fn normalize_unix_path(path: &str) -> String {
    if path.starts_with('@') {
        return path.to_string();
    }
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(parts.last(), Some(&seg) if seg != "..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let mut normalized = if is_abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    };
    if normalized == "/var/run" {
        normalized = "/run".to_string();
    } else if let Some(rest) = normalized.strip_prefix("/var/run/") {
        normalized = format!("/run/{rest}");
    }
    normalized
}

/// Returns true if `path` matches one of the built-in delegating resolver or
/// forwarding Unix sockets after normalization.
pub fn is_builtin_resolver_socket(path: &str) -> bool {
    let norm = normalize_unix_path(path);
    BUILTIN_REFUSED_RESOLVER_SOCKETS.iter().any(|s| *s == norm)
}

/// Returns true if `path` is a resolver socket whose refusal triggers a
/// fallback to standard DNS (UDP port 53) in glibc.
pub fn is_fallback_resolver_socket(path: &str) -> bool {
    let norm = normalize_unix_path(path);
    FALLBACK_CAPABLE_RESOLVER_SOCKETS.iter().any(|s| *s == norm)
}

/// Returns true if `path` matches one of the built-in container/orchestrator
/// delegation Unix sockets after path normalization.
pub fn is_builtin_delegation_socket(path: &str) -> bool {
    let norm = normalize_unix_path(path);
    BUILTIN_REFUSED_DELEGATION_SOCKETS
        .iter()
        .any(|s| *s == norm)
}

/// Returns true when the next non-fallback event for `pid` in `rest` is a
/// `DnsQuery`, tolerating repeated fallback-capable resolver probes (such as
/// glibc's repeated `/run/nscd/socket` probes) and interleaved events from
/// other PIDs.
pub fn followed_by_dns_from_same_pid(rest: &[Event], pid: u32) -> bool {
    for next in rest {
        if next.pid != pid {
            continue;
        }
        if next.kind == EventKind::DelegatedResolver
            && next
                .unix_path
                .as_deref()
                .is_some_and(is_fallback_resolver_socket)
        {
            continue;
        }
        return next.kind == EventKind::DnsQuery;
    }
    false
}

/// Returns true when `argv` invokes a common test runner whose coverage may
/// differ from an installed executable's ordinary user workflow.
pub fn looks_like_test_suite(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let prog = std::path::Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    let second = argv.get(1).map(String::as_str);
    match (prog, second) {
        ("cargo" | "go" | "npm", Some("test")) => true,
        ("pytest" | "py.test", _) => true,
        ("python" | "python3", Some("-m")) => {
            matches!(argv.get(2).map(String::as_str), Some("pytest" | "unittest"))
        }
        _ => false,
    }
}
