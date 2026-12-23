pub mod diff;
pub mod event;
pub mod manifest;
pub mod receipt;
pub mod record;
pub mod verdict;

pub use diff::{ReceiptDiff, diff_receipts};
pub use event::{DstAddr, Event, EventAction, EventKind, FakeIpMapping};
pub use manifest::{
    AllowRule, Cidr, DefaultsConfig, Expect, LoopbackPolicy, Manifest, ManifestError, Proto,
    RunMode, Scenario, SubjectConfig, UnixPolicy, WorkflowExpect, parse_duration,
};
pub use receipt::{
    ArgvField, EMCONR_PREDICATE_TYPE_V1, EnvironmentInfo, INTOTO_STATEMENT_V1, InTotoStatement,
    InTotoSubject, ManifestInfo, RECEIPT_SCHEMA_V1, Receipt, RunInfo, SubjectInfo, SummaryInfo,
    ToolInfo, sha256_bytes, sha256_file,
};
pub use record::generate_starter_manifest;
pub use verdict::{
    Coverage, PathExercised, ProcessCoverage, Verdict, VerdictEvaluation, WorkflowObservations,
    WorkflowResult, WorkflowStatus, combined_exit_code, evaluate_verdict, evaluate_workflow,
};

/// Built-in delegating resolver and forwarding Unix sockets that are refused
/// and recorded by default even when `defaults.unix = "allow"`.
pub const BUILTIN_REFUSED_RESOLVER_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/nscd/socket",
    "/run/avahi-daemon/socket",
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
