use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::normalize_unix_path;

#[derive(Debug, Clone)]
pub struct ManifestError(pub String);

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ManifestError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: u32,
    #[serde(default)]
    pub subject: SubjectConfig,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub allow: Vec<AllowRule>,
    #[serde(default)]
    pub scenario: Vec<Scenario>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectConfig {
    pub name: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopbackPolicy {
    #[default]
    Tree,
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnixPolicy {
    #[default]
    Allow,
    Record,
    Deny,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    #[default]
    Seccomp,
    Sink,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default)]
    pub loopback: LoopbackPolicy,
    #[serde(default)]
    pub unix: UnixPolicy,
    #[serde(default = "default_duration_str")]
    pub duration: String,
    #[serde(default)]
    pub summary_interval: Option<String>,
    #[serde(default)]
    pub mode: RunMode,
    #[serde(default = "default_true")]
    pub strip_ci_env: bool,
}

fn default_duration_str() -> String {
    "60s".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            loopback: LoopbackPolicy::default(),
            unix: UnixPolicy::default(),
            duration: default_duration_str(),
            summary_interval: None,
            mode: RunMode::default(),
            strip_ci_env: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    pub id: String,
    pub host: Option<String>,
    pub cidr: Option<String>,
    pub unix_path: Option<String>,
    pub loopback_port: Option<u16>,
    pub ports: Option<Vec<u16>>,
    pub proto: Option<Proto>,
    pub why: String,
}

impl AllowRule {
    pub fn matches_host(&self, candidate: &str) -> bool {
        let Some(pattern) = &self.host else {
            return false;
        };
        let pat = pattern.trim_end_matches('.').to_ascii_lowercase();
        let name = candidate.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return false;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            name.len() > suffix.len() + 1
                && name.ends_with(suffix)
                && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
        } else {
            name == pat
        }
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let Some(cidr_str) = &self.cidr else {
            return false;
        };
        Cidr::parse(cidr_str).is_ok_and(|c| c.contains(ip))
    }

    pub fn matches_port_and_proto(&self, port: Option<u16>, proto: Option<&str>) -> bool {
        if let Some(allowed_ports) = &self.ports {
            let Some(p) = port else {
                return false;
            };
            if !allowed_ports.contains(&p) {
                return false;
            }
        }
        if let Some(allowed_proto) = self.proto {
            let Some(p) = proto else {
                return false;
            };
            if !p.eq_ignore_ascii_case(allowed_proto.as_str()) {
                return false;
            }
        }
        true
    }

    pub fn matches_unix(&self, path: &str) -> bool {
        let Some(rule_path) = &self.unix_path else {
            return false;
        };
        normalize_unix_path(rule_path) == normalize_unix_path(path)
    }

    pub fn matches_loopback_port(&self, port: u16, proto: Option<&str>) -> bool {
        let Some(rule_port) = self.loopback_port else {
            return false;
        };
        if rule_port != port {
            return false;
        }
        if let Some(allowed_proto) = self.proto {
            let Some(p) = proto else {
                return false;
            };
            if !p.eq_ignore_ascii_case(allowed_proto.as_str()) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    Silent,
    Declared,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowExpect {
    pub expect_exit: Option<Vec<i32>>,
    pub witness_file: Option<String>,
    pub witness_stdout: Option<String>,
    pub fallback_stdout: Option<String>,
    #[serde(default)]
    pub unchanged_files: Vec<String>,
    #[serde(default)]
    pub require_server_coverage: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub run: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub expect: Expect,
    pub duration: Option<String>,
    pub summary_interval: Option<String>,
    pub mode: Option<RunMode>,
    #[serde(default)]
    pub workflow: Option<WorkflowExpect>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, ManifestError> {
        let (addr_s, prefix_s) = s
            .split_once('/')
            .ok_or_else(|| ManifestError(format!("invalid CIDR '{s}': missing '/prefix'")))?;
        let ip: IpAddr = addr_s
            .parse()
            .map_err(|_| ManifestError(format!("invalid CIDR IP '{addr_s}'")))?;
        let prefix: u8 = prefix_s
            .parse()
            .map_err(|_| ManifestError(format!("invalid CIDR prefix '{prefix_s}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(ManifestError(format!("invalid IPv4 CIDR prefix /{prefix}")));
                }
                Ok(Cidr::V4 {
                    net: u32::from(v4) & mask_v4(prefix),
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(ManifestError(format!("invalid IPv6 CIDR prefix /{prefix}")));
                }
                Ok(Cidr::V6 {
                    net: u128::from(v6) & mask_v6(prefix),
                    prefix,
                })
            }
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        match (self, norm) {
            (Cidr::V4 { net, prefix }, IpAddr::V4(v4)) => (u32::from(v4) & mask_v4(prefix)) == net,
            (Cidr::V6 { net, prefix }, IpAddr::V6(v6)) => (u128::from(v6) & mask_v6(prefix)) == net,
            _ => false,
        }
    }

    /// Returns true when every address in `other` is covered by `self`.
    pub fn contains_cidr(self, other: Cidr) -> bool {
        match (self, other) {
            (Cidr::V4 { net: a, prefix: pa }, Cidr::V4 { net: b, prefix: pb }) => {
                pa <= pb && (b & mask_v4(pa)) == a
            }
            (Cidr::V6 { net: a, prefix: pa }, Cidr::V6 { net: b, prefix: pb }) => {
                pa <= pb && (b & mask_v6(pa)) == a
            }
            _ => false,
        }
    }
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Converts IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so
/// loopback, port 53, and CIDR checks cannot be bypassed by mapping.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub fn is_fake_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub fn parse_ip_str(s: &str) -> Option<IpAddr> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    if let Ok(v6) = s.parse::<Ipv6Addr>() {
        return Some(normalize_ip(IpAddr::V6(v6)));
    }
    None
}

pub fn parse_duration(s: &str) -> Result<Duration, ManifestError> {
    let trimmed = s.trim();
    let (num_s, mult_ms): (&str, u64) = if let Some(v) = trimmed.strip_suffix("ms") {
        (v, 1)
    } else if let Some(v) = trimmed.strip_suffix('s') {
        (v, 1_000)
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 60_000)
    } else if let Some(v) = trimmed.strip_suffix('h') {
        (v, 3_600_000)
    } else {
        return Err(ManifestError(format!(
            "invalid duration '{s}': expected suffix ms, s, m, or h"
        )));
    };
    if num_s.is_empty() || !num_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ManifestError(format!("invalid duration '{s}'")));
    }
    let val: u64 = num_s
        .parse()
        .map_err(|_| ManifestError(format!("duration out of range: '{s}'")))?;
    if val == 0 {
        return Err(ManifestError(format!("duration must be > 0: '{s}'")));
    }
    let ms = val
        .checked_mul(mult_ms)
        .ok_or_else(|| ManifestError(format!("duration overflow: '{s}'")))?;
    Ok(Duration::from_millis(ms))
}

impl Manifest {
    pub fn from_file(path: &Path) -> Result<(Self, Vec<u8>), ManifestError> {
        let bytes = std::fs::read(path)
            .map_err(|e| ManifestError(format!("failed to read {}: {e}", path.display())))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|e| ManifestError(format!("manifest is not valid UTF-8: {e}")))?;
        let manifest = Self::parse_toml(text)?;
        Ok((manifest, bytes))
    }

    pub fn parse_toml(input: &str) -> Result<Self, ManifestError> {
        let manifest: Manifest = toml::from_str(input)
            .map_err(|e| ManifestError(format!("invalid EGRESS.toml: {e}")))?;
        manifest.validate(false)?;
        Ok(manifest)
    }

    /// Validates manifest fields. When `strict_check` is true (used by `emconr check`),
    /// placeholder `why = "TODO"` entries are rejected.
    pub fn validate(&self, strict_check: bool) -> Result<(), ManifestError> {
        if self.version != 1 {
            return Err(ManifestError(format!(
                "unsupported EGRESS.toml version {} (only version 1 is supported)",
                self.version
            )));
        }
        parse_duration(&self.defaults.duration)?;
        if let Some(interval) = &self.defaults.summary_interval {
            parse_duration(interval)?;
        }

        let mut allow_ids = BTreeSet::new();
        for rule in &self.allow {
            if rule.id.trim().is_empty() {
                return Err(ManifestError("allow[].id must not be empty".to_string()));
            }
            if !allow_ids.insert(rule.id.as_str()) {
                return Err(ManifestError(format!("duplicate allow[].id '{}'", rule.id)));
            }
            let why = rule.why.trim();
            if why.is_empty() {
                return Err(ManifestError(format!(
                    "allow '{}': why must not be empty",
                    rule.id
                )));
            }
            if strict_check && why.eq_ignore_ascii_case("todo") {
                return Err(ManifestError(format!(
                    "allow '{}': why is still 'TODO'; provide a review reason before running check",
                    rule.id
                )));
            }
            if rule.host.is_none()
                && rule.cidr.is_none()
                && rule.unix_path.is_none()
                && rule.loopback_port.is_none()
            {
                return Err(ManifestError(format!(
                    "allow '{}': must specify one of host, cidr, unix_path, or loopback_port",
                    rule.id
                )));
            }
            if let Some(host) = &rule.host {
                validate_host_pattern(host)
                    .map_err(|msg| ManifestError(format!("allow '{}': {msg}", rule.id)))?;
            }
            if let Some(cidr) = &rule.cidr {
                Cidr::parse(cidr)
                    .map_err(|e| ManifestError(format!("allow '{}': {e}", rule.id)))?;
            }
            if let Some(port) = rule.loopback_port
                && port == 0
            {
                return Err(ManifestError(format!(
                    "allow '{}': loopback_port must be 1..=65535",
                    rule.id
                )));
            }
            if let Some(ports) = &rule.ports {
                if ports.is_empty() {
                    return Err(ManifestError(format!(
                        "allow '{}': ports must not be empty when specified",
                        rule.id
                    )));
                }
                if ports.contains(&0) {
                    return Err(ManifestError(format!(
                        "allow '{}': port 0 is not valid",
                        rule.id
                    )));
                }
            }
            if let Some(upath) = &rule.unix_path
                && upath.trim().is_empty()
            {
                return Err(ManifestError(format!(
                    "allow '{}': unix_path must not be empty",
                    rule.id
                )));
            }
        }

        let mut scenario_names = BTreeSet::new();
        for sc in &self.scenario {
            if sc.name.trim().is_empty() {
                return Err(ManifestError(
                    "scenario[].name must not be empty".to_string(),
                ));
            }
            if !scenario_names.insert(sc.name.as_str()) {
                return Err(ManifestError(format!(
                    "duplicate scenario[].name '{}'",
                    sc.name
                )));
            }
            if sc.run.is_empty() || sc.run[0].is_empty() {
                return Err(ManifestError(format!(
                    "scenario '{}': run must contain at least one argument",
                    sc.name
                )));
            }
            if let Some(dur) = &sc.duration {
                parse_duration(dur)
                    .map_err(|e| ManifestError(format!("scenario '{}': {e}", sc.name)))?;
            }
            if let Some(interval) = &sc.summary_interval {
                parse_duration(interval)
                    .map_err(|e| ManifestError(format!("scenario '{}': {e}", sc.name)))?;
            }
            if let Some(wf) = &sc.workflow {
                validate_workflow_expect(wf)
                    .map_err(|msg| ManifestError(format!("scenario '{}': {msg}", sc.name)))?;
            }
        }
        Ok(())
    }

    /// Minimal empty manifest for ad-hoc `emconr run` without an `EGRESS.toml`.
    pub fn empty(mode: RunMode, duration: String) -> Self {
        Self {
            version: 1,
            subject: SubjectConfig::default(),
            defaults: DefaultsConfig {
                duration,
                mode,
                ..DefaultsConfig::default()
            },
            allow: Vec::new(),
            scenario: Vec::new(),
        }
    }
}

fn validate_workflow_expect(wf: &WorkflowExpect) -> Result<(), String> {
    if wf.expect_exit.is_none()
        && wf.witness_file.is_none()
        && wf.witness_stdout.is_none()
        && wf.fallback_stdout.is_none()
        && wf.unchanged_files.is_empty()
        && !wf.require_server_coverage
    {
        return Err("workflow must specify at least one acceptance predicate".to_string());
    }
    if let Some(codes) = &wf.expect_exit
        && codes.is_empty()
    {
        return Err("workflow.expect_exit must not be empty when specified".to_string());
    }
    if let Some(p) = &wf.witness_file
        && p.trim().is_empty()
    {
        return Err("workflow.witness_file must not be empty".to_string());
    }
    if let Some(s) = &wf.witness_stdout
        && s.trim().is_empty()
    {
        return Err("workflow.witness_stdout must not be empty".to_string());
    }
    if let Some(s) = &wf.fallback_stdout
        && s.trim().is_empty()
    {
        return Err("workflow.fallback_stdout must not be empty".to_string());
    }
    for p in &wf.unchanged_files {
        if p.trim().is_empty() {
            return Err("workflow.unchanged_files entries must not be empty".to_string());
        }
    }
    Ok(())
}

fn validate_host_pattern(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("host must not be empty".to_string());
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(format!("host '{host}' must not contain whitespace"));
    }
    let body = if let Some(suffix) = trimmed.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
            return Err(format!("invalid wildcard host pattern '{host}'"));
        }
        suffix
    } else {
        if trimmed.contains('*') {
            return Err(format!(
                "invalid host pattern '{host}': only leading '*.' wildcard is supported"
            ));
        }
        trimmed
    };
    if body.ends_with('.') && body.len() == 1 {
        return Err(format!("invalid host '{host}'"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duration_units() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("60s").unwrap(), Duration::from_secs(60));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("10").is_err());
    }

    #[test]
    fn rejects_unknown_version_and_todo_why() {
        assert!(Manifest::parse_toml("version = 2\n").is_err());

        let todo = r#"
version = 1
[[allow]]
id = "x"
host = "example.com"
why = "TODO"
"#;
        let m = Manifest::parse_toml(todo).unwrap();
        assert!(m.validate(true).is_err());
    }

    #[test]
    fn host_wildcard_requires_at_least_one_label() {
        let rule = AllowRule {
            id: "hub".to_string(),
            host: Some("*.example-models.net".to_string()),
            cidr: None,
            unix_path: None,
            loopback_port: None,
            ports: Some(vec![443]),
            proto: Some(Proto::Tcp),
            why: "Model download".to_string(),
        };
        assert!(rule.matches_host("cdn.example-models.net"));
        assert!(rule.matches_host("a.b.EXAMPLE-MODELS.NET."));
        assert!(!rule.matches_host("example-models.net"));
        assert!(!rule.matches_host("notexample-models.net"));
    }

    #[test]
    fn cidr_normalizes_ipv4_mapped_ipv6() {
        let c = Cidr::parse("203.0.113.0/24").unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert!(c.contains(mapped));
        let lo_mapped: IpAddr = "::ffff:127.0.0.53".parse().unwrap();
        assert!(is_loopback_ip(lo_mapped));
    }

    #[test]
    fn cidr_contains_cidr_checks_prefix_hierarchy() {
        let v4_broad = Cidr::parse("203.0.0.0/16").unwrap();
        let v4_sub = Cidr::parse("203.0.113.0/24").unwrap();
        let v4_other = Cidr::parse("198.51.100.0/24").unwrap();
        let v4_zero = Cidr::parse("0.0.0.0/0").unwrap();
        let v6_broad = Cidr::parse("2001:db8::/32").unwrap();
        let v6_sub = Cidr::parse("2001:db8:1::/48").unwrap();

        assert!(v4_broad.contains_cidr(v4_sub));
        assert!(v4_sub.contains_cidr(v4_sub));
        assert!(!v4_sub.contains_cidr(v4_broad));
        assert!(!v4_broad.contains_cidr(v4_other));
        assert!(v4_zero.contains_cidr(v4_sub));
        assert!(v6_broad.contains_cidr(v6_sub));
        assert!(!v4_broad.contains_cidr(v6_sub));
    }
}
