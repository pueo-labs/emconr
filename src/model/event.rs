use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DstAddr {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeIpMapping {
    pub name: String,
    pub ip: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Egress,
    DnsQuery,
    DelegatedResolver,
    DelegatedLoopback,
    NonLoopbackListen,
    LocalUnix,
    LocalLoopback,
}

impl EventKind {
    pub fn is_non_local(self) -> bool {
        !matches!(self, EventKind::LocalUnix | EventKind::LocalLoopback)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Denied,
    Faked,
    Sunk,
    AllowedLocal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub t_ms: u64,
    pub pid: u32,
    pub comm: String,
    pub syscall: String,
    pub kind: EventKind,
    pub family: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst: Option<DstAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qtype: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unix_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_owned: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_module: Option<String>,
    pub action: EventAction,
    pub declared: Option<String>,
}

impl Event {
    /// Returns all unique observed hostnames on this event in priority order
    /// (`dns_name`, `sni`, `http_host`), deduplicated case-insensitively with
    /// trailing dots ignored.
    pub fn observed_hosts(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for cand in [
            self.dns_name.as_deref(),
            self.sni.as_deref(),
            self.http_host.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let norm = cand.trim().trim_end_matches('.');
            if norm.is_empty() {
                continue;
            }
            if !out
                .iter()
                .any(|existing| existing.trim_end_matches('.').eq_ignore_ascii_case(norm))
            {
                out.push(cand);
            }
        }
        out
    }

    /// Human-readable target label for summaries and reports.
    pub fn display_target(&self) -> String {
        if let Some(name) = &self.dns_name {
            if let Some(dst) = &self.dst {
                if self.kind == EventKind::DnsQuery {
                    return name.clone();
                }
                let base_norm = name.trim().trim_end_matches('.');
                let mut mismatch = String::new();
                if let Some(sni) = &self.sni {
                    let sni_norm = sni.trim().trim_end_matches('.');
                    if !sni_norm.is_empty() && !sni_norm.eq_ignore_ascii_case(base_norm) {
                        mismatch.push_str(&format!(" [sni={sni}]"));
                    }
                }
                if let Some(host) = &self.http_host {
                    let host_norm = host.trim().trim_end_matches('.');
                    let matches_sni = self.sni.as_deref().is_some_and(|s| {
                        s.trim()
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(host_norm)
                    });
                    if !host_norm.is_empty()
                        && !host_norm.eq_ignore_ascii_case(base_norm)
                        && !matches_sni
                    {
                        mismatch.push_str(&format!(" [host={host}]"));
                    }
                }
                return format!("{name}{mismatch} ({}:{})", dst.ip, dst.port);
            }
            return name.clone();
        }
        if let Some(sni) = &self.sni {
            if let Some(host) = &self.http_host {
                let sni_norm = sni.trim().trim_end_matches('.');
                let host_norm = host.trim().trim_end_matches('.');
                if !host_norm.is_empty() && !host_norm.eq_ignore_ascii_case(sni_norm) {
                    return format!("sni {sni} [host={host}]");
                }
            }
            return format!("sni {sni}");
        }
        if let Some(host) = &self.http_host {
            return format!("host {host}");
        }
        if let Some(path) = &self.unix_path {
            return path.clone();
        }
        if let Some(dst) = &self.dst {
            return format!("{}:{}", dst.ip, dst.port);
        }
        self.syscall.clone()
    }
}
