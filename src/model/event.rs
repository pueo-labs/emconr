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
    pub action: EventAction,
    pub declared: Option<String>,
}

impl Event {
    /// Human-readable target label for summaries and reports.
    pub fn display_target(&self) -> String {
        if let Some(name) = &self.dns_name {
            if let Some(dst) = &self.dst {
                if self.kind == EventKind::DnsQuery {
                    return name.clone();
                }
                return format!("{name} ({}:{})", dst.ip, dst.port);
            }
            return name.clone();
        }
        if let Some(sni) = &self.sni {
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
