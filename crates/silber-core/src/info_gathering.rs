//! Read-only Information Gathering module: passive DNS and IP classification.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use silber_common::{ModuleId, Result, SilberError};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

pub const MAX_HOST_CHARS: usize = 253;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoReport {
    pub target: String,
    pub generated_at: String,
    pub resolved_ips: Vec<String>,
    pub ip_classifications: Vec<IpClassification>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpClassification {
    pub ip: String,
    pub kind: String,
}

pub struct InformationGatheringModule;

impl SecurityModule for InformationGatheringModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::InformationGathering,
            name: "Information Gathering",
            summary: "Passive DNS records and IP classification",
            status: ModuleStatus::Partial,
        }
    }

    fn execute(&self, target: &str) -> Result<String> {
        let report = gather(target)?;
        serde_json::to_string_pretty(&report)
            .map_err(|e| SilberError::Config(format!("serialize: {e}")))
    }
}

pub fn validate_host(raw: &str) -> Result<String> {
    let host = raw.trim();
    if host.is_empty() || host.len() > MAX_HOST_CHARS {
        return Err(SilberError::Validation("invalid host".into()));
    }
    if host.contains(' ') || host.contains('/') || host.contains('\\') {
        return Err(SilberError::Validation("invalid host".into()));
    }
    Ok(host.to_string())
}

pub fn gather(target: &str) -> Result<InfoReport> {
    let host = validate_host(target)?;
    let mut resolved = Vec::new();
    if let Ok(addrs) = (host.as_str(), 0u16).to_socket_addrs() {
        for a in addrs {
            resolved.push(a.ip().to_string());
        }
    }
    resolved.sort();
    resolved.dedup();
    let mut classifications = Vec::new();
    for ip in &resolved {
        if let Ok(addr) = ip.parse::<IpAddr>() {
            classifications.push(IpClassification {
                ip: ip.clone(),
                kind: classify_ip(addr).to_string(),
            });
        }
    }
    Ok(InfoReport {
        target: host,
        generated_at: Utc::now().to_rfc3339(),
        resolved_ips: resolved,
        ip_classifications: classifications,
    })
}

fn classify_ip(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                "loopback"
            } else if v4.is_private() {
                "private"
            } else if v4.is_link_local() {
                "link_local"
            } else if v4.is_broadcast() {
                "broadcast"
            } else if v4.is_unspecified() {
                "unspecified"
            } else {
                "public"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                "loopback"
            } else if v6.is_unique_local() {
                "private"
            } else if v6.is_unicast_link_local() {
                "link_local"
            } else if v6.is_unspecified() {
                "unspecified"
            } else {
                "public"
            }
        }
    }
}

// Keep Duration import used
#[allow(dead_code)]
fn _timeout() -> Duration {
    Duration::from_secs(5)
}
