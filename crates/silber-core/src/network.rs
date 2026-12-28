//! Read-only Network Security module: bounded DNS resolution and authorized
//! TCP reachability diagnostics.
//!
//! Safety model: only an explicitly supplied hostname or IP address is checked,
//! with a strict upper bound on port count (MAX_PORTS = 16), per-port connect
//! timeout (DEFAULT_CONNECT_TIMEOUT = 2s), and overall scan budget
//! (NETWORK_BUDGET = 15s). There is no raw socket sniffing, no unbounded port
//! sweeping, no exploitation, and no shell execution.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use silber_common::{ModuleId, Result, Severity, SilberError, VERSION};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

/// Default per-port TCP connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Overall wall-clock budget for a single network check.
pub const NETWORK_BUDGET: Duration = Duration::from_secs(15);
/// Maximum number of explicit ports allowed in a single check.
pub const MAX_PORTS: usize = 16;
/// Maximum accepted target host length (RFC 1035 hostname limit).
pub const MAX_HOST_CHARS: usize = 253;
/// Default bounded ports checked when `--ports` is omitted.
pub const DEFAULT_PORTS: &[u16] = &[22, 80, 443];

/// Outcome of a network security check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkFindingOutcome {
    Passed,
    Issue,
    NotEvaluated,
}

impl NetworkFindingOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Issue => "Issue",
            Self::NotEvaluated => "NotEvaluated",
        }
    }
}

/// A single read-only network security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFinding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub evidence: String,
    pub remediation: String,
    pub outcome: NetworkFindingOutcome,
}

/// Observed state of an explicitly checked TCP port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortObservation {
    pub port: u16,
    pub reachable: bool,
    pub service_hint: &'static str,
}

/// Structured result of a bounded network security check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkReport {
    pub target_host: String,
    pub generated_at: String,
    pub silber_version: &'static str,
    pub resolved_ips: Vec<String>,
    pub ports_checked: Vec<PortObservation>,
    pub findings: Vec<NetworkFinding>,
}

impl NetworkReport {
    pub fn issues_found(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.outcome == NetworkFindingOutcome::Issue)
            .count()
    }

    pub fn not_evaluated(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.outcome == NetworkFindingOutcome::NotEvaluated)
            .count()
    }

    pub fn checks_run(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.outcome != NetworkFindingOutcome::NotEvaluated)
            .count()
    }
}

/// Network Security module registered in the SILBER core registry.
pub struct NetworkSecurityModule;

impl SecurityModule for NetworkSecurityModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::NetworkSecurity,
            name: "Network Security",
            summary: "Bounded DNS resolution and authorized TCP port reachability diagnostics",
            status: ModuleStatus::Ready,
        }
    }

    fn execute(&self, target: &str) -> Result<String> {
        let report = check_network(target, DEFAULT_PORTS)?;
        serde_json::to_string_pretty(&report)
            .map_err(|e| SilberError::Config(format!("failed to serialize network report: {e}")))
    }
}

/// Validates an explicit target host (domain name or IPv4/IPv6 literal).
pub fn validate_host(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SilberError::Validation(
            "target host must not be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_HOST_CHARS {
        return Err(SilberError::Validation(format!(
            "target host is too long (maximum {MAX_HOST_CHARS} characters)"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) || trimmed.chars().any(char::is_control) {
        return Err(SilberError::Validation(
            "target host must not contain whitespace or control characters".to_string(),
        ));
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(IpAddr::V6(v6)) = inner.parse::<IpAddr>() {
            return Ok(v6.to_string());
        }
        return Err(SilberError::Validation(
            "invalid bracketed IPv6 address".to_string(),
        ));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return Err(SilberError::Validation(
            "target host must be a hostname or IP address, not a URL".to_string(),
        ));
    }
    if trimmed.contains(':') && trimmed.parse::<IpAddr>().is_err() {
        return Err(SilberError::Validation(
            "target host must not include a port; use --ports instead".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Parses and bounds a comma-separated list of TCP ports (1..=65535, max `MAX_PORTS`).
pub fn parse_ports(raw: &str) -> Result<Vec<u16>> {
    let mut unique = BTreeSet::new();
    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let port: u16 = token.parse().map_err(|_| {
            SilberError::Validation(format!("invalid TCP port '{token}' (expected 1-65535)"))
        })?;
        if port == 0 {
            return Err(SilberError::Validation(
                "TCP port 0 is not valid for reachability checks".to_string(),
            ));
        }
        unique.insert(port);
        if unique.len() > MAX_PORTS {
            return Err(SilberError::Validation(format!(
                "too many ports requested (maximum {MAX_PORTS} per check)"
            )));
        }
    }
    if unique.is_empty() {
        return Err(SilberError::Validation(
            "at least one valid TCP port (1-65535) is required".to_string(),
        ));
    }
    Ok(unique.into_iter().collect())
}

/// Runs a bounded, read-only network check against an explicit authorized host.
pub fn check_network(raw_host: &str, ports: &[u16]) -> Result<NetworkReport> {
    check_network_with_timeout(raw_host, ports, DEFAULT_CONNECT_TIMEOUT)
}

/// Runs a bounded network check with an explicit per-port connect timeout.
pub fn check_network_with_timeout(
    raw_host: &str,
    ports: &[u16],
    connect_timeout: Duration,
) -> Result<NetworkReport> {
    let host = validate_host(raw_host)?;
    if ports.is_empty() {
        return Err(SilberError::Validation(
            "at least one TCP port is required".to_string(),
        ));
    }
    let mut unique_ports = BTreeSet::new();
    for &p in ports {
        if p == 0 {
            return Err(SilberError::Validation(
                "TCP port 0 is not valid for reachability checks".to_string(),
            ));
        }
        unique_ports.insert(p);
        if unique_ports.len() > MAX_PORTS {
            return Err(SilberError::Validation(format!(
                "too many ports requested (maximum {MAX_PORTS} per check)"
            )));
        }
    }

    let deadline = Instant::now() + NETWORK_BUDGET;
    let resolved_ips = resolve_host_bounded(&host, deadline)?;
    let probe_ips: Vec<IpAddr> = resolved_ips.iter().copied().take(4).collect();

    let mut observations = Vec::with_capacity(unique_ports.len());
    let mut budget_exhausted = false;

    for &port in &unique_ports {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            budget_exhausted = true;
            break;
        };
        if remaining.is_zero() {
            budget_exhausted = true;
            break;
        }
        let mut reachable = false;
        for &ip in &probe_ips {
            let Some(ip_remaining) = deadline.checked_duration_since(Instant::now()) else {
                budget_exhausted = true;
                break;
            };
            if ip_remaining.is_zero() {
                budget_exhausted = true;
                break;
            }
            let addr = SocketAddr::new(ip, port);
            if TcpStream::connect_timeout(&addr, connect_timeout.min(ip_remaining)).is_ok() {
                reachable = true;
                break;
            }
        }
        if budget_exhausted {
            break;
        }
        observations.push(PortObservation {
            port,
            reachable,
            service_hint: service_hint(port),
        });
    }

    let requested_ports: Vec<u16> = unique_ports.into_iter().collect();
    let findings = build_findings(
        &host,
        &resolved_ips,
        &requested_ports,
        &observations,
        budget_exhausted,
    );

    Ok(NetworkReport {
        target_host: host,
        generated_at: Utc::now().to_rfc3339(),
        silber_version: VERSION,
        resolved_ips: resolved_ips.into_iter().map(|ip| ip.to_string()).collect(),
        ports_checked: observations,
        findings,
    })
}

fn resolve_host_bounded(host: &str, deadline: Instant) -> Result<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return Err(SilberError::Network(
            "network check exceeded time budget before DNS resolution".to_string(),
        ));
    };
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = (host_owned.as_str(), 0u16)
            .to_socket_addrs()
            .map(|addrs| {
                let mut ips = Vec::new();
                for addr in addrs {
                    if !ips.contains(&addr.ip()) {
                        ips.push(addr.ip());
                    }
                }
                ips
            })
            .map_err(|e| format!("DNS resolution failed for {host_owned}: {e}"));
        let _ = tx.send(res);
    });
    match rx.recv_timeout(remaining) {
        Ok(Ok(ips)) if !ips.is_empty() => Ok(ips),
        Ok(Ok(_)) => Err(SilberError::Network(format!(
            "DNS resolution returned no addresses for {host}"
        ))),
        Ok(Err(msg)) => Err(SilberError::Network(msg)),
        Err(_) => Err(SilberError::Network(format!(
            "DNS resolution timed out for {host}"
        ))),
    }
}

fn build_findings(
    host: &str,
    resolved_ips: &[IpAddr],
    requested_ports: &[u16],
    observations: &[PortObservation],
    budget_exhausted: bool,
) -> Vec<NetworkFinding> {
    let mut findings = Vec::new();

    let ip_list: Vec<String> = resolved_ips.iter().map(|ip| ip.to_string()).collect();
    findings.push(NetworkFinding {
        id: "NET-DNS-RESOLVE".to_string(),
        title: "Host address resolution".to_string(),
        description: "Verifies that the target host resolves to one or more IP addresses."
            .to_string(),
        severity: Severity::Informational,
        evidence: format!("{host} -> {}", ip_list.join(", ")),
        remediation: "No action required.".to_string(),
        outcome: NetworkFindingOutcome::Passed,
    });

    let all_loopback = !resolved_ips.is_empty() && resolved_ips.iter().all(|ip| ip.is_loopback());
    findings.push(NetworkFinding {
        id: "NET-SCOPE-EXPOSURE".to_string(),
        title: "Network address scope".to_string(),
        description: "Checks whether the target resolves exclusively to loopback addresses."
            .to_string(),
        severity: Severity::Informational,
        evidence: if all_loopback {
            "Target resolves strictly to loopback addresses.".to_string()
        } else {
            "Target resolves to non-loopback address(es).".to_string()
        },
        remediation:
            "Restrict internal administrative services to loopback or private management networks."
                .to_string(),
        outcome: NetworkFindingOutcome::Passed,
    });

    if budget_exhausted {
        findings.push(NetworkFinding {
            id: "NET-SCAN-BUDGET".to_string(),
            title: "Network check time budget".to_string(),
            description: "Checks whether all requested ports completed within the 15s budget."
                .to_string(),
            severity: Severity::Low,
            evidence: format!(
                "Time budget exhausted after checking {} port(s).",
                observations.len()
            ),
            remediation: "Check fewer ports per invocation or verify network latency.".to_string(),
            outcome: NetworkFindingOutcome::NotEvaluated,
        });
    }

    let cleartext_open: Vec<String> = observations
        .iter()
        .filter(|o| o.reachable && matches!(o.port, 21 | 23 | 80 | 8080))
        .map(|o| format!("{} ({})", o.port, o.service_hint))
        .collect();

    let cleartext_skipped = budget_exhausted
        && requested_ports
            .iter()
            .filter(|p| matches!(p, 21 | 23 | 80 | 8080))
            .any(|p| !observations.iter().any(|o| o.port == *p));

    if cleartext_open.is_empty() && cleartext_skipped {
        findings.push(NetworkFinding {
            id: "NET-CLEARTEXT-PORTS".to_string(),
            title: "Cleartext service exposure".to_string(),
            description: "Checks whether common cleartext ports (21, 23, 80, 8080) are reachable."
                .to_string(),
            severity: Severity::Medium,
            evidence: "Not all requested cleartext ports could be checked within time budget."
                .to_string(),
            remediation: "Prefer encrypted protocols (HTTPS, SSH, SFTP).".to_string(),
            outcome: NetworkFindingOutcome::NotEvaluated,
        });
    } else if cleartext_open.is_empty() {
        findings.push(NetworkFinding {
            id: "NET-CLEARTEXT-PORTS".to_string(),
            title: "Cleartext service exposure".to_string(),
            description: "Checks whether common cleartext ports (21, 23, 80, 8080) are reachable."
                .to_string(),
            severity: Severity::Medium,
            evidence: "None of the checked cleartext ports were reachable.".to_string(),
            remediation: "Prefer encrypted protocols (HTTPS, SSH, SFTP).".to_string(),
            outcome: NetworkFindingOutcome::Passed,
        });
    } else {
        findings.push(NetworkFinding {
            id: "NET-CLEARTEXT-PORTS".to_string(),
            title: "Cleartext service exposure".to_string(),
            description: "Checks whether common cleartext ports (21, 23, 80, 8080) are reachable."
                .to_string(),
            severity: Severity::Medium,
            evidence: format!("Reachable cleartext port(s): {}", cleartext_open.join(", ")),
            remediation:
                "Disable legacy cleartext protocols (Telnet/FTP) and redirect HTTP to HTTPS."
                    .to_string(),
            outcome: NetworkFindingOutcome::Issue,
        });
    }

    let admin_open: Vec<String> = observations
        .iter()
        .filter(|o| !all_loopback && o.reachable && matches!(o.port, 22 | 3389 | 5900))
        .map(|o| format!("{} ({})", o.port, o.service_hint))
        .collect();

    let admin_skipped = budget_exhausted
        && !all_loopback
        && requested_ports
            .iter()
            .filter(|p| matches!(p, 22 | 3389 | 5900))
            .any(|p| !observations.iter().any(|o| o.port == *p));

    if !all_loopback && !admin_open.is_empty() {
        findings.push(NetworkFinding {
            id: "NET-REMOTE-ADMIN".to_string(),
            title: "Remote administration ports reachable".to_string(),
            description: "Checks whether remote administration ports (22, 3389, 5900) are reachable on non-loopback addresses."
                .to_string(),
            severity: Severity::Low,
            evidence: format!("Reachable remote admin port(s): {}", admin_open.join(", ")),
            remediation: "Restrict SSH/RDP/VNC access via firewall rules, VPN, or allowlists."
                .to_string(),
            outcome: NetworkFindingOutcome::Issue,
        });
    } else if admin_skipped {
        findings.push(NetworkFinding {
            id: "NET-REMOTE-ADMIN".to_string(),
            title: "Remote administration ports reachable".to_string(),
            description: "Checks whether remote administration ports (22, 3389, 5900) are reachable on non-loopback addresses."
                .to_string(),
            severity: Severity::Low,
            evidence: "Not all requested remote admin ports could be checked within time budget."
                .to_string(),
            remediation: "Keep remote administration services behind firewall allowlists.".to_string(),
            outcome: NetworkFindingOutcome::NotEvaluated,
        });
    } else {
        findings.push(NetworkFinding {
            id: "NET-REMOTE-ADMIN".to_string(),
            title: "Remote administration ports reachable".to_string(),
            description: "Checks whether remote administration ports (22, 3389, 5900) are reachable on non-loopback addresses."
                .to_string(),
            severity: Severity::Low,
            evidence: if all_loopback {
                "Loopback target; external exposure not applicable.".to_string()
            } else {
                "No checked remote administration ports were reachable.".to_string()
            },
            remediation: "Keep remote administration services behind firewall allowlists.".to_string(),
            outcome: NetworkFindingOutcome::Passed,
        });
    }

    findings
}

fn service_hint(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        143 => "imap",
        443 => "https",
        445 => "smb",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        _ => "tcp",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn host_validation_rejects_urls_whitespace_and_empty() {
        assert!(validate_host("").is_err());
        assert!(validate_host("   ").is_err());
        assert!(validate_host("https://example.com").is_err());
        assert!(validate_host("example.com/path").is_err());
        assert!(validate_host("user@example.com").is_err());
        assert!(validate_host("bad host").is_err());
        assert!(validate_host("example.com:80").is_err());
        assert!(validate_host("example.com?q=1").is_err());
        assert!(validate_host("example.com#frag").is_err());
        assert!(validate_host("example.com\\path").is_err());
        assert!(validate_host("[invalid]").is_err());
        assert_eq!(validate_host("[::1]").unwrap(), "::1");
        assert_eq!(validate_host("::1").unwrap(), "::1");
        assert_eq!(validate_host("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(validate_host("localhost").unwrap(), "localhost");
    }

    #[test]
    fn port_parser_enforces_bounds_and_deduplicates() {
        assert_eq!(parse_ports("443, 80, 443").unwrap(), vec![80, 443]);
        assert!(parse_ports("").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("abc").is_err());
        let too_many: Vec<String> = (1..=17).map(|p| p.to_string()).collect();
        assert!(parse_ports(&too_many.join(",")).is_err());
    }

    #[test]
    fn check_network_detects_local_listener_and_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let open_port = listener.local_addr().unwrap().port();

        let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind temp listener");
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let report = check_network_with_timeout(
            "127.0.0.1",
            &[open_port, closed_port],
            Duration::from_millis(300),
        )
        .expect("network check");
        assert_eq!(report.target_host, "127.0.0.1");
        assert_eq!(report.resolved_ips, vec!["127.0.0.1"]);

        let open_obs = report
            .ports_checked
            .iter()
            .find(|p| p.port == open_port)
            .unwrap();
        assert!(open_obs.reachable);

        let closed_obs = report
            .ports_checked
            .iter()
            .find(|p| p.port == closed_port)
            .unwrap();
        assert!(!closed_obs.reachable);
    }

    #[test]
    fn module_reports_ready_and_executes_loopback() {
        let module = NetworkSecurityModule;
        assert_eq!(module.descriptor().status, ModuleStatus::Ready);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let report =
            check_network_with_timeout("127.0.0.1", &[port], Duration::from_millis(200)).unwrap();
        assert_eq!(report.issues_found(), 0);
        assert!(report.checks_run() >= 4);
    }
}
