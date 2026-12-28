//! Read-only DNS records and IP classification for explicit targets.

use chrono::Utc;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioResolver;
use serde::{Deserialize, Serialize};
use silber_common::{ModuleId, Result, Severity, SilberError};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::timeout;
use url::Host;

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

pub const MAX_HOST_CHARS: usize = 253;
pub const MAX_HOST_INPUT_BYTES: usize = 1024;
pub const MAX_DNS_RECORDS: usize = 32;
pub const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_RECORD_TYPES: &[DnsRecordType] = &[
    DnsRecordType::A,
    DnsRecordType::Aaaa,
    DnsRecordType::Mx,
    DnsRecordType::Ns,
    DnsRecordType::Txt,
    DnsRecordType::Cname,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DnsRecordType {
    A,
    Aaaa,
    Mx,
    Ns,
    Txt,
    Cname,
}

impl DnsRecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Txt => "TXT",
            Self::Cname => "CNAME",
        }
    }

    fn as_hickory(self) -> RecordType {
        match self {
            Self::A => RecordType::A,
            Self::Aaaa => RecordType::AAAA,
            Self::Mx => RecordType::MX,
            Self::Ns => RecordType::NS,
            Self::Txt => RecordType::TXT,
            Self::Cname => RecordType::CNAME,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Domain,
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsLookupStatus {
    Found,
    NoRecords,
    NxDomain,
    ServFail,
    TimedOut,
    ResolverError,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordResult {
    pub record_type: DnsRecordType,
    pub status: DnsLookupStatus,
    pub records: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoReport {
    pub target: String,
    pub target_kind: TargetKind,
    pub generated_at: String,
    pub resolved_ips: Vec<String>,
    pub ip_classifications: Vec<IpClassification>,
    pub dns_records: Vec<DnsRecordResult>,
    pub findings: Vec<InfoFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpClassification {
    pub ip: String,
    pub family: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfoFinding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub evidence: String,
    pub outcome: String,
    pub remediation: String,
}

#[derive(Debug, Clone)]
pub enum ResolverResponse {
    Records(Vec<String>),
    NoRecords,
    NxDomain,
    ServFail,
    TimedOut,
    Error(String),
}

pub trait DnsResolver: Clone + Send + Sync + 'static {
    fn lookup(
        &self,
        name: String,
        record_type: DnsRecordType,
    ) -> impl std::future::Future<Output = ResolverResponse> + Send;
}

#[derive(Clone)]
pub struct SystemDnsResolver {
    resolver: TokioResolver,
}

impl SystemDnsResolver {
    pub fn new() -> Result<Self> {
        let mut builder = TokioResolver::builder_tokio()
            .map_err(|error| SilberError::Config(format!("system DNS resolver: {error}")))?;
        builder.options_mut().timeout = DNS_QUERY_TIMEOUT;
        builder.options_mut().attempts = 1;
        Ok(Self {
            resolver: builder
                .build()
                .map_err(|error| SilberError::Config(format!("build DNS resolver: {error}")))?,
        })
    }
}

impl DnsResolver for SystemDnsResolver {
    async fn lookup(&self, name: String, record_type: DnsRecordType) -> ResolverResponse {
        match self.resolver.lookup(name, record_type.as_hickory()).await {
            Ok(lookup) => {
                let records: Vec<String> = lookup
                    .answers()
                    .iter()
                    .take(MAX_DNS_RECORDS)
                    .map(|record| record.data.to_string())
                    .collect();
                if records.is_empty() {
                    ResolverResponse::NoRecords
                } else {
                    ResolverResponse::Records(records)
                }
            }
            Err(error) => map_resolver_error(error),
        }
    }
}

#[derive(Clone)]
struct NoopDnsResolver;

impl DnsResolver for NoopDnsResolver {
    async fn lookup(&self, _name: String, _record_type: DnsRecordType) -> ResolverResponse {
        ResolverResponse::NoRecords
    }
}

fn map_resolver_error(error: NetError) -> ResolverResponse {
    if error.is_nx_domain()
        || matches!(
            error,
            NetError::Dns(DnsError::ResponseCode(ResponseCode::NXDomain))
        )
    {
        ResolverResponse::NxDomain
    } else if error.is_no_records_found() {
        ResolverResponse::NoRecords
    } else if matches!(
        error,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))
    ) {
        ResolverResponse::ServFail
    } else if matches!(error, NetError::Timeout) {
        ResolverResponse::TimedOut
    } else {
        ResolverResponse::Error(error.to_string())
    }
}

pub struct InformationGatheringModule;

impl SecurityModule for InformationGatheringModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::InformationGathering,
            name: "Information Gathering",
            summary: "Bounded DNS record lookups and IP address classification",
            status: ModuleStatus::Ready,
        }
    }

    fn execute(&self, target: &str) -> Result<String> {
        let report = gather(target)?;
        serde_json::to_string_pretty(&report)
            .map_err(|error| SilberError::Config(format!("serialize DNS result: {error}")))
    }
}

pub fn validate_host(raw: &str) -> Result<String> {
    let input = raw.trim();
    if input.is_empty() || input.len() > MAX_HOST_INPUT_BYTES {
        return Err(SilberError::Validation("invalid host".into()));
    }
    if input.starts_with('[') || input.ends_with(']') {
        if let (Some(inner), Some(_)) = (input.strip_prefix('['), input.strip_suffix(']')) {
            if let Some(inner) = inner.strip_suffix(']') {
                if let Ok(IpAddr::V6(ip)) = IpAddr::from_str(inner) {
                    return Ok(ip.to_string());
                }
            }
        }
        return Err(SilberError::Validation(
            "invalid bracketed IP address".into(),
        ));
    }
    if let Ok(ip) = IpAddr::from_str(input) {
        return Ok(ip.to_string());
    }
    if input
        .chars()
        .any(|character| matches!(character, ':' | '/' | '\\' | '@' | '?' | '#' | '%'))
    {
        return Err(SilberError::Validation("invalid host".into()));
    }
    if input
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
        && input.contains('.')
    {
        return Err(SilberError::Validation("malformed IP address".to_string()));
    }

    let parsed = Host::parse(input)
        .map_err(|_| SilberError::Validation("invalid domain or IP address".into()))?;
    let Host::Domain(domain) = parsed else {
        return Err(SilberError::Validation(
            "invalid domain or IP address".into(),
        ));
    };
    let normalized = domain
        .strip_suffix('.')
        .unwrap_or(&domain)
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > MAX_HOST_CHARS
        || normalized.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(SilberError::Validation(
            "invalid domain label or length".into(),
        ));
    }
    Ok(normalized)
}

pub fn gather(target: &str) -> Result<InfoReport> {
    let target = validate_host(target)?;
    std::thread::Builder::new()
        .name("silber-dns-gather".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| SilberError::Config(format!("create DNS runtime: {error}")))?;
            runtime.block_on(gather_async(&target, DEFAULT_RECORD_TYPES))
        })
        .map_err(|error| SilberError::Config(format!("start DNS worker thread: {error}")))?
        .join()
        .map_err(|_| SilberError::Config("DNS worker thread terminated unexpectedly".into()))?
}

pub async fn gather_async(target: &str, record_types: &[DnsRecordType]) -> Result<InfoReport> {
    let host = validate_host(target)?;
    if IpAddr::from_str(&host).is_ok() {
        return gather_with_resolver(&host, record_types, DNS_QUERY_TIMEOUT, NoopDnsResolver).await;
    }
    let resolver = SystemDnsResolver::new()?;
    gather_with_resolver(&host, record_types, DNS_QUERY_TIMEOUT, resolver).await
}

pub async fn gather_with_resolver<R: DnsResolver>(
    target: &str,
    record_types: &[DnsRecordType],
    query_timeout: Duration,
    resolver: R,
) -> Result<InfoReport> {
    let host = validate_host(target)?;
    validate_record_types(record_types)?;
    let address = IpAddr::from_str(&host).ok();
    let target_kind = match address {
        Some(IpAddr::V4(_)) => TargetKind::Ipv4,
        Some(IpAddr::V6(_)) => TargetKind::Ipv6,
        None => TargetKind::Domain,
    };

    let mut lookups = HashMap::new();
    if address.is_some() {
        for record_type in record_types {
            lookups.insert(
                *record_type,
                DnsRecordResult {
                    record_type: *record_type,
                    status: DnsLookupStatus::NotApplicable,
                    records: Vec::new(),
                    error: None,
                },
            );
        }
    } else {
        let mut tasks = JoinSet::new();
        let fqdn = format!("{host}.");
        for record_type in record_types {
            let resolver = resolver.clone();
            let fqdn = fqdn.clone();
            let record_type = *record_type;
            tasks.spawn(async move {
                let result = match timeout(query_timeout, resolver.lookup(fqdn, record_type)).await
                {
                    Ok(response) => response_to_result(record_type, response),
                    Err(_) => DnsRecordResult {
                        record_type,
                        status: DnsLookupStatus::TimedOut,
                        records: Vec::new(),
                        error: Some(format!(
                            "DNS query exceeded {} ms",
                            query_timeout.as_millis()
                        )),
                    },
                };
                (record_type, result)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let (record_type, result) = joined.map_err(|error| {
                SilberError::Config(format!("DNS query worker failed: {error}"))
            })?;
            lookups.insert(record_type, result);
        }
    }

    let dns_records: Vec<_> = record_types
        .iter()
        .filter_map(|record_type| lookups.remove(record_type))
        .collect();
    let mut resolved_ips = Vec::new();
    if let Some(ip) = address {
        resolved_ips.push(ip);
    } else {
        for record in &dns_records {
            if matches!(record.record_type, DnsRecordType::A | DnsRecordType::Aaaa)
                && record.status == DnsLookupStatus::Found
            {
                for value in &record.records {
                    if let Ok(ip) = IpAddr::from_str(value) {
                        resolved_ips.push(ip);
                    }
                }
            }
        }
    }
    resolved_ips.sort();
    resolved_ips.dedup();
    let ip_classifications: Vec<_> = resolved_ips.iter().map(|ip| classify_ip(*ip)).collect();
    let findings = make_findings(&dns_records, &ip_classifications);

    Ok(InfoReport {
        target: host,
        target_kind,
        generated_at: Utc::now().to_rfc3339(),
        resolved_ips: resolved_ips.iter().map(ToString::to_string).collect(),
        ip_classifications,
        dns_records,
        findings,
    })
}

fn validate_record_types(record_types: &[DnsRecordType]) -> Result<()> {
    if record_types.is_empty() || record_types.len() > DEFAULT_RECORD_TYPES.len() {
        return Err(SilberError::Validation(
            "select between one and six DNS record types".into(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    if record_types
        .iter()
        .any(|record_type| !seen.insert(*record_type))
    {
        return Err(SilberError::Validation("duplicate DNS record type".into()));
    }
    Ok(())
}

fn response_to_result(record_type: DnsRecordType, response: ResolverResponse) -> DnsRecordResult {
    let (status, records, error) = match response {
        ResolverResponse::Records(records) => (
            DnsLookupStatus::Found,
            records.into_iter().take(MAX_DNS_RECORDS).collect(),
            None,
        ),
        ResolverResponse::NoRecords => (DnsLookupStatus::NoRecords, Vec::new(), None),
        ResolverResponse::NxDomain => (DnsLookupStatus::NxDomain, Vec::new(), None),
        ResolverResponse::ServFail => (DnsLookupStatus::ServFail, Vec::new(), None),
        ResolverResponse::TimedOut => (DnsLookupStatus::TimedOut, Vec::new(), None),
        ResolverResponse::Error(error) => (DnsLookupStatus::ResolverError, Vec::new(), Some(error)),
    };
    DnsRecordResult {
        record_type,
        status,
        records,
        error,
    }
}

fn classify_ip(ip: IpAddr) -> IpClassification {
    let (family, kind) = match ip {
        IpAddr::V4(v4) => (String::from("IPv4"), classify_ipv4(v4)),
        IpAddr::V6(v6) => (String::from("IPv6"), classify_ipv6(v6)),
    };
    IpClassification {
        ip: ip.to_string(),
        family,
        kind: kind.to_string(),
    }
}

fn classify_ipv4(ip: Ipv4Addr) -> &'static str {
    if ip.is_loopback() {
        "loopback"
    } else if ip.is_private() {
        "private"
    } else if ip.is_link_local() {
        "link_local"
    } else if ip.is_broadcast() {
        "broadcast"
    } else if ip.is_unspecified() {
        "unspecified"
    } else if ip.is_multicast() {
        "multicast"
    } else if ipv4_is_globally_routable(ip) {
        "public"
    } else {
        "special_or_reserved"
    }
}

fn classify_ipv6(ip: Ipv6Addr) -> &'static str {
    if ip.is_loopback() {
        "loopback"
    } else if ip.is_unique_local() {
        "private"
    } else if ip.is_unicast_link_local() {
        "link_local"
    } else if ip.is_unspecified() {
        "unspecified"
    } else if ip.is_multicast() {
        "multicast"
    } else if ipv6_is_global_unicast(ip) {
        "public"
    } else {
        "special_or_reserved"
    }
}

// Keep global-reachability exceptions from the IANA special-purpose registries explicit.
fn ipv4_is_globally_routable(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(octets[0] == 0
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192
            && octets[1] == 0
            && ((octets[2] == 0 && !matches!(octets[3], 9 | 10)) || octets[2] == 2))
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || octets[0] >= 240)
}

fn ipv6_is_global_unicast(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2..6].iter().all(|segment| *segment == 0)
    {
        return true;
    }
    if (segments[0] & 0xe000) != 0x2000
        || segments[0] == 0x2002
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
        || segments[0] == 0x5f00
    {
        return false;
    }
    if segments[0] == 0x2001 && segments[1] <= 0x01ff {
        return (segments[1] == 1
            && segments[2..7].iter().all(|segment| *segment == 0)
            && matches!(segments[7], 1..=3))
            || segments[1] == 3
            || (segments[1] == 4 && segments[2] == 0x0112)
            || matches!(segments[1] & 0xfff0, 0x20 | 0x30);
    }
    true
}

fn make_findings(
    records: &[DnsRecordResult],
    classifications: &[IpClassification],
) -> Vec<InfoFinding> {
    let mut findings: Vec<_> = records
        .iter()
        .map(|record| {
            let (outcome, evidence) = match record.status {
                DnsLookupStatus::Found => ("Observed", record.records.join(", ")),
                DnsLookupStatus::NoRecords => (
                    "NoRecords",
                    format!("No {} records returned.", record.record_type.as_str()),
                ),
                DnsLookupStatus::NxDomain => (
                    "NxDomain",
                    format!(
                        "The resolver returned NXDOMAIN for {}.",
                        record.record_type.as_str()
                    ),
                ),
                DnsLookupStatus::ServFail => (
                    "NotEvaluated",
                    format!(
                        "The resolver returned SERVFAIL for {}.",
                        record.record_type.as_str()
                    ),
                ),
                DnsLookupStatus::TimedOut => (
                    "NotEvaluated",
                    format!("The {} DNS query timed out.", record.record_type.as_str()),
                ),
                DnsLookupStatus::ResolverError => (
                    "NotEvaluated",
                    format!(
                        "{} lookup failed: {}",
                        record.record_type.as_str(),
                        record.error.as_deref().unwrap_or("resolver error")
                    ),
                ),
                DnsLookupStatus::NotApplicable => (
                    "NotApplicable",
                    format!(
                        "{} lookup was not run because the target is an IP address.",
                        record.record_type.as_str()
                    ),
                ),
            };
            InfoFinding {
                id: format!("INFO-DNS-{}", record.record_type.as_str()),
                title: format!("DNS {} lookup", record.record_type.as_str()),
                description: format!("Read-only {} record lookup.", record.record_type.as_str()),
                severity: Severity::Informational,
                evidence,
                outcome: outcome.to_string(),
                remediation: "No security conclusion is inferred from DNS data alone.".to_string(),
            }
        })
        .collect();
    findings.extend(classifications.iter().map(|classification| InfoFinding {
        id: format!("INFO-IP-{}", classification.ip.replace([':', '.'], "-")),
        title: format!("{} address classification", classification.family),
        description: "Address family and local/public scope classification.".to_string(),
        severity: Severity::Informational,
        evidence: format!(
            "{} is classified as {}.",
            classification.ip, classification.kind
        ),
        outcome: "Observed".to_string(),
        remediation:
            "No security conclusion is inferred from address classification alone.".to_string(),
    }));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct MockResolver {
        responses: Arc<Mutex<HashMap<DnsRecordType, ResolverResponse>>>,
    }

    impl DnsResolver for MockResolver {
        async fn lookup(&self, _name: String, record_type: DnsRecordType) -> ResolverResponse {
            self.responses
                .lock()
                .expect("mock resolver lock")
                .get(&record_type)
                .cloned()
                .unwrap_or(ResolverResponse::NoRecords)
        }
    }

    #[test]
    fn target_validation_normalizes_domains_and_accepts_ip_families() {
        assert_eq!(validate_host(" Example.COM. ").unwrap(), "example.com");
        assert_eq!(validate_host("1.1.1.1").unwrap(), "1.1.1.1");
        assert_eq!(
            validate_host("[2001:4860:4860::8888]").unwrap(),
            "2001:4860:4860::8888"
        );
    }

    #[test]
    fn target_validation_rejects_empty_malformed_and_url_inputs() {
        for input in [
            "",
            "   ",
            "bad..example",
            "-bad.example",
            "bad-.example",
            "999.1.1.1",
            "https://example.com",
            "example.com/path",
            "example .com",
            "bad_name.example",
            "[127.0.0.1]",
            "[2001:db8::1",
        ] {
            assert!(validate_host(input).is_err(), "accepted {input:?}");
        }
    }

    #[tokio::test]
    async fn all_supported_dns_record_types_are_queried_and_preserved() {
        let resolver = MockResolver::default();
        {
            let mut responses = resolver.responses.lock().expect("mock resolver lock");
            responses.insert(
                DnsRecordType::A,
                ResolverResponse::Records(vec!["192.0.2.10".into()]),
            );
            responses.insert(
                DnsRecordType::Aaaa,
                ResolverResponse::Records(vec!["2001:db8::10".into()]),
            );
            responses.insert(
                DnsRecordType::Mx,
                ResolverResponse::Records(vec!["10 mail.example.com.".into()]),
            );
            responses.insert(
                DnsRecordType::Ns,
                ResolverResponse::Records(vec!["ns1.example.com.".into()]),
            );
            responses.insert(
                DnsRecordType::Txt,
                ResolverResponse::Records(vec!["v=spf1 -all".into()]),
            );
            responses.insert(
                DnsRecordType::Cname,
                ResolverResponse::Records(vec!["alias.example.com.".into()]),
            );
        }

        let report = gather_with_resolver(
            "Example.com",
            DEFAULT_RECORD_TYPES,
            Duration::from_secs(1),
            resolver,
        )
        .await
        .expect("fixture gathering succeeds");
        assert_eq!(report.dns_records.len(), 6);
        assert_eq!(report.resolved_ips, vec!["192.0.2.10", "2001:db8::10"]);
        assert!(report
            .findings
            .iter()
            .any(|finding| { finding.id == "INFO-DNS-TXT" && finding.evidence == "v=spf1 -all" }));
        assert!(report.findings.iter().any(|finding| {
            finding.id == "INFO-IP-192-0-2-10" && finding.outcome == "Observed"
        }));
    }

    #[tokio::test]
    async fn dns_failures_and_empty_results_remain_distinct() {
        let resolver = MockResolver::default();
        resolver
            .responses
            .lock()
            .expect("mock resolver lock")
            .extend([
                (DnsRecordType::A, ResolverResponse::NxDomain),
                (DnsRecordType::Aaaa, ResolverResponse::ServFail),
                (DnsRecordType::Mx, ResolverResponse::TimedOut),
                (
                    DnsRecordType::Ns,
                    ResolverResponse::Error("resolver unavailable".to_string()),
                ),
                (DnsRecordType::Txt, ResolverResponse::NoRecords),
            ]);
        let report = gather_with_resolver(
            "example.com",
            &[
                DnsRecordType::A,
                DnsRecordType::Aaaa,
                DnsRecordType::Mx,
                DnsRecordType::Ns,
                DnsRecordType::Txt,
            ],
            Duration::from_secs(1),
            resolver,
        )
        .await
        .expect("DNS failures are represented, not discarded");
        assert_eq!(report.dns_records[0].status, DnsLookupStatus::NxDomain);
        assert_eq!(report.dns_records[1].status, DnsLookupStatus::ServFail);
        assert_eq!(report.dns_records[2].status, DnsLookupStatus::TimedOut);
        assert_eq!(report.dns_records[3].status, DnsLookupStatus::ResolverError);
        assert_eq!(report.dns_records[4].status, DnsLookupStatus::NoRecords);
        assert!(report
            .findings
            .iter()
            .any(|finding| { finding.id == "INFO-DNS-MX" && finding.outcome == "NotEvaluated" }));
    }

    #[test]
    fn hickory_transport_errors_are_classified_explicitly() {
        assert!(matches!(
            map_resolver_error(NetError::Timeout),
            ResolverResponse::TimedOut
        ));
        assert!(matches!(
            map_resolver_error(NetError::Dns(DnsError::ResponseCode(
                ResponseCode::ServFail
            ))),
            ResolverResponse::ServFail
        ));
        assert!(matches!(
            map_resolver_error(NetError::Dns(DnsError::ResponseCode(
                ResponseCode::NXDomain
            ))),
            ResolverResponse::NxDomain
        ));
    }

    #[tokio::test]
    async fn slow_resolver_times_out_and_ip_targets_are_classified_without_dns() {
        #[derive(Clone)]
        struct SlowResolver;

        impl DnsResolver for SlowResolver {
            async fn lookup(&self, _name: String, _record_type: DnsRecordType) -> ResolverResponse {
                std::future::pending().await
            }
        }

        let timed_out = gather_with_resolver(
            "example.com",
            &[DnsRecordType::A],
            Duration::from_millis(5),
            SlowResolver,
        )
        .await
        .expect("timed out query is represented");
        assert_eq!(timed_out.dns_records[0].status, DnsLookupStatus::TimedOut);

        let ip_report = gather_with_resolver(
            "127.0.0.1",
            DEFAULT_RECORD_TYPES,
            Duration::from_secs(1),
            MockResolver::default(),
        )
        .await
        .expect("IP classification succeeds");
        assert_eq!(ip_report.target_kind, TargetKind::Ipv4);
        assert_eq!(ip_report.resolved_ips, vec!["127.0.0.1"]);
        assert!(ip_report
            .dns_records
            .iter()
            .all(|record| record.status == DnsLookupStatus::NotApplicable));
        assert_eq!(ip_report.ip_classifications[0].kind, "loopback");
    }

    #[test]
    fn public_and_special_use_address_ranges_are_not_conflated() {
        assert_eq!(classify_ipv4(Ipv4Addr::new(192, 0, 0, 9)), "public");
        assert_eq!(
            classify_ipv4(Ipv4Addr::new(192, 0, 0, 8)),
            "special_or_reserved"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2001:2::1").unwrap()),
            "special_or_reserved"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2001:10::1").unwrap()),
            "special_or_reserved"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2001:20::1").unwrap()),
            "public"
        );
        for address in ["2001:21::1", "2001:2f::1", "2001:31::1", "2001:3f::1"] {
            assert_eq!(
                classify_ipv6(Ipv6Addr::from_str(address).unwrap()),
                "public",
                "{address}"
            );
        }
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2001:3::1").unwrap()),
            "public"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2001:4:112::1").unwrap()),
            "public"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2001:4860::1").unwrap()),
            "public"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("2002::1").unwrap()),
            "special_or_reserved"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("3fff::1").unwrap()),
            "special_or_reserved"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("5f00::1").unwrap()),
            "special_or_reserved"
        );
        assert_eq!(
            classify_ipv6(Ipv6Addr::from_str("64:ff9b::1").unwrap()),
            "public"
        );
    }

    #[test]
    fn legacy_sync_gather_api_remains_available_for_ip_targets() {
        let report = gather("127.0.0.1").expect("legacy sync API returns IP classification");
        assert_eq!(report.resolved_ips, vec!["127.0.0.1"]);
        assert_eq!(report.ip_classifications[0].kind, "loopback");
    }

    #[tokio::test]
    async fn rejects_empty_or_duplicate_record_selections() {
        assert!(gather_with_resolver(
            "example.com",
            &[],
            Duration::from_secs(1),
            MockResolver::default()
        )
        .await
        .is_err());
        assert!(gather_with_resolver(
            "example.com",
            &[DnsRecordType::A, DnsRecordType::A],
            Duration::from_secs(1),
            MockResolver::default()
        )
        .await
        .is_err());
    }

    #[test]
    fn record_results_are_limited_to_the_configured_maximum() {
        let result = response_to_result(
            DnsRecordType::Txt,
            ResolverResponse::Records((0..MAX_DNS_RECORDS + 5).map(|i| i.to_string()).collect()),
        );
        assert_eq!(result.records.len(), MAX_DNS_RECORDS);
    }
}
