//! Adapters from real module outputs to the shared assessment report model.

use chrono::{DateTime, Utc};
use silber_common::{Result, SilberError};
use silber_report::{AssessmentReport, Finding};

use crate::info_gathering::InfoReport;
use crate::network::NetworkReport;
use crate::system::AuditReport;
use crate::vulnerability_assessment::{VaFindingClassification, VaReport};
use crate::web::WebReport;

pub fn assessment_status(report: &AssessmentReport) -> &'static str {
    if report
        .findings
        .iter()
        .any(|finding| finding.outcome.as_deref() == Some("Issue"))
    {
        "completed_with_issues"
    } else if report
        .findings
        .iter()
        .any(|finding| finding.outcome.as_deref() == Some("NotEvaluated"))
    {
        "completed_with_gaps"
    } else {
        "completed"
    }
}

pub fn system_audit_report(source: &AuditReport) -> Result<AssessmentReport> {
    let findings = source
        .findings
        .iter()
        .map(|finding| Finding {
            id: Some(finding.id.clone()),
            title: finding.title.clone(),
            severity: finding.severity,
            outcome: Some(finding.outcome.as_str().to_string()),
            confidence: None,
            classification: None,
            timestamp: None,
            affected_target: Some("local system".to_string()),
            assessment_module: Some("system_security".to_string()),
            evidence: finding.evidence.clone(),
            explanation: finding.description.clone(),
            remediation: finding.remediation.clone(),
        })
        .collect();
    let mut limitations = Vec::new();
    if let Some(note) = &source.coverage_note {
        limitations.push(note.clone());
    }
    let mut report = report_base(
        "System Security Audit",
        parse_timestamp(&source.generated_at)?,
        source.platform.as_str(),
        "local system",
        findings,
        vec![
            format!("Checks evaluated: {}", source.checks_run),
            format!("Issues found: {}", source.issues_found),
            format!("Not evaluated: {}", source.not_evaluated),
            format!("Audit coverage: {}", source.coverage.as_str()),
        ],
        limitations,
    );
    report.module_id = Some("system_security".to_string());
    Ok(report)
}

pub fn web_assessment_report(source: &WebReport) -> Result<AssessmentReport> {
    let findings = source
        .findings
        .iter()
        .map(|finding| Finding {
            id: Some(finding.id.clone()),
            title: finding.title.clone(),
            severity: finding.severity,
            outcome: Some(finding.outcome.as_str().to_string()),
            confidence: None,
            classification: None,
            timestamp: None,
            affected_target: Some(source.requested_url.clone()),
            assessment_module: Some("web_security".to_string()),
            evidence: finding.evidence.clone(),
            explanation: finding.description.clone(),
            remediation: finding.remediation.clone(),
        })
        .collect();
    let mut report = report_base(
        "Web Security Assessment",
        parse_timestamp(&source.generated_at)?,
        std::env::consts::OS,
        &source.requested_url,
        findings,
        vec![
            format!("Final URL: {}", source.final_url),
            format!("Requests made: {}", source.requests_made),
            format!("Checks run: {}", source.checks_run()),
            format!("Issues found: {}", source.issues_found()),
            format!("Not evaluated: {}", source.not_evaluated()),
            format!(
                "Response body bytes measured: {}{}",
                source.final_body_bytes_read,
                if source.final_body_truncated {
                    " (truncated)"
                } else {
                    ""
                }
            ),
        ],
        vec![
            "Read-only bounded GET inspection; response body content is not analyzed.".to_string(),
        ],
    );
    report.module_id = Some("web_security".to_string());
    Ok(report)
}

pub fn network_assessment_report(source: &NetworkReport) -> Result<AssessmentReport> {
    let findings = source
        .findings
        .iter()
        .map(|finding| Finding {
            id: Some(finding.id.clone()),
            title: finding.title.clone(),
            severity: finding.severity,
            outcome: Some(finding.outcome.as_str().to_string()),
            confidence: None,
            classification: None,
            timestamp: None,
            affected_target: Some(source.target_host.clone()),
            assessment_module: Some("network_security".to_string()),
            evidence: finding.evidence.clone(),
            explanation: finding.description.clone(),
            remediation: finding.remediation.clone(),
        })
        .collect();
    let mut methods = vec![
        format!("Resolved IP addresses: {}", source.resolved_ips.join(", ")),
        format!("Ports checked: {}", source.ports_checked.len()),
        format!("Checks run: {}", source.checks_run()),
        format!("Issues found: {}", source.issues_found()),
        format!("Not evaluated: {}", source.not_evaluated()),
    ];
    methods.extend(source.ports_checked.iter().map(|port| {
        format!(
            "TCP port {} ({}): {}",
            port.port,
            port.service_hint,
            if port.reachable {
                "reachable"
            } else {
                "not reachable"
            }
        )
    }));
    let mut report = report_base(
        "Network Security Assessment",
        parse_timestamp(&source.generated_at)?,
        std::env::consts::OS,
        &source.target_host,
        findings,
        methods,
        vec!["Bounded DNS and TCP reachability checks; no service exploitation.".to_string()],
    );
    report.module_id = Some("network_security".to_string());
    Ok(report)
}

pub fn information_gathering_report(source: &InfoReport) -> Result<AssessmentReport> {
    let findings = source
        .findings
        .iter()
        .map(|finding| Finding {
            id: Some(finding.id.clone()),
            title: finding.title.clone(),
            severity: finding.severity,
            outcome: Some(finding.outcome.clone()),
            confidence: None,
            classification: None,
            timestamp: None,
            affected_target: Some(source.target.clone()),
            assessment_module: Some("information_gathering".to_string()),
            evidence: finding.evidence.clone(),
            explanation: finding.description.clone(),
            remediation: finding.remediation.clone(),
        })
        .collect();
    let mut report = report_base(
        "Information Gathering Assessment",
        parse_timestamp(&source.generated_at)?,
        std::env::consts::OS,
        &source.target,
        findings,
        vec![
            format!("Target kind: {:?}", source.target_kind),
            format!("Resolved IP addresses: {}", source.resolved_ips.join(", ")),
            format!("DNS record lookups: {}", source.dns_records.len()),
            format!(
                "DNS records returned: {}",
                source
                    .dns_records
                    .iter()
                    .map(|record| record.records.len())
                    .sum::<usize>()
            ),
        ],
        vec![
            "DNS responses and address classifications are observations, not vulnerability or ownership determinations."
                .to_string(),
            "Resolver uses the host system configuration; external reputation, geolocation, and WHOIS sources are not queried."
                .to_string(),
        ],
    );
    report.module_id = Some("information_gathering".to_string());
    Ok(report)
}

pub fn vulnerability_assessment_report(source: &VaReport) -> Result<AssessmentReport> {
    let findings = source
        .findings
        .iter()
        .map(|finding| Finding {
            id: Some(finding.id.clone()),
            title: finding.title.clone(),
            severity: finding.severity,
            outcome: Some(match finding.classification {
                VaFindingClassification::Confirmed | VaFindingClassification::Potential => {
                    "Issue".to_string()
                }
                VaFindingClassification::Informational => "Informational".to_string(),
                VaFindingClassification::NotAssessable => "NotEvaluated".to_string(),
            }),
            confidence: Some(finding.confidence),
            classification: Some(finding.classification.as_str().to_string()),
            timestamp: Some(finding.timestamp.clone()),
            affected_target: Some(finding.affected_target.clone()),
            assessment_module: Some(finding.assessment_module.clone()),
            evidence: finding.evidence.clone(),
            explanation: format!(
                "{} Classification: {}.",
                finding.description,
                finding.classification.as_str()
            ),
            remediation: finding.remediation.clone(),
        })
        .collect();
    let mut limitations = vec![
        "Read-only assessment composed from existing Web, System, and Network checks; no exploit or CVE matching is performed."
            .to_string(),
        "Web profile inspects the target origin root and only follows in-scope, bounded HTTP(S) redirects."
            .to_string(),
    ];
    limitations.extend(
        source
            .errors
            .iter()
            .map(|error| format!("Assessment probe could not be completed: {error}")),
    );
    if source.profile == crate::vulnerability_assessment::AssessmentProfile::System {
        if let Some(coverage_note) = source
            .source_results
            .first()
            .and_then(|result| result.get("coverage_note"))
            .and_then(serde_json::Value::as_str)
        {
            limitations.push(coverage_note.to_string());
        }
    }
    let mut report = report_base(
        "Vulnerability Assessment",
        parse_timestamp(&source.generated_at)?,
        std::env::consts::OS,
        &source.target,
        findings,
        vec![
            format!("Profile: {}", source.profile.as_str()),
            format!("Execution status: {}", source.execution_status.as_str()),
            format!("Checks run: {}", source.checks_run),
            format!("Findings recorded: {}", source.findings.len()),
            format!("Source reports retained: {}", source.source_results.len()),
        ],
        limitations,
    );
    report.module_id = Some("vulnerability_assessment".to_string());
    Ok(report)
}

fn report_base(
    assessment_name: &str,
    timestamp: DateTime<Utc>,
    platform: &str,
    authorized_scope: &str,
    findings: Vec<Finding>,
    analysis_methods: Vec<String>,
    known_limitations: Vec<String>,
) -> AssessmentReport {
    AssessmentReport {
        assessment_id: None,
        module_id: None,
        status: None,
        assessment_name: assessment_name.to_string(),
        timestamp,
        platform: platform.to_string(),
        authorized_scope: authorized_scope.to_string(),
        analysis_methods,
        findings,
        known_limitations,
    }
}

fn parse_timestamp(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|timestamp| timestamp.with_timezone(&Utc))
        .map_err(|error| SilberError::Config(format!("invalid module result timestamp: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::audit_system;
    use crate::vulnerability_assessment::{
        AssessmentProfile, VaExecutionStatus, VaFinding, VaFindingClassification, VaReport,
    };

    #[test]
    fn system_adapter_preserves_finding_identity_outcome_and_scope() {
        let source = audit_system();
        let report = system_audit_report(&source).expect("system report converts");
        assert_eq!(report.module_id.as_deref(), Some("system_security"));
        assert_eq!(report.authorized_scope, "local system");
        assert_eq!(report.findings.len(), source.findings.len());
        for (converted, original) in report.findings.iter().zip(&source.findings) {
            assert_eq!(converted.id.as_deref(), Some(original.id.as_str()));
            assert_eq!(
                converted.outcome.as_deref(),
                Some(original.outcome.as_str())
            );
            assert_eq!(converted.evidence, original.evidence);
        }
    }

    #[test]
    fn information_gathering_adapter_preserves_dns_errors_and_observations() {
        let source = InfoReport {
            target: "example.com".to_string(),
            target_kind: crate::info_gathering::TargetKind::Domain,
            generated_at: Utc::now().to_rfc3339(),
            resolved_ips: vec!["192.0.2.1".to_string()],
            ip_classifications: vec![],
            dns_records: vec![crate::info_gathering::DnsRecordResult {
                record_type: crate::info_gathering::DnsRecordType::A,
                status: crate::info_gathering::DnsLookupStatus::Found,
                records: vec!["192.0.2.1".to_string()],
                error: None,
            }],
            findings: vec![crate::info_gathering::InfoFinding {
                id: "INFO-DNS-A".to_string(),
                title: "DNS A lookup".to_string(),
                description: "Read-only A record lookup.".to_string(),
                severity: silber_common::Severity::Informational,
                evidence: "192.0.2.1".to_string(),
                outcome: "Observed".to_string(),
                remediation: "No security conclusion is inferred from DNS data alone.".to_string(),
            }],
        };
        let report = information_gathering_report(&source).expect("report conversion");
        assert_eq!(report.module_id.as_deref(), Some("information_gathering"));
        assert_eq!(report.authorized_scope, "example.com");
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id.as_deref(), Some("INFO-DNS-A"));
        assert_eq!(report.findings[0].evidence, "192.0.2.1");
        assert_eq!(report.findings[0].outcome.as_deref(), Some("Observed"));
        for format in [
            silber_report::ReportFormat::Json,
            silber_report::ReportFormat::Markdown,
            silber_report::ReportFormat::Html,
            silber_report::ReportFormat::Csv,
        ] {
            let rendered = report.render(format).expect("report renders");
            assert!(rendered.contains("192.0.2.1"));
            assert!(rendered.contains("INFO-DNS-A"));
        }
    }

    #[test]
    fn va_adapter_preserves_confidence_target_module_and_empty_state() {
        let source = VaReport {
            target: "https://example.test/".to_string(),
            profile: AssessmentProfile::Web,
            generated_at: Utc::now().to_rfc3339(),
            execution_status: VaExecutionStatus::CompletedWithIssues,
            checks_run: 4,
            findings: vec![VaFinding {
                id: "VA-HTTP-WEB-HDR-CSP".to_string(),
                title: "Content-Security-Policy header is missing".to_string(),
                description: "A direct response observation.".to_string(),
                severity: silber_common::Severity::Medium,
                confidence: silber_common::Confidence::Confirmed,
                classification: VaFindingClassification::Confirmed,
                evidence: "Content-Security-Policy: missing".to_string(),
                affected_target: "http://example.test/".to_string(),
                assessment_module: "web_security".to_string(),
                remediation: "Configure the header.".to_string(),
                timestamp: Utc::now().to_rfc3339(),
            }],
            errors: Vec::new(),
            source_results: vec![serde_json::json!({"requests_made": 1})],
        };
        let report = vulnerability_assessment_report(&source).expect("VA report converts");
        let finding = &report.findings[0];
        assert_eq!(
            report.module_id.as_deref(),
            Some("vulnerability_assessment")
        );
        assert_eq!(finding.id.as_deref(), Some("VA-HTTP-WEB-HDR-CSP"));
        assert_eq!(finding.outcome.as_deref(), Some("Issue"));
        assert_eq!(
            finding.confidence,
            Some(silber_common::Confidence::Confirmed)
        );
        assert_eq!(finding.classification.as_deref(), Some("Confirmed"));
        assert!(finding.timestamp.is_some());
        assert_eq!(
            finding.affected_target.as_deref(),
            Some("http://example.test/")
        );
        assert_eq!(finding.assessment_module.as_deref(), Some("web_security"));
        for format in [
            silber_report::ReportFormat::Json,
            silber_report::ReportFormat::Markdown,
            silber_report::ReportFormat::Html,
            silber_report::ReportFormat::Csv,
        ] {
            let rendered = report.render(format).expect("VA report renders");
            assert!(rendered.contains("VA-HTTP-WEB-HDR-CSP"));
            assert!(rendered.contains("Content-Security-Policy: missing"));
            assert!(rendered.contains("web_security"));
            assert!(rendered.contains("Confirmed"));
        }

        let empty = VaReport {
            target: "https://example.test/".to_string(),
            profile: AssessmentProfile::Web,
            generated_at: Utc::now().to_rfc3339(),
            execution_status: VaExecutionStatus::Completed,
            checks_run: 4,
            findings: Vec::new(),
            errors: Vec::new(),
            source_results: vec![serde_json::json!({"requests_made": 1})],
        };
        assert!(vulnerability_assessment_report(&empty)
            .unwrap()
            .findings
            .is_empty());
    }
}
