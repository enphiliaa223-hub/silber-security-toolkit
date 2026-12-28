//! Adapters from real module outputs to the shared assessment report model.

use chrono::{DateTime, Utc};
use silber_common::{Result, SilberError};
use silber_report::{AssessmentReport, Finding};

use crate::network::NetworkReport;
use crate::system::AuditReport;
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
}
