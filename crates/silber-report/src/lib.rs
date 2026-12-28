//! Typed report structures and export formatters for SILBER.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use silber_common::{Confidence, Result, Severity, SilberError};

/// Supported report export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Markdown,
    Html,
    Csv,
}

/// Individual security finding within a report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub title: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment_module: Option<String>,
    pub evidence: String,
    pub explanation: String,
    pub remediation: String,
}

/// Complete assessment report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    pub assessment_name: String,
    pub timestamp: DateTime<Utc>,
    pub platform: String,
    pub authorized_scope: String,
    pub analysis_methods: Vec<String>,
    pub findings: Vec<Finding>,
    pub known_limitations: Vec<String>,
}

impl AssessmentReport {
    /// Renders the report into the requested format.
    pub fn render(&self, format: ReportFormat) -> Result<String> {
        match format {
            ReportFormat::Json => {
                serde_json::to_string_pretty(self).map_err(|e| SilberError::Config(e.to_string()))
            }
            ReportFormat::Markdown => Ok(self.render_markdown()),
            ReportFormat::Html => Ok(self.render_html()),
            ReportFormat::Csv => Ok(self.render_csv()),
        }
    }

    fn render_markdown(&self) -> String {
        let mut out = format!(
            "# {}\n\n- **Assessment ID:** {}\n- **Module:** {}\n- **Status:** {}\n- **Timestamp:** {}\n- **Platform:** {}\n- **Scope:** {}\n\n",
            self.assessment_name,
            self.assessment_id.as_deref().unwrap_or("not persisted"),
            self.module_id.as_deref().unwrap_or("unspecified"),
            self.status.as_deref().unwrap_or("unspecified"),
            self.timestamp.to_rfc3339(),
            self.platform,
            self.authorized_scope,
        );
        if !self.analysis_methods.is_empty() {
            out.push_str("## Analysis Summary\n\n");
            for method in &self.analysis_methods {
                out.push_str(&format!("- {method}\n"));
            }
            out.push('\n');
        }
        out.push_str(&format!("## Findings ({})\n\n", self.findings.len()));
        for f in &self.findings {
            out.push_str(&format!(
                "### {}{} ({:?}){}\n- **Classification:** {}\n- **Confidence:** {}\n- **Timestamp:** {}\n- **Affected target:** {}\n- **Assessment module:** {}\n- **Evidence:** {}\n- **Explanation:** {}\n- **Remediation:** {}\n\n",
                f.id
                    .as_deref()
                    .map(|id| format!("[{id}] "))
                    .unwrap_or_default(),
                f.title,
                f.severity,
                f.outcome
                    .as_deref()
                    .map(|outcome| format!(" — {outcome}"))
                    .unwrap_or_default(),
                f.classification.as_deref().unwrap_or("unspecified"),
                f.confidence.map(|confidence| confidence.as_str()).unwrap_or("unspecified"),
                f.timestamp.as_deref().unwrap_or("unspecified"),
                f.affected_target.as_deref().unwrap_or("unspecified"),
                f.assessment_module.as_deref().unwrap_or("unspecified"),
                f.evidence,
                f.explanation,
                f.remediation
            ));
        }
        if !self.known_limitations.is_empty() {
            out.push_str("## Known Limitations\n\n");
            for limitation in &self.known_limitations {
                out.push_str(&format!("- {limitation}\n"));
            }
        }
        out
    }

    fn render_html(&self) -> String {
        let mut out = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p><strong>Assessment ID:</strong> {} | <strong>Module:</strong> {} | <strong>Status:</strong> {} | <strong>Timestamp:</strong> {} | <strong>Platform:</strong> {} | <strong>Scope:</strong> {}</p>",
            escape_html(&self.assessment_name),
            escape_html(&self.assessment_name),
            escape_html(self.assessment_id.as_deref().unwrap_or("not persisted")),
            escape_html(self.module_id.as_deref().unwrap_or("unspecified")),
            escape_html(self.status.as_deref().unwrap_or("unspecified")),
            escape_html(&self.timestamp.to_rfc3339()),
            escape_html(&self.platform),
            escape_html(&self.authorized_scope)
        );
        if !self.analysis_methods.is_empty() {
            out.push_str("<h2>Analysis Summary</h2><ul>");
            for method in &self.analysis_methods {
                out.push_str(&format!("<li>{}</li>", escape_html(method)));
            }
            out.push_str("</ul>");
        }
        out.push_str(&format!("<h2>Findings ({})</h2>", self.findings.len()));
        for finding in &self.findings {
            out.push_str("<article>");
            out.push_str(&format!(
                "<h3>{}{} ({}){}</h3><p><strong>Classification:</strong> {}</p><p><strong>Confidence:</strong> {}</p><p><strong>Finding timestamp:</strong> {}</p><p><strong>Affected target:</strong> {}</p><p><strong>Assessment module:</strong> {}</p><p><strong>Evidence:</strong> {}</p><p><strong>Explanation:</strong> {}</p><p><strong>Remediation:</strong> {}</p>",
                finding
                    .id
                    .as_deref()
                    .map(|id| format!("[{}] ", escape_html(id)))
                    .unwrap_or_default(),
                escape_html(&finding.title),
                escape_html(finding.severity.as_str()),
                finding
                    .outcome
                    .as_deref()
                    .map(|outcome| format!(" — {}", escape_html(outcome)))
                    .unwrap_or_default(),
                escape_html(finding.classification.as_deref().unwrap_or("unspecified")),
                escape_html(
                    finding
                        .confidence
                        .map(|confidence| confidence.as_str())
                        .unwrap_or("unspecified"),
                ),
                escape_html(finding.timestamp.as_deref().unwrap_or("unspecified")),
                escape_html(
                    finding
                        .affected_target
                        .as_deref()
                        .unwrap_or("unspecified"),
                ),
                escape_html(
                    finding
                        .assessment_module
                        .as_deref()
                        .unwrap_or("unspecified"),
                ),
                escape_html(&finding.evidence),
                escape_html(&finding.explanation),
                escape_html(&finding.remediation)
            ));
            out.push_str("</article>");
        }
        if !self.known_limitations.is_empty() {
            out.push_str("<h2>Known Limitations</h2><ul>");
            for limitation in &self.known_limitations {
                out.push_str(&format!("<li>{}</li>", escape_html(limitation)));
            }
            out.push_str("</ul>");
        }
        out.push_str("</body></html>");
        out
    }

    fn render_csv(&self) -> String {
        let mut out = String::from(
            "assessment_id,module_id,status,assessment_name,timestamp,platform,authorized_scope,analysis_methods,known_limitations,title,finding_id,severity,outcome,confidence,classification,finding_timestamp,affected_target,assessment_module,evidence,explanation,remediation\n",
        );
        if self.findings.is_empty() {
            let mut fields = vec![
                escape_csv_field(self.assessment_id.as_deref().unwrap_or("")),
                escape_csv_field(self.module_id.as_deref().unwrap_or("")),
                escape_csv_field(self.status.as_deref().unwrap_or("")),
                escape_csv_field(&self.assessment_name),
                escape_csv_field(&self.timestamp.to_rfc3339()),
                escape_csv_field(&self.platform),
                escape_csv_field(&self.authorized_scope),
                escape_csv_field(&self.analysis_methods.join("; ")),
                escape_csv_field(&self.known_limitations.join("; ")),
            ];
            fields.extend((0..12).map(|_| String::new()));
            out.push_str(&csv_row(&fields));
        }
        for f in &self.findings {
            let fields = vec![
                escape_csv_field(self.assessment_id.as_deref().unwrap_or("")),
                escape_csv_field(self.module_id.as_deref().unwrap_or("")),
                escape_csv_field(self.status.as_deref().unwrap_or("")),
                escape_csv_field(&self.assessment_name),
                escape_csv_field(&self.timestamp.to_rfc3339()),
                escape_csv_field(&self.platform),
                escape_csv_field(&self.authorized_scope),
                escape_csv_field(&self.analysis_methods.join("; ")),
                escape_csv_field(&self.known_limitations.join("; ")),
                escape_csv_field(&f.title),
                escape_csv_field(f.id.as_deref().unwrap_or("")),
                escape_csv_field(f.severity.as_str()),
                escape_csv_field(f.outcome.as_deref().unwrap_or("")),
                escape_csv_field(
                    f.confidence
                        .map(|confidence| confidence.as_str())
                        .unwrap_or(""),
                ),
                escape_csv_field(f.classification.as_deref().unwrap_or("")),
                escape_csv_field(f.timestamp.as_deref().unwrap_or("")),
                escape_csv_field(f.affected_target.as_deref().unwrap_or("")),
                escape_csv_field(f.assessment_module.as_deref().unwrap_or("")),
                escape_csv_field(&f.evidence),
                escape_csv_field(&f.explanation),
                escape_csv_field(&f.remediation),
            ];
            out.push_str(&csv_row(&fields));
        }
        out
    }
}

fn csv_row(fields: &[String]) -> String {
    format!(
        "{}\n",
        fields
            .iter()
            .map(|field| format!("\"{field}\""))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn escape_csv_field(input: &str) -> String {
    let mut safe = input.to_string();
    let first = safe
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .as_bytes()
        .first()
        .copied();
    if matches!(first, Some(b'=') | Some(b'+') | Some(b'-') | Some(b'@')) {
        safe.insert(0, '\'');
    }
    safe.replace('"', "\"\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_renders_all_four_formats() {
        let report = AssessmentReport {
            assessment_id: None,
            module_id: None,
            status: None,
            assessment_name: "Baseline Check".to_string(),
            timestamp: Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec!["passive".to_string()],
            findings: vec![Finding {
                id: None,
                title: "Sample".to_string(),
                severity: Severity::Informational,
                outcome: None,
                confidence: None,
                classification: None,
                timestamp: None,
                affected_target: None,
                assessment_module: None,
                evidence: "none".to_string(),
                explanation: "test".to_string(),
                remediation: "none".to_string(),
            }],
            known_limitations: vec![],
        };

        assert!(report
            .render(ReportFormat::Json)
            .unwrap()
            .contains("Baseline Check"));
        assert!(report
            .render(ReportFormat::Markdown)
            .unwrap()
            .contains("# Baseline Check"));
        assert!(report
            .render(ReportFormat::Html)
            .unwrap()
            .contains("<h1>Baseline Check</h1>"));
        assert!(report.render(ReportFormat::Csv).unwrap().contains(
            "assessment_id,module_id,status,assessment_name,timestamp,platform,authorized_scope"
        ));
    }

    #[test]
    fn html_report_includes_findings_and_known_limitations() {
        let report = AssessmentReport {
            assessment_id: Some("assessment-1".to_string()),
            module_id: Some("web_security".to_string()),
            status: Some("completed".to_string()),
            assessment_name: "Baseline <Check>".to_string(),
            timestamp: Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec!["passive".to_string()],
            findings: vec![Finding {
                id: Some("WEB-HDR-CSP".to_string()),
                title: "Header & Exposure".to_string(),
                severity: Severity::Medium,
                outcome: Some("Issue".to_string()),
                confidence: Some(Confidence::High),
                classification: Some("Potential".to_string()),
                timestamp: Some("2025-01-02T03:04:05Z".to_string()),
                affected_target: Some("https://example.test/".to_string()),
                assessment_module: Some("web_security".to_string()),
                evidence: "Missing <header>".to_string(),
                explanation: "Response omitted the header".to_string(),
                remediation: "Add & test the header".to_string(),
            }],
            known_limitations: vec!["Passive only".to_string()],
        };

        let html = report.render(ReportFormat::Html).unwrap();
        assert!(html.contains("<h1>Baseline &lt;Check&gt;</h1>"));
        assert!(html.contains("Header &amp; Exposure (Medium)"));
        assert!(html.contains("[WEB-HDR-CSP]"));
        assert!(html.contains("Confidence:</strong> High"));
        assert!(html.contains("Classification:</strong> Potential"));
        assert!(html.contains("Finding timestamp:</strong> 2025-01-02T03:04:05Z"));
        assert!(html.contains("Affected target:</strong> https://example.test/"));
        assert!(html.contains("Assessment module:</strong> web_security"));
        assert!(html.contains("Missing &lt;header&gt;"));
        assert!(html.contains("Add &amp; test the header"));
        assert!(html.contains("<h2>Known Limitations</h2>"));

        let markdown = report.render(ReportFormat::Markdown).unwrap();
        assert!(markdown.contains("Assessment ID:** assessment-1"));
        assert!(markdown.contains("[WEB-HDR-CSP] Header & Exposure"));
        assert!(markdown.contains("Issue"));
        assert!(markdown.contains("**Confidence:** High"));
        assert!(markdown.contains("**Classification:** Potential"));
        assert!(markdown.contains("**Timestamp:** 2025-01-02T03:04:05Z"));
        assert!(markdown.contains("**Affected target:** https://example.test/"));
        assert!(markdown.contains("Passive only"));

        let csv = report.render(ReportFormat::Csv).unwrap();
        let csv_lines: Vec<&str> = csv.lines().collect();
        assert_eq!(csv_lines[0].split(',').count(), 21);
        assert_eq!(csv_lines[1].split(',').count(), 21);
        assert!(csv.contains(
            "assessment_id,module_id,status,assessment_name,timestamp,platform,authorized_scope"
        ));
        assert!(csv.contains("\"assessment-1\",\"web_security\",\"completed\""));
        assert!(csv.contains("\"Baseline <Check>\""));
        assert!(csv.contains("\"WEB-HDR-CSP\",\"Medium\",\"Issue\""));
        assert!(csv.contains(
            "\"High\",\"Potential\",\"2025-01-02T03:04:05Z\",\"https://example.test/\",\"web_security\""
        ));

        let json = report.render(ReportFormat::Json).unwrap();
        assert!(json.contains("\"assessment_id\": \"assessment-1\""));
        assert!(json.contains("\"outcome\": \"Issue\""));
        assert!(json.contains("\"confidence\": \"high\""));
        assert!(json.contains("\"classification\": \"Potential\""));
        assert!(json.contains("\"affected_target\": \"https://example.test/\""));
    }

    #[test]
    fn csv_report_neutralizes_formula_prefixes_and_quotes_fields() {
        let report = AssessmentReport {
            assessment_id: None,
            module_id: None,
            status: None,
            assessment_name: "Formula Test".to_string(),
            timestamp: Utc::now(),
            platform: "Test".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec![],
            findings: vec![Finding {
                id: None,
                title: "=SUM(1,1)".to_string(),
                severity: Severity::High,
                outcome: None,
                confidence: None,
                classification: None,
                timestamp: None,
                affected_target: None,
                assessment_module: None,
                evidence: "+cmd \"quoted\"".to_string(),
                explanation: "  -danger".to_string(),
                remediation: "@HYPERLINK(\"x\")".to_string(),
            }],
            known_limitations: vec![],
        };

        let csv = report.render(ReportFormat::Csv).unwrap();
        assert!(csv.contains("\"'=SUM(1,1)\","));
        assert!(csv.contains("\"'+cmd \"\"quoted\"\"\""));
        assert!(csv.contains("\"'  -danger\""));
        assert!(csv.contains("\"'@HYPERLINK(\"\"x\"\")\""));
    }

    #[test]
    fn csv_escape_preserves_normal_text() {
        assert_eq!(escape_csv_field("normal text"), "normal text");
        assert_eq!(escape_csv_field("a\"b"), "a\"\"b");
    }

    #[test]
    fn legacy_finding_json_defaults_new_metadata_fields() {
        let legacy = serde_json::json!({
            "id": "OLD-FINDING",
            "title": "Legacy",
            "severity": "low",
            "evidence": "legacy evidence",
            "explanation": "legacy report",
            "remediation": "none"
        });
        let finding: Finding =
            serde_json::from_value(legacy).expect("old finding JSON remains readable");
        assert_eq!(finding.confidence, None);
        assert_eq!(finding.classification, None);
        assert_eq!(finding.timestamp, None);
        assert_eq!(finding.affected_target, None);
        assert_eq!(finding.assessment_module, None);
    }

    #[test]
    fn csv_without_findings_still_carries_assessment_metadata() {
        let report = AssessmentReport {
            assessment_id: Some("empty-assessment".to_string()),
            module_id: Some("web_security".to_string()),
            status: Some("completed".to_string()),
            assessment_name: "Empty result".to_string(),
            timestamp: Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec!["bounded".to_string()],
            findings: vec![],
            known_limitations: vec!["none observed".to_string()],
        };
        let csv = report.render(ReportFormat::Csv).unwrap();
        let mut lines = csv.lines();
        let header = lines.next().unwrap();
        assert!(header.contains("assessment_name"));
        assert_eq!(header.split(',').count(), 21);
        let metadata = lines.next().expect("metadata row exists");
        assert_eq!(metadata.split(',').count(), 21);
        assert!(metadata.contains("\"empty-assessment\""));
        assert!(metadata.contains("\"Empty result\""));
        assert!(metadata.contains("\"localhost\""));
        assert_eq!(lines.next(), None);
    }
}
