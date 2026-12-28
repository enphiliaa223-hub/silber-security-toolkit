//! Typed report structures and export formatters for SILBER.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use silber_common::{Result, Severity, SilberError};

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
    pub title: String,
    pub severity: Severity,
    pub evidence: String,
    pub explanation: String,
    pub remediation: String,
}

/// Complete assessment report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentReport {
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
            "# {}\n\n- **Timestamp:** {}\n- **Platform:** {}\n- **Scope:** {}\n\n## Findings ({})\n\n",
            self.assessment_name,
            self.timestamp.to_rfc3339(),
            self.platform,
            self.authorized_scope,
            self.findings.len()
        );
        for f in &self.findings {
            out.push_str(&format!(
                "### {} ({:?})\n- **Evidence:** {}\n- **Explanation:** {}\n- **Remediation:** {}\n\n",
                f.title, f.severity, f.evidence, f.explanation, f.remediation
            ));
        }
        out
    }

    fn render_html(&self) -> String {
        let mut out = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p><strong>Timestamp:</strong> {} | <strong>Platform:</strong> {} | <strong>Scope:</strong> {}</p>",
            escape_html(&self.assessment_name),
            escape_html(&self.assessment_name),
            escape_html(&self.timestamp.to_rfc3339()),
            escape_html(&self.platform),
            escape_html(&self.authorized_scope)
        );
        out.push_str(&format!("<h2>Findings ({})</h2>", self.findings.len()));
        for finding in &self.findings {
            out.push_str("<article>");
            out.push_str(&format!(
                "<h3>{} ({})</h3><p><strong>Evidence:</strong> {}</p><p><strong>Explanation:</strong> {}</p><p><strong>Remediation:</strong> {}</p>",
                escape_html(&finding.title),
                escape_html(finding.severity.as_str()),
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
        let mut out = String::from("title,severity,evidence,explanation,remediation\n");
        for f in &self.findings {
            out.push_str(&format!(
                "\"{}\",\"{:?}\",\"{}\",\"{}\",\"{}\"\n",
                escape_csv_field(&f.title),
                f.severity,
                escape_csv_field(&f.evidence),
                escape_csv_field(&f.explanation),
                escape_csv_field(&f.remediation)
            ));
        }
        out
    }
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
            assessment_name: "Baseline Check".to_string(),
            timestamp: Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec!["passive".to_string()],
            findings: vec![Finding {
                title: "Sample".to_string(),
                severity: Severity::Informational,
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
        assert!(report
            .render(ReportFormat::Csv)
            .unwrap()
            .contains("title,severity,evidence,explanation,remediation"));
    }

    #[test]
    fn html_report_includes_findings_and_known_limitations() {
        let report = AssessmentReport {
            assessment_name: "Baseline <Check>".to_string(),
            timestamp: Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec!["passive".to_string()],
            findings: vec![Finding {
                title: "Header & Exposure".to_string(),
                severity: Severity::Medium,
                evidence: "Missing <header>".to_string(),
                explanation: "Response omitted the header".to_string(),
                remediation: "Add & test the header".to_string(),
            }],
            known_limitations: vec!["Passive only".to_string()],
        };

        let html = report.render(ReportFormat::Html).unwrap();
        assert!(html.contains("<h1>Baseline &lt;Check&gt;</h1>"));
        assert!(html.contains("Header &amp; Exposure (Medium)"));
        assert!(html.contains("Missing &lt;header&gt;"));
        assert!(html.contains("Add &amp; test the header"));
        assert!(html.contains("<h2>Known Limitations</h2>"));
    }

    #[test]
    fn csv_report_neutralizes_formula_prefixes_and_quotes_fields() {
        let report = AssessmentReport {
            assessment_name: "Formula Test".to_string(),
            timestamp: Utc::now(),
            platform: "Test".to_string(),
            authorized_scope: "localhost".to_string(),
            analysis_methods: vec![],
            findings: vec![Finding {
                title: "=SUM(1,1)".to_string(),
                severity: Severity::High,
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
}
