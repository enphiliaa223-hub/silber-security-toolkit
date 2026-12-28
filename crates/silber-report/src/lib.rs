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
        format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{}</title></head><body><h1>{}</h1><p>Platform: {} | Scope: {} | Findings: {}</p></body></html>",
            escape_html(&self.assessment_name),
            escape_html(&self.assessment_name),
            escape_html(&self.platform),
            escape_html(&self.authorized_scope),
            self.findings.len()
        )
    }

    fn render_csv(&self) -> String {
        let mut out = String::from("title,severity,evidence,explanation,remediation\n");
        for f in &self.findings {
            out.push_str(&format!(
                "\"{}\",\"{:?}\",\"{}\",\"{}\",\"{}\"\n",
                f.title.replace('"', "\"\""),
                f.severity,
                f.evidence.replace('"', "\"\""),
                f.explanation.replace('"', "\"\""),
                f.remediation.replace('"', "\"\"")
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
}
