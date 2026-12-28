//! Read-only Web Security module: bounded HTTP(S) response inspection.
//!
//! Safety model: only an explicitly supplied `http://` or `https://` URL is
//! requested. One GET request is sent per followed hop (the initial URL plus
//! at most a small redirect limit). There is no crawling, no credential use,
//! no exploitation, no shell execution, no unbounded redirects, and no
//! unbounded response reading. Response bodies are length-measured only; no
//! body content is parsed or reported. Cookie values, and any URL credentials
//! or query parameter values, are never included in results.
//!
//! Privacy note: report evidence contains the target host(s) and cookie
//! *names* only. Review reports before sharing them.

mod analyze;
mod fetch;
mod tls;

use analyze::{
    cookie_findings, header_findings, redirect_and_https_findings, tls_finding, SelectedHeaders,
};
use chrono::Utc;
use fetch::{RawTls, TlsFailure};
use serde::{Deserialize, Serialize};
use silber_common::{ModuleId, Result, Severity, SilberError, VERSION};
use std::time::Duration;
use url::{Host, Url};

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

/// Default overall timeout for a single web request, including reading the body.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum number of redirects followed during a scan.
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
/// Default maximum number of response body bytes measured.
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
/// Total wall-clock budget for a whole scan (all hops).
pub const SCAN_BUDGET: Duration = Duration::from_secs(45);
/// Maximum accepted target URL length.
pub const MAX_URL_CHARS: usize = 2_048;
/// Maximum accepted `Location` header length.
pub const MAX_REDIRECT_LOCATION_CHARS: usize = 2_048;
/// Maximum number of `Set-Cookie` headers inspected.
pub const MAX_SET_COOKIE_HEADERS: usize = 50;

/// Whether a scan check ran, found an issue, or could not be evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebFindingOutcome {
    Passed,
    Issue,
    NotEvaluated,
}

impl WebFindingOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Issue => "Issue",
            Self::NotEvaluated => "NotEvaluated",
        }
    }
}

/// A single read-only web security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFinding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub evidence: String,
    pub remediation: String,
    pub outcome: WebFindingOutcome,
}

/// Cookie attributes observed in a `Set-Cookie` header. The cookie value is
/// never stored or reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieObservation {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    /// `Strict`, `Lax`, `None`, `Invalid`, or `None` when absent.
    pub same_site: Option<String>,
}

/// One followed redirect hop, with URL credentials and query values redacted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    pub from: String,
    pub to: String,
    pub status: u16,
}

/// Bounded scan configuration. The built-in CLI uses the defaults.
#[derive(Debug, Clone)]
pub struct WebScanOptions {
    pub timeout: Duration,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    /// Restricts redirects to the original host and HTTP(S) or current port.
    pub same_host_redirects_only: bool,
    /// Test-only additional DER root certificates.
    pub(super) extra_roots: Vec<Vec<u8>>,
}

impl Default for WebScanOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            same_host_redirects_only: false,
            extra_roots: Vec::new(),
        }
    }
}

/// A single observed response hop, used for the request/response summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebResponse {
    pub url: String,
    pub status: u16,
}

/// Structured result of a read-only web assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebReport {
    /// Redacted copy of the operator-supplied target URL.
    pub requested_url: String,
    /// Redacted URL of the final response after redirects.
    pub final_url: String,
    pub generated_at: String,
    pub silber_version: &'static str,
    pub timeout_seconds: u64,
    pub max_redirects: usize,
    pub max_body_bytes: usize,
    pub requests_made: usize,
    /// Initial response plus each followed redirect hop.
    pub responses: Vec<WebResponse>,
    pub redirects: Vec<RedirectHop>,
    /// Final-response body bytes measured (the body is not read for content).
    pub final_body_bytes_read: u64,
    pub final_body_truncated: bool,
    pub findings: Vec<WebFinding>,
}

impl WebReport {
    pub fn issues_found(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.outcome == WebFindingOutcome::Issue)
            .count()
    }

    pub fn not_evaluated(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.outcome == WebFindingOutcome::NotEvaluated)
            .count()
    }

    pub fn checks_run(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding.outcome,
                    WebFindingOutcome::Passed | WebFindingOutcome::Issue
                )
            })
            .count()
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    title: &str,
    description: &str,
    severity: Severity,
    evidence: String,
    remediation: &str,
    outcome: WebFindingOutcome,
) -> WebFinding {
    WebFinding {
        id: id.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        severity,
        evidence,
        remediation: remediation.to_string(),
        outcome,
    }
}

fn outcome_rank(outcome: WebFindingOutcome) -> u8 {
    match outcome {
        WebFindingOutcome::Issue => 0,
        WebFindingOutcome::NotEvaluated => 1,
        WebFindingOutcome::Passed => 2,
    }
}

/// Web Security module registered in the SILBER core registry.
pub struct WebSecurityModule;

impl SecurityModule for WebSecurityModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::WebSecurity,
            name: "Web Security",
            summary: "Read-only HTTP(S) header, cookie, TLS, and redirect inspection",
            status: ModuleStatus::Ready,
        }
    }

    /// Dispatches `scan <url>` and returns the result as pretty-printed JSON.
    /// The URL after `scan ` is passed through verbatim except for structural
    /// trimming of the command token itself.
    fn execute(&self, target: &str) -> Result<String> {
        match target.trim() {
            "scan" => {
                return Err(SilberError::Validation(
                    "the 'scan' command requires a target: scan <url>".to_string(),
                ))
            }
            "info" => {
                return serde_json::to_string_pretty(&module_info())
                    .map_err(|e| SilberError::Config(e.to_string()))
            }
            _ => {}
        }
        let command = target.trim_start();
        if let Some(raw) = command.strip_prefix("scan ") {
            // one-line: the only delimiter consumed is the single space after
            // `scan`; the rest is stripped of leading whitespace the shell may
            // have produced, and trailing whitespace never belongs to a URL.
            let report = scan_url(raw.trim())?;
            return serde_json::to_string_pretty(&report)
                .map_err(|e| SilberError::Config(e.to_string()));
        }
        Err(SilberError::Validation(format!(
            "unsupported web security target: '{}' (expected: scan <url>, info)",
            target.trim()
        )))
    }
}

/// Static module metadata for the `info` subcommand.
#[derive(Debug, Clone, Serialize)]
pub struct WebModuleInfo {
    pub module: &'static str,
    pub status: &'static str,
    pub default_timeout_seconds: u64,
    pub default_max_redirects: usize,
    pub default_max_body_bytes: usize,
    pub checks: Vec<&'static str>,
}

pub fn module_info() -> WebModuleInfo {
    WebModuleInfo {
        module: "Web Security",
        status: "Ready",
        default_timeout_seconds: DEFAULT_TIMEOUT.as_secs(),
        default_max_redirects: DEFAULT_MAX_REDIRECTS,
        default_max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        checks: vec![
            "WEB-HDR-HSTS",
            "WEB-HDR-CSP",
            "WEB-HDR-XCTO",
            "WEB-HDR-XFO",
            "WEB-HDR-REFERRER",
            "WEB-HDR-PERMISSIONS",
            "WEB-INFO-SERVER",
            "WEB-INFO-POWERED-BY",
            "WEB-COOKIE-ATTRIBUTES",
            "WEB-COOKIE-SECURE",
            "WEB-COOKIE-HTTPONLY",
            "WEB-COOKIE-SAMESITE",
            "WEB-COOKIE-MALFORMED",
            "WEB-HTTPS-ENFORCEMENT",
            "WEB-REDIRECTS",
            "WEB-REDIRECT-LIMIT",
            "WEB-REDIRECT-LOOP",
            "WEB-REDIRECT-LOCATION",
            "WEB-REDIRECT-DOWNGRADE",
            "WEB-REDIRECT-CROSS-ORIGIN",
            "WEB-TLS-CERT",
        ],
    }
}

/// Validates an operator-supplied target URL string.
///
/// Only `http` and `https` are accepted. A `javascript:`, `data:`, `file:`,
/// or credential-bearing URL is rejected, as is a URL without a host.
pub fn validate_target_url(raw: &str) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SilberError::Validation(
            "target URL must not be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_URL_CHARS {
        return Err(SilberError::Validation(format!(
            "target URL is too long (maximum {MAX_URL_CHARS} characters)"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(SilberError::Validation(
            "target URL must not contain whitespace".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SilberError::Validation(
            "target URL must not contain control characters".to_string(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| SilberError::Validation(format!("invalid target URL: {e}")))?;
    validate_url_object(&parsed)?;
    Ok(parsed)
}

fn validate_url_object(url: &Url) -> std::result::Result<(), SilberError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(SilberError::Validation(format!(
            "unsupported URL scheme '{}' (only http and https are allowed)",
            url.scheme()
        )));
    }
    if url.host().is_none() {
        return Err(SilberError::Validation(
            "target URL must include a host".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SilberError::Validation(
            "target URL must not embed credentials".to_string(),
        ));
    }
    Ok(())
}

/// Redacts URL credentials, host IPv6 brackets, and query-parameter values so
/// credentials and query data never appear in reports.
pub fn redact_url(url: &Url) -> String {
    let mut clone = url.clone();
    let _ = clone.set_username("");
    let _ = clone.set_password(None);
    if clone.query().is_some() {
        let keys: Vec<String> = clone
            .query_pairs()
            .map(|(key, _)| format!("{key}=<redacted>"))
            .collect();
        if keys.is_empty() {
            clone.set_query(None);
        } else {
            clone.set_query(Some(&keys.join("&")));
        }
    }
    let host = match url.host() {
        Some(Host::Ipv6(address)) => format!("[{address}]"),
        Some(host) => host.to_string(),
        None => String::new(),
    };
    let redacted_host = if clone.username().is_empty() && host.is_empty() {
        "target".to_string()
    } else {
        host
    };
    clone.set_host(Some(&redacted_host)).ok();
    clone.to_string()
}

/// Accepts only default or explicitly requested ports (`--port`); arbitrary
/// ports are rejected so the scan cannot be turned into a port scanner.
fn validate_port(url: &Url, allow_non_default: Option<u16>) -> Result<()> {
    let Some(port) = url.port() else {
        return Ok(());
    };
    let default_port = match url.scheme() {
        "http" => 80,
        "https" => 443,
        _ => return Ok(()),
    };
    if port == default_port || allow_non_default == Some(port) {
        return Ok(());
    }
    Err(SilberError::Validation(format!(
        "explicit port {port} is not allowed; use the default port, or pass --port {port} to confirm authorization"
    )))
}

/// Runs a read-only web assessment against an explicitly supplied target URL.
pub fn scan_url(raw_url: &str) -> Result<WebReport> {
    scan_url_with(raw_url, &WebScanOptions::default(), None)
}

/// Like [`scan_url`], with explicit bounded options and an optional
/// authorization confirmation for a non-default port.
pub fn scan_url_with(
    raw_url: &str,
    options: &WebScanOptions,
    allow_port: Option<u16>,
) -> Result<WebReport> {
    let target = validate_target_url(raw_url)?;
    validate_port(&target, allow_port)?;

    let started = std::time::Instant::now();
    let outcome = fetch::fetch_target(&target, options, &options.extra_roots)?;
    let now = Utc::now();
    let requested_url = redact_url(&target);

    let (
        final_url,
        status,
        headers,
        cookies,
        malformed_cookies,
        body_bytes_read,
        body_truncated,
        redirects,
        redirect_problem,
        requests_made,
        raw_tls,
    ) = match outcome {
        fetch::FetchOutcome::Response(response) => (
            response.final_url,
            response.status,
            response.headers,
            response.cookies,
            response.malformed_cookies,
            response.body_bytes_read,
            response.body_truncated,
            response.redirects,
            response.redirect_problem,
            response.requests_made,
            response.tls,
        ),
        fetch::FetchOutcome::TlsFailure(TlsFailure {
            final_url,
            redirects,
            redirect_problem,
            requests_made,
            tls,
        }) => (
            final_url,
            0,
            SelectedHeaders::default(),
            Vec::new(),
            0,
            0,
            false,
            redirects,
            redirect_problem,
            requests_made,
            Some(tls),
        ),
    };
    let _elapsed = started.elapsed();
    let https = final_url.scheme() == "https";

    let (tls_info, tls_problem) = match &raw_tls {
        Some(tls) => parse_tls(tls, now),
        None => (None, None),
    };

    let mut findings = Vec::new();
    findings.push(tls_finding(
        tls_info.as_ref(),
        https,
        tls_problem.as_deref(),
    ));
    findings.extend(header_findings(&headers, https));
    findings.extend(cookie_findings(&cookies, https, malformed_cookies));
    findings.extend(redirect_and_https_findings(
        &target,
        &final_url,
        &redirects,
        redirect_problem.as_ref(),
        options.max_redirects,
    ));

    findings.push(findings_summary(
        findings
            .iter()
            .filter(|f| f.outcome == WebFindingOutcome::Issue)
            .count(),
        findings
            .iter()
            .filter(|f| f.outcome == WebFindingOutcome::NotEvaluated)
            .count(),
    ));

    findings.sort_by(|a, b| {
        outcome_rank(a.outcome)
            .cmp(&outcome_rank(b.outcome))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut responses = vec![WebResponse {
        url: requested_url.clone(),
        status,
    }];
    for hop in &redirects {
        responses.push(WebResponse {
            url: hop.to.clone(),
            status: hop.status,
        });
    }

    Ok(WebReport {
        requested_url: requested_url.clone(),
        final_url: redact_url(&final_url),
        generated_at: now.to_rfc3339(),
        silber_version: VERSION,
        timeout_seconds: options.timeout.as_secs(),
        max_redirects: options.max_redirects,
        max_body_bytes: options.max_body_bytes,
        requests_made,
        responses,
        redirects,
        final_body_bytes_read: body_bytes_read,
        final_body_truncated: body_truncated,
        findings,
    })
}

fn parse_tls(
    raw: &RawTls,
    now: chrono::DateTime<Utc>,
) -> (Option<tls::TlsCertificateInfo>, Option<String>) {
    let Some(chain) = &raw.chain else {
        return (None, raw.verify_error.clone());
    };
    let Some(leaf) = chain.first() else {
        return (None, raw.verify_error.clone());
    };
    let trusted = raw.verify_error.is_none();
    match tls::parse_certificate(leaf, chain.len(), trusted, raw.verify_error.clone(), now) {
        Ok(info) => (Some(info), None),
        Err(err) => (None, Some(err)),
    }
}

fn findings_summary(issues: usize, not_evaluated: usize) -> WebFinding {
    let (severity, outcome, description, remediation) = if issues > 0 {
        (
            Severity::Informational,
            WebFindingOutcome::Issue,
            "At least one issue was reported by the read-only checks.",
            "Review each issue above and remediate the misconfigured headers, cookies, redirects, or certificate.",
        )
    } else if not_evaluated > 0 {
        (
            Severity::Informational,
            WebFindingOutcome::NotEvaluated,
            "No issues were reported, but some checks could not be evaluated; absence of an issue is not proof of security.",
            "Re-run the scan against an HTTPS endpoint, and verify skipped checks manually.",
        )
    } else {
        (
            Severity::Informational,
            WebFindingOutcome::Passed,
            "All built-in read-only checks completed without reporting an issue.",
            "No action required from this checkset; continue periodic assessment.",
        )
    };
    finding(
        "WEB-SCAN-SUMMARY",
        "Web assessment summary",
        description,
        severity,
        format!("Issues reported: {issues}; checks not evaluated: {not_evaluated}"),
        remediation,
        outcome,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_http_and_https_urls_are_accepted() {
        for raw in [
            "http://example.test/",
            "https://example.test/path?query=1",
            "https://example.test:8443/app",
            "https://127.0.0.1/",
            "https://[::1]/",
        ] {
            assert!(validate_target_url(raw).is_ok(), "should accept {raw}");
        }
    }

    #[test]
    fn invalid_and_dangerous_urls_are_rejected() {
        for raw in [
            "",
            "   ",
            "example.test",
            "ftp://example.test/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://user:pass@example.test/",
            "https://",
            "https://example.test/ has space",
            &format!("https://example.test/{}", "a".repeat(MAX_URL_CHARS)),
        ] {
            assert!(validate_target_url(raw).is_err(), "should reject {raw}");
        }
    }

    #[test]
    fn url_redaction_strips_credentials_and_query_values() {
        let url =
            Url::parse("https://alice:secret@example.test/login?token=abc123&user=bob").unwrap();
        let redacted = redact_url(&url);
        assert!(!redacted.contains("alice"));
        assert!(!redacted.contains("secret"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("bob"));
        assert!(redacted.contains("token=%3Credacted%3E"));
        assert!(redacted.contains("example.test"));
    }

    #[test]
    fn port_validation_allows_default_and_confirmed_ports_only() {
        let default_http = Url::parse("http://example.test/").unwrap();
        let default_https = Url::parse("https://example.test/").unwrap();
        let explicit_https = Url::parse("https://example.test:443/").unwrap();
        let custom = Url::parse("https://example.test:8443/").unwrap();

        assert!(validate_port(&default_http, None).is_ok());
        assert!(validate_port(&default_https, None).is_ok());
        assert!(validate_port(&explicit_https, None).is_ok());
        assert!(validate_port(&custom, None).is_err());
        assert!(validate_port(&custom, Some(8443)).is_ok());
        assert!(validate_port(&custom, Some(8444)).is_err());
    }

    #[test]
    fn module_reports_ready_and_dispatches_scan_and_info() {
        let module = WebSecurityModule;
        assert_eq!(module.descriptor().id, ModuleId::WebSecurity);
        assert_eq!(module.descriptor().status, ModuleStatus::Ready);

        let info = module.execute("info").unwrap();
        assert!(info.contains("WEB-HDR-HSTS"));
        assert!(info.contains("WEB-TLS-CERT"));

        let missing = module.execute("scan").unwrap_err();
        assert!(matches!(missing, SilberError::Validation(_)));

        let invalid = module.execute("scan not-a-url").unwrap_err();
        assert!(matches!(invalid, SilberError::Validation(_)));

        let unsupported = module.execute("bogus").unwrap_err();
        assert!(matches!(unsupported, SilberError::Validation(_)));
    }
}
