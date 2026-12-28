//! Pure analysis helpers for HTTP headers, cookies, redirects, and TLS findings.

use super::tls::TlsCertificateInfo;
use super::{finding, CookieObservation, RedirectHop, WebFinding, WebFindingOutcome};
use silber_common::Severity;
use url::Url;

const HSTS_RECOMMENDED_MAX_AGE: u64 = 15_552_000; // 180 days
const MAX_HEADER_VALUE_CHARS: usize = 4_096;
const MAX_EVIDENCE_VALUE_CHARS: usize = 120;

/// Response headers relevant to the built-in read-only checks.
#[derive(Debug, Clone, Default)]
pub(super) struct SelectedHeaders {
    pub strict_transport_security: Option<String>,
    pub content_security_policy: Option<String>,
    pub x_content_type_options: Option<String>,
    pub x_frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub server: Option<String>,
    pub x_powered_by: Option<String>,
    pub x_aspnet_version: Option<String>,
    pub x_aspnetmvc_version: Option<String>,
}

impl SelectedHeaders {
    pub(super) fn capture(first: impl Fn(&str) -> Option<String>) -> Self {
        let get = |name: &str| {
            first(name).map(|value| truncate_chars(&strip_controls(&value), MAX_HEADER_VALUE_CHARS))
        };
        Self {
            strict_transport_security: get("strict-transport-security"),
            content_security_policy: get("content-security-policy"),
            x_content_type_options: get("x-content-type-options"),
            x_frame_options: get("x-frame-options"),
            referrer_policy: get("referrer-policy"),
            permissions_policy: get("permissions-policy"),
            server: get("server"),
            x_powered_by: get("x-powered-by"),
            x_aspnet_version: get("x-aspnet-version"),
            x_aspnetmvc_version: get("x-aspnetmvc-version"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OutOfScopeRedirect {
    pub from: String,
    pub to: String,
}

/// A redirect-target problem detected while following redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RedirectProblem {
    LimitExceeded { max_redirects: usize },
    Loop { target: String },
    InvalidLocation { status: u16 },
    OutOfScope(Box<OutOfScopeRedirect>),
}

fn strip_controls(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    input.chars().take(max_chars).collect()
}

fn sanitize_evidence_value(input: &str) -> String {
    truncate_chars(strip_controls(input).trim(), MAX_EVIDENCE_VALUE_CHARS)
}

fn joined_names(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names.dedup();
    names
}

/// Parses a `Set-Cookie` header into attributes only. The cookie value is
/// deliberately discarded and never stored or reported.
pub(super) fn parse_set_cookie(raw: &str) -> Option<CookieObservation> {
    let (pair, attributes) = raw.split_once(';').unwrap_or((raw, ""));
    let (name, _value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > 128
        || name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ';' || c == ',')
    {
        return None;
    }

    let mut secure = false;
    let mut http_only = false;
    let mut same_site: Option<String> = None;
    for attribute in attributes.split(';') {
        let attribute = attribute.trim();
        if attribute.is_empty() {
            continue;
        }
        let (key, value) = match attribute.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (attribute, None),
        };
        if key.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if key.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if key.eq_ignore_ascii_case("samesite") {
            same_site = Some(
                match value.unwrap_or("").to_ascii_lowercase().as_str() {
                    "strict" => "Strict",
                    "lax" => "Lax",
                    "none" => "None",
                    _ => "Invalid",
                }
                .to_string(),
            );
        }
    }

    Some(CookieObservation {
        name: name.to_string(),
        secure,
        http_only,
        same_site,
    })
}

fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for directive in value.split(';') {
        let directive = directive.trim();
        let Some((name, raw_value)) = directive.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("max-age") {
            let raw_value = raw_value.trim();
            if raw_value.is_empty() || !raw_value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            return raw_value.parse::<u64>().ok();
        }
    }
    None
}

fn csp_weaknesses(value: &str) -> Vec<&'static str> {
    let lower = value.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| c == ';' || c.is_whitespace())
        .filter(|token| !token.is_empty())
        .collect();
    let mut weaknesses = Vec::new();
    if tokens.contains(&"'unsafe-inline'") {
        weaknesses.push("unsafe-inline");
    }
    if tokens.contains(&"'unsafe-eval'") {
        weaknesses.push("unsafe-eval");
    }
    if tokens.contains(&"*") {
        weaknesses.push("wildcard source");
    }
    weaknesses
}

fn has_frame_ancestors(value: &str) -> bool {
    value.split(';').any(|directive| {
        directive
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("frame-ancestors")
    })
}

/// Produces the HTTP security header and information-exposure findings.
pub(super) fn header_findings(headers: &SelectedHeaders, https: bool) -> Vec<WebFinding> {
    let mut out = Vec::new();

    // Strict-Transport-Security
    if !https {
        out.push(finding(
            "WEB-HDR-HSTS",
            "Strict-Transport-Security not evaluated over HTTP",
            "HSTS is only honored by browsers over HTTPS and was not evaluated for this HTTP response.",
            Severity::Informational,
            "Final URL uses http://; HSTS check skipped".to_string(),
            "Serve the site over HTTPS, then configure HSTS with a suitable max-age.",
            WebFindingOutcome::NotEvaluated,
        ));
    } else {
        match headers.strict_transport_security.as_deref() {
            None => out.push(finding(
                "WEB-HDR-HSTS",
                "Strict-Transport-Security header is missing",
                "Without HSTS, browsers may continue to use cleartext HTTP on future visits.",
                Severity::Medium,
                "Strict-Transport-Security: missing".to_string(),
                "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` once HTTPS is fully deployed.",
                WebFindingOutcome::Issue,
            )),
            Some(value) => match parse_hsts_max_age(value) {
                None => out.push(finding(
                    "WEB-HDR-HSTS",
                    "Strict-Transport-Security header has no valid max-age",
                    "A malformed HSTS header is ignored by browsers and provides no protection.",
                    Severity::Medium,
                    format!("Strict-Transport-Security: {}", sanitize_evidence_value(value)),
                    "Set a valid max-age directive, for example `max-age=31536000; includeSubDomains`.",
                    WebFindingOutcome::Issue,
                )),
                Some(0) => out.push(finding(
                    "WEB-HDR-HSTS",
                    "Strict-Transport-Security disables HSTS with max-age=0",
                    "max-age=0 tells browsers to forget the HSTS policy for this host.",
                    Severity::Medium,
                    "Strict-Transport-Security: max-age=0".to_string(),
                    "Use a positive max-age, preferably at least 31536000 seconds.",
                    WebFindingOutcome::Issue,
                )),
                Some(max_age) if max_age < HSTS_RECOMMENDED_MAX_AGE => out.push(finding(
                    "WEB-HDR-HSTS",
                    "Strict-Transport-Security max-age is shorter than recommended",
                    "A short HSTS lifetime reduces protection against downgrade attacks between visits.",
                    Severity::Low,
                    format!("Strict-Transport-Security: max-age={max_age} (below 180 days)"),
                    "Increase max-age to at least 15552000 seconds (180 days), commonly 31536000.",
                    WebFindingOutcome::Issue,
                )),
                Some(max_age) => out.push(finding(
                    "WEB-HDR-HSTS",
                    "Strict-Transport-Security header is present",
                    "HSTS instructs browsers to use HTTPS for future requests to this host.",
                    Severity::Informational,
                    format!("Strict-Transport-Security: max-age={max_age}"),
                    "No action required; keep max-age at 180 days or more.",
                    WebFindingOutcome::Passed,
                )),
            },
        }
    }

    // Content-Security-Policy
    match headers.content_security_policy.as_deref() {
        None => out.push(finding(
            "WEB-HDR-CSP",
            "Content-Security-Policy header is missing",
            "Without a Content-Security-Policy, the browser has no policy restricting script and resource sources.",
            Severity::Medium,
            "Content-Security-Policy: missing".to_string(),
            "Define a restrictive Content-Security-Policy and deploy it in report-only mode first.",
            WebFindingOutcome::Issue,
        )),
        Some(value) => {
            let weaknesses = csp_weaknesses(value);
            if weaknesses.is_empty() {
                out.push(finding(
                    "WEB-HDR-CSP",
                    "Content-Security-Policy header is present",
                    "A Content-Security-Policy was returned without the basic weak tokens checked by this tool.",
                    Severity::Informational,
                    "Content-Security-Policy present; no unsafe-inline, unsafe-eval, or wildcard source token detected".to_string(),
                    "No action required from this basic check; review the full policy manually.",
                    WebFindingOutcome::Passed,
                ));
            } else {
                out.push(finding(
                    "WEB-HDR-CSP",
                    "Content-Security-Policy contains weak directives",
                    "The Content-Security-Policy allows tokens that weaken script or resource restrictions.",
                    Severity::Medium,
                    format!("Content-Security-Policy weak tokens: {}", weaknesses.join(", ")),
                    "Remove unsafe-inline, unsafe-eval, and wildcard sources; use nonces or hashes for inline scripts.",
                    WebFindingOutcome::Issue,
                ));
            }
        }
    }

    // X-Content-Type-Options
    match headers.x_content_type_options.as_deref() {
        Some(value) if value.trim().eq_ignore_ascii_case("nosniff") => out.push(finding(
            "WEB-HDR-XCTO",
            "X-Content-Type-Options is set to nosniff",
            "MIME sniffing is disabled for this response.",
            Severity::Informational,
            "X-Content-Type-Options: nosniff".to_string(),
            "No action required.",
            WebFindingOutcome::Passed,
        )),
        Some(value) => out.push(finding(
            "WEB-HDR-XCTO",
            "X-Content-Type-Options has an unexpected value",
            "Browsers only recognize `nosniff`; other values do not disable MIME sniffing.",
            Severity::Low,
            format!("X-Content-Type-Options: {}", sanitize_evidence_value(value)),
            "Set `X-Content-Type-Options: nosniff` on all responses.",
            WebFindingOutcome::Issue,
        )),
        None => out.push(finding(
            "WEB-HDR-XCTO",
            "X-Content-Type-Options header is missing",
            "Browsers may sniff response content types, which can turn uploaded or user-controlled files into executable content.",
            Severity::Low,
            "X-Content-Type-Options: missing".to_string(),
            "Set `X-Content-Type-Options: nosniff` on all responses.",
            WebFindingOutcome::Issue,
        )),
    }

    // X-Frame-Options (CSP frame-ancestors is an acceptable modern alternative)
    let csp_frame_ancestors = headers
        .content_security_policy
        .as_deref()
        .is_some_and(has_frame_ancestors);
    match headers.x_frame_options.as_deref() {
        Some(value)
            if value.trim().eq_ignore_ascii_case("deny")
                || value.trim().eq_ignore_ascii_case("sameorigin") =>
        {
            out.push(finding(
                "WEB-HDR-XFO",
                "X-Frame-Options header is present",
                "The response restricts framing by other origins.",
                Severity::Informational,
                format!("X-Frame-Options: {}", sanitize_evidence_value(value)),
                "No action required; CSP frame-ancestors can provide additional coverage.",
                WebFindingOutcome::Passed,
            ));
        }
        None if csp_frame_ancestors => out.push(finding(
            "WEB-HDR-XFO",
            "X-Frame-Options is absent but CSP frame-ancestors is present",
            "A Content-Security-Policy frame-ancestors directive is a modern replacement for X-Frame-Options.",
            Severity::Informational,
            "X-Frame-Options: missing; Content-Security-Policy contains frame-ancestors".to_string(),
            "No action required; confirm the frame-ancestors directive lists intended origins.",
            WebFindingOutcome::Passed,
        )),
        Some(value) if value.trim().to_ascii_lowercase().starts_with("allow-from") => {
            out.push(finding(
                "WEB-HDR-XFO",
                "X-Frame-Options uses a value with poor browser support",
                "ALLOW-FROM is obsolete and ignored by modern browsers, leaving framing restrictions incomplete.",
                Severity::Low,
                format!("X-Frame-Options: {}", sanitize_evidence_value(value)),
                "Use `X-Frame-Options: DENY` or `SAMEORIGIN`, and add CSP frame-ancestors.",
                WebFindingOutcome::Issue,
            ));
        }
        Some(value) => out.push(finding(
            "WEB-HDR-XFO",
            "X-Frame-Options has an invalid value",
            "The value is not one of the recognized values DENY or SAMEORIGIN.",
            Severity::Low,
            format!("X-Frame-Options: {}", sanitize_evidence_value(value)),
            "Set `X-Frame-Options: DENY` or `SAMEORIGIN`, and add CSP frame-ancestors.",
            WebFindingOutcome::Issue,
        )),
        None => out.push(finding(
            "WEB-HDR-XFO",
            "X-Frame-Options header is missing",
            "Without X-Frame-Options or CSP frame-ancestors, the page may be framed by another site and used for clickjacking.",
            Severity::Low,
            "X-Frame-Options: missing; Content-Security-Policy is absent or has no frame-ancestors directive".to_string(),
            "Set `X-Frame-Options: DENY` or `SAMEORIGIN`, and add a CSP frame-ancestors directive.",
            WebFindingOutcome::Issue,
        )),
    }

    // Referrer-Policy
    match headers.referrer_policy.as_deref() {
        None => out.push(finding(
            "WEB-HDR-REFERRER",
            "Referrer-Policy header is missing",
            "Browsers may send full referrer URLs to other origins, potentially leaking path or query information.",
            Severity::Low,
            "Referrer-Policy: missing".to_string(),
            "Set a privacy-preserving policy such as `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
            WebFindingOutcome::Issue,
        )),
        Some(value)
            if matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "unsafe-url" | "no-referrer-when-downgrade"
            ) =>
        {
            out.push(finding(
                "WEB-HDR-REFERRER",
                "Referrer-Policy allows broad referrer leakage",
                "The configured policy can send full URLs across origins or to HTTP destinations.",
                Severity::Low,
                format!("Referrer-Policy: {}", sanitize_evidence_value(value)),
                "Use `strict-origin-when-cross-origin`, `same-origin`, or `no-referrer`.",
                WebFindingOutcome::Issue,
            ));
        }
        Some(value) => out.push(finding(
            "WEB-HDR-REFERRER",
            "Referrer-Policy header is present",
            "A referrer policy was returned by the server.",
            Severity::Informational,
            format!("Referrer-Policy: {}", sanitize_evidence_value(value)),
            "No action required; confirm the chosen policy matches your privacy requirements.",
            WebFindingOutcome::Passed,
        )),
    }

    // Permissions-Policy
    match headers.permissions_policy.as_deref() {
        None => out.push(finding(
            "WEB-HDR-PERMISSIONS",
            "Permissions-Policy header is missing",
            "The response does not declare a Permissions-Policy for browser features such as camera, geolocation, or microphone.",
            Severity::Low,
            "Permissions-Policy: missing".to_string(),
            "Add a Permissions-Policy that disables unused browser features for the page and its frames.",
            WebFindingOutcome::Issue,
        )),
        Some(value) => out.push(finding(
            "WEB-HDR-PERMISSIONS",
            "Permissions-Policy header is present",
            "A Permissions-Policy header was returned by the server.",
            Severity::Informational,
            format!("Permissions-Policy: {}", sanitize_evidence_value(value)),
            "No action required from this basic presence check; review the policy manually.",
            WebFindingOutcome::Passed,
        )),
    }

    // Server banner exposure
    match headers.server.as_deref().map(str::trim) {
        None | Some("") => out.push(finding(
            "WEB-INFO-SERVER",
            "No Server header exposes server software",
            "The final response did not include a Server header.",
            Severity::Informational,
            "Server: absent".to_string(),
            "No action required from this check.",
            WebFindingOutcome::Passed,
        )),
        Some(value) => {
            let safe = sanitize_evidence_value(value);
            let versioned = value.chars().any(|c| c.is_ascii_digit()) || value.contains('/');
            if versioned {
                out.push(finding(
                    "WEB-INFO-SERVER",
                    "Server banner exposes software or version details",
                    "Detailed server banners help attackers fingerprint software and target known vulnerabilities.",
                    Severity::Low,
                    format!("Server: {safe}"),
                    "Suppress or generalize the Server header at the web server or reverse proxy.",
                    WebFindingOutcome::Issue,
                ));
            } else {
                out.push(finding(
                    "WEB-INFO-SERVER",
                    "Server header is present without an obvious version",
                    "A Server header is still visible, but no version-looking token was detected.",
                    Severity::Informational,
                    format!("Server: {safe}"),
                    "Consider suppressing the Server header as defense in depth.",
                    WebFindingOutcome::Passed,
                ));
            }
        }
    }

    // Other technology-revealing headers
    let mut exposed = Vec::new();
    for (name, value) in [
        ("x-powered-by", headers.x_powered_by.as_deref()),
        ("x-aspnet-version", headers.x_aspnet_version.as_deref()),
        (
            "x-aspnetmvc-version",
            headers.x_aspnetmvc_version.as_deref(),
        ),
    ] {
        if let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) {
            exposed.push(format!("{name}: {}", sanitize_evidence_value(value)));
        }
    }
    if exposed.is_empty() {
        out.push(finding(
            "WEB-INFO-POWERED-BY",
            "No technology-revealing headers detected",
            "X-Powered-By, X-AspNet-Version, and X-AspNetMvc-Version were not present in the final response.",
            Severity::Informational,
            "x-powered-by, x-aspnet-version, x-aspnetmvc-version: absent".to_string(),
            "No action required from this check.",
            WebFindingOutcome::Passed,
        ));
    } else {
        out.push(finding(
            "WEB-INFO-POWERED-BY",
            "Technology-revealing response headers are present",
            "Headers that advertise application frameworks or runtime versions help attackers choose exploits.",
            Severity::Low,
            exposed.join("; "),
            "Remove X-Powered-By and framework version headers at the application server or reverse proxy.",
            WebFindingOutcome::Issue,
        ));
    }

    out
}

/// Produces cookie attribute findings using cookie names only.
pub(super) fn cookie_findings(
    cookies: &[CookieObservation],
    https: bool,
    malformed_cookies: usize,
) -> Vec<WebFinding> {
    let mut out = Vec::new();
    if cookies.is_empty() && malformed_cookies == 0 {
        out.push(finding(
            "WEB-COOKIE-ATTRIBUTES",
            "No cookies were set by the inspected response",
            "No Set-Cookie headers were observed, so HttpOnly, Secure, and SameSite attributes were not evaluated.",
            Severity::Informational,
            "Set-Cookie headers observed: 0".to_string(),
            "No action required for this response; re-run against endpoints that issue cookies.",
            WebFindingOutcome::NotEvaluated,
        ));
        return out;
    }

    if malformed_cookies > 0 {
        out.push(finding(
            "WEB-COOKIE-MALFORMED",
            "Malformed Set-Cookie header encountered",
            "At least one Set-Cookie header could not be parsed into a cookie name and attributes. Its value was discarded and not reported.",
            Severity::Low,
            format!("Malformed Set-Cookie headers: {malformed_cookies}"),
            "Review the application's cookie serialization so every header has a valid name=value structure.",
            WebFindingOutcome::Issue,
        ));
    }

    if cookies.is_empty() {
        return out;
    }

    // Secure attribute
    if !https {
        out.push(finding(
            "WEB-COOKIE-SECURE",
            "Cookie Secure attribute not evaluated over HTTP",
            "Secure cookie enforcement requires an HTTPS response, which was not available for the final URL.",
            Severity::Informational,
            format!(
                "Final URL uses http://; cookies observed: {}",
                joined_cookie_names(cookies).join(", ")
            ),
            "Serve the site over HTTPS and set the Secure attribute on every cookie.",
            WebFindingOutcome::NotEvaluated,
        ));
    } else {
        let missing = joined_names(
            cookies
                .iter()
                .filter(|cookie| !cookie.secure)
                .map(|cookie| cookie.name.clone())
                .collect(),
        );
        if missing.is_empty() {
            out.push(finding(
                "WEB-COOKIE-SECURE",
                "All observed cookies set the Secure attribute",
                "Each cookie observed on the HTTPS response includes Secure.",
                Severity::Informational,
                format!(
                    "Cookies inspected: {}",
                    joined_cookie_names(cookies).join(", ")
                ),
                "No action required.",
                WebFindingOutcome::Passed,
            ));
        } else {
            out.push(finding(
                "WEB-COOKIE-SECURE",
                "Cookie missing Secure attribute",
                "Cookies without Secure can be sent over cleartext HTTP if an HTTP endpoint is reachable.",
                Severity::Medium,
                format!("Missing Secure: {}", missing.join(", ")),
                "Set the Secure attribute on every cookie, especially session cookies.",
                WebFindingOutcome::Issue,
            ));
        }
    }

    // HttpOnly attribute
    let missing_http_only = joined_names(
        cookies
            .iter()
            .filter(|cookie| !cookie.http_only)
            .map(|cookie| cookie.name.clone())
            .collect(),
    );
    if missing_http_only.is_empty() {
        out.push(finding(
            "WEB-COOKIE-HTTPONLY",
            "All observed cookies set the HttpOnly attribute",
            "Each cookie observed in the response includes HttpOnly.",
            Severity::Informational,
            format!(
                "Cookies inspected: {}",
                joined_cookie_names(cookies).join(", ")
            ),
            "No action required.",
            WebFindingOutcome::Passed,
        ));
    } else {
        out.push(finding(
            "WEB-COOKIE-HTTPONLY",
            "Cookie missing HttpOnly attribute",
            "Cookies without HttpOnly can be read by client-side scripts if cross-site scripting exists.",
            Severity::Low,
            format!("Missing HttpOnly: {}", missing_http_only.join(", ")),
            "Set HttpOnly on cookies that do not need to be read by JavaScript.",
            WebFindingOutcome::Issue,
        ));
    }

    // SameSite attribute
    let mut missing_same_site = Vec::new();
    let mut invalid_same_site = Vec::new();
    let mut samesite_none_without_secure = Vec::new();
    for cookie in cookies {
        match cookie.same_site.as_deref() {
            None => missing_same_site.push(cookie.name.clone()),
            Some("Invalid") => invalid_same_site.push(cookie.name.clone()),
            Some("None") if !cookie.secure => {
                samesite_none_without_secure.push(cookie.name.clone())
            }
            Some(_) => {}
        }
    }
    let missing_same_site = joined_names(missing_same_site);
    let invalid_same_site = joined_names(invalid_same_site);
    let samesite_none_without_secure = joined_names(samesite_none_without_secure);
    if missing_same_site.is_empty()
        && invalid_same_site.is_empty()
        && samesite_none_without_secure.is_empty()
    {
        out.push(finding(
            "WEB-COOKIE-SAMESITE",
            "All observed cookies set a valid SameSite attribute",
            "Each cookie observed in the response has SameSite set to Strict, Lax, or None with Secure.",
            Severity::Informational,
            format!("Cookies inspected: {}", joined_cookie_names(cookies).join(", ")),
            "No action required.",
            WebFindingOutcome::Passed,
        ));
    } else {
        let mut evidence = Vec::new();
        if !missing_same_site.is_empty() {
            evidence.push(format!(
                "missing SameSite: {}",
                missing_same_site.join(", ")
            ));
        }
        if !invalid_same_site.is_empty() {
            evidence.push(format!(
                "invalid SameSite: {}",
                invalid_same_site.join(", ")
            ));
        }
        if !samesite_none_without_secure.is_empty() {
            evidence.push(format!(
                "SameSite=None without Secure: {}",
                samesite_none_without_secure.join(", ")
            ));
        }
        out.push(finding(
            "WEB-COOKIE-SAMESITE",
            "Cookie SameSite attribute is missing or weak",
            "Cookies without a valid SameSite restriction may be sent on cross-site requests, increasing CSRF exposure.",
            Severity::Low,
            evidence.join("; "),
            "Set `SameSite=Lax` or `Strict` where possible; when `SameSite=None` is required, also set Secure.",
            WebFindingOutcome::Issue,
        ));
    }

    out
}

fn joined_cookie_names(cookies: &[CookieObservation]) -> Vec<String> {
    joined_names(cookies.iter().map(|cookie| cookie.name.clone()).collect())
}

/// Produces HTTPS enforcement and redirect behavior findings.
pub(super) fn redirect_and_https_findings(
    initial_url: &Url,
    final_url: &Url,
    redirects: &[RedirectHop],
    problem: Option<&RedirectProblem>,
    max_redirects: usize,
) -> Vec<WebFinding> {
    let mut out = Vec::new();

    // HTTPS enforcement
    if final_url.scheme() == "https" {
        let evidence = if initial_url.scheme() == "http" {
            "Initial URL used http:// and the final URL uses https://".to_string()
        } else {
            "Final URL uses https://".to_string()
        };
        out.push(finding(
            "WEB-HTTPS-ENFORCEMENT",
            "HTTPS is in use for the final response",
            "The final response was retrieved over HTTPS.",
            Severity::Informational,
            evidence,
            "No action required from this check; consider HSTS and HTTP-to-HTTPS redirection for all paths.",
            WebFindingOutcome::Passed,
        ));
    } else if let Some(RedirectProblem::OutOfScope(redirect)) = problem {
        out.push(finding(
            "WEB-HTTPS-ENFORCEMENT",
            "HTTPS enforcement not evaluated after an out-of-scope redirect",
            "The redirect target was not followed because it left the explicitly assessed host or port scope.",
            Severity::Informational,
            format!("Redirect not followed: {} -> {}", redirect.from, redirect.to),
            "Assess the redirect destination separately if it is within the authorized scope.",
            WebFindingOutcome::NotEvaluated,
        ));
    } else {
        out.push(finding(
            "WEB-HTTPS-ENFORCEMENT",
            "Final response is served over cleartext HTTP",
            "Traffic to the final URL is not protected by TLS and can be read or modified in transit.",
            Severity::Medium,
            format!("Final URL scheme: {}", final_url.scheme()),
            "Serve the site over HTTPS, redirect HTTP requests to HTTPS, and enable HSTS.",
            WebFindingOutcome::Issue,
        ));
    }

    // Terminal redirect problems
    match problem {
        Some(RedirectProblem::LimitExceeded { max_redirects }) => out.push(finding(
            "WEB-REDIRECT-LIMIT",
            "Redirect limit was reached",
            "The redirect chain did not complete within the configured limit and was stopped without further requests.",
            Severity::Medium,
            format!("Redirect limit: {max_redirects}; requests made stop at limit + 1"),
            "Reduce or remove redirect chains, and ensure HTTP-to-HTTPS redirects resolve in a single hop.",
            WebFindingOutcome::Issue,
        )),
        Some(RedirectProblem::Loop { target }) => out.push(finding(
            "WEB-REDIRECT-LOOP",
            "Redirect loop detected",
            "The redirect chain points back to a URL that was already visited; following it further was stopped.",
            Severity::Medium,
            format!("Loop target: {target}"),
            "Fix the server or application redirect rules so the loop terminates at a final resource.",
            WebFindingOutcome::Issue,
        )),
        Some(RedirectProblem::InvalidLocation { status }) => out.push(finding(
            "WEB-REDIRECT-LOCATION",
            "Redirect target is invalid or uses a disallowed scheme",
            "A Location header could not be resolved to an http:// or https:// URL without embedded credentials; it was not followed.",
            Severity::Medium,
            format!("HTTP {status} redirect with invalid or disallowed Location target"),
            "Emit an absolute or relative Location that resolves to an http:// or https:// URL without credentials.",
            WebFindingOutcome::Issue,
        )),
        Some(RedirectProblem::OutOfScope(redirect)) => out.push(finding(
            "WEB-REDIRECT-CROSS-ORIGIN",
            "Redirect leaves the authorized target scope",
            "The redirect points outside the explicitly assessed host or port and was not followed.",
            Severity::Low,
            format!("Redirect not followed: {} -> {}", redirect.from, redirect.to),
            "Verify that the redirect destination is intended and assess it separately only when authorized.",
            WebFindingOutcome::Issue,
        )),
        None => out.push(finding(
            "WEB-REDIRECTS",
            "Redirect behavior is within configured limits",
            "Any redirects observed were followed within the configured limit without loops or invalid targets.",
            Severity::Informational,
            format!(
                "Redirect hops followed: {}; redirect limit: {}",
                redirects.len(),
                max_redirects
            ),
            "No action required from this check.",
            WebFindingOutcome::Passed,
        )),
    }

    // Scheme downgrade hops (https -> http)
    let downgrade_hops: Vec<&RedirectHop> = redirects
        .iter()
        .filter(|hop| hop.from.starts_with("https://") && hop.to.starts_with("http://"))
        .collect();
    if !downgrade_hops.is_empty() {
        let evidence = downgrade_hops
            .iter()
            .take(5)
            .map(|hop| format!("{} -> {}", hop.from, hop.to))
            .collect::<Vec<_>>()
            .join("; ");
        out.push(finding(
            "WEB-REDIRECT-DOWNGRADE",
            "Redirect downgrades from HTTPS to HTTP",
            "An HTTPS response redirected the client to a cleartext HTTP URL, exposing the request and any subsequent traffic.",
            Severity::High,
            evidence,
            "Redirect only to HTTPS URLs and remove any https-to-http redirect rules.",
            WebFindingOutcome::Issue,
        ));
    }

    // Cross-origin hops
    let cross_origin_hops: Vec<&RedirectHop> = redirects
        .iter()
        .filter(|hop| match (Url::parse(&hop.from), Url::parse(&hop.to)) {
            (Ok(from), Ok(to)) => origin(&from) != origin(&to),
            _ => false,
        })
        .collect();
    if !cross_origin_hops.is_empty() {
        let evidence = cross_origin_hops
            .iter()
            .take(5)
            .map(|hop| format!("{} -> {}", hop.from, hop.to))
            .collect::<Vec<_>>()
            .join("; ");
        out.push(finding(
            "WEB-REDIRECT-CROSS-ORIGIN",
            "Redirect chain crosses to another origin",
            "Redirects to a different scheme, host, or port change trust boundaries and should be intentional.",
            Severity::Low,
            evidence,
            "Confirm cross-origin redirects are intended and never forward sensitive query parameters or credentials.",
            WebFindingOutcome::Issue,
        ));
    }

    out
}

fn origin(url: &Url) -> (String, String, u16) {
    (
        url.scheme().to_ascii_lowercase(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or(0),
    )
}

/// Produces the TLS certificate finding, distinguishing skipped checks from
/// confirmed certificate problems.
pub(super) fn tls_finding(
    info: Option<&TlsCertificateInfo>,
    https: bool,
    problem: Option<&str>,
) -> WebFinding {
    if !https {
        return finding(
            "WEB-TLS-CERT",
            "TLS certificate not evaluated over HTTP",
            "The final URL uses cleartext HTTP, so no TLS connection or certificate was available to inspect.",
            Severity::Informational,
            "Final URL uses http://; TLS certificate check skipped".to_string(),
            "Serve the site over HTTPS with a valid certificate before assessing TLS.",
            WebFindingOutcome::NotEvaluated,
        );
    }
    let Some(info) = info else {
        return finding(
            "WEB-TLS-CERT",
            "TLS certificate could not be evaluated",
            "No usable leaf certificate was captured from the TLS handshake.",
            Severity::Informational,
            problem
                .map(sanitize_evidence_value)
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "No certificate chain captured".to_string()),
            "Verify that the endpoint completes a TLS handshake with a certificate chain.",
            WebFindingOutcome::NotEvaluated,
        );
    };

    let mut issues: Vec<(Severity, &str)> = Vec::new();
    if !info.trusted {
        issues.push((Severity::High, "chain or hostname verification failed"));
    }
    if info.expired {
        issues.push((Severity::High, "certificate is expired"));
    }
    if info.not_yet_valid {
        issues.push((Severity::Medium, "certificate is not yet valid"));
    }
    if info.expiring_soon {
        issues.push((Severity::Medium, "certificate expires within 30 days"));
    }

    let details = format!(
        "subject={}; issuer={}; valid from {} to {}; days remaining={}; chain length={}; self-signed={}; trusted={}",
        info.subject,
        info.issuer,
        info.not_before,
        info.not_after,
        info.days_remaining,
        info.chain_length,
        info.self_signed,
        info.trusted
    );
    let san_evidence = if info.dns_names.is_empty() {
        "DNS SANs: none".to_string()
    } else {
        format!("DNS SANs: {}", info.dns_names.join(", "))
    };

    if issues.is_empty() {
        finding(
            "WEB-TLS-CERT",
            "TLS certificate is currently valid and trusted",
            "The certificate chain and hostname were verified, and the certificate is not expired or close to expiry.",
            Severity::Informational,
            format!("{details}; {san_evidence}"),
            "No action required; renew the certificate before its expiry date.",
            WebFindingOutcome::Passed,
        )
    } else {
        let severity = issues
            .iter()
            .map(|(severity, _)| *severity)
            .max()
            .unwrap_or(Severity::High);
        let issue_text = issues
            .iter()
            .map(|(_, text)| *text)
            .collect::<Vec<_>>()
            .join("; ");
        let mut evidence = format!("{issue_text}; {details}; {san_evidence}");
        if let Some(error) = &info.verification_error {
            evidence.push_str(&format!("; verification error={error}"));
        }
        finding(
            "WEB-TLS-CERT",
            "TLS certificate problem detected",
            "The TLS certificate presented for the target failed one or more validity or trust checks.",
            severity,
            evidence,
            "Deploy a currently valid certificate from a trusted CA that covers the target hostname; replace certificates before expiry.",
            WebFindingOutcome::Issue,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn secure_headers() -> SelectedHeaders {
        SelectedHeaders {
            strict_transport_security: Some("max-age=31536000; includeSubDomains".to_string()),
            content_security_policy: Some("default-src 'self'; frame-ancestors 'none'".to_string()),
            x_content_type_options: Some("nosniff".to_string()),
            x_frame_options: Some("DENY".to_string()),
            referrer_policy: Some("strict-origin-when-cross-origin".to_string()),
            permissions_policy: Some("geolocation=(), camera=()".to_string()),
            ..SelectedHeaders::default()
        }
    }

    fn outcome(findings: &[WebFinding], id: &str) -> WebFindingOutcome {
        findings
            .iter()
            .find(|finding| finding.id == id)
            .unwrap_or_else(|| panic!("missing finding {id}"))
            .outcome
    }

    #[test]
    fn secure_header_set_passes_all_header_checks() {
        let findings = header_findings(&secure_headers(), true);
        for id in [
            "WEB-HDR-HSTS",
            "WEB-HDR-CSP",
            "WEB-HDR-XCTO",
            "WEB-HDR-XFO",
            "WEB-HDR-REFERRER",
            "WEB-HDR-PERMISSIONS",
            "WEB-INFO-SERVER",
            "WEB-INFO-POWERED-BY",
        ] {
            assert_eq!(outcome(&findings, id), WebFindingOutcome::Passed, "{id}");
        }
        assert!(!findings
            .iter()
            .any(|finding| finding.outcome == WebFindingOutcome::Issue));
    }

    #[test]
    fn missing_or_weak_headers_are_reported_with_expected_severity() {
        let mut headers = secure_headers();
        headers.strict_transport_security = Some("max-age=3600".to_string());
        headers.content_security_policy =
            Some("default-src * 'unsafe-inline' 'unsafe-eval'".to_string());
        headers.x_content_type_options = Some("sniff".to_string());
        headers.x_frame_options = None;
        headers.referrer_policy = Some("unsafe-url".to_string());
        headers.permissions_policy = None;
        headers.server = Some("ExampleServer/1.2.3".to_string());
        headers.x_powered_by = Some("PHP/8.1".to_string());

        let findings = header_findings(&headers, true);
        let by_id = |id: &str| {
            findings
                .iter()
                .find(|finding| finding.id == id)
                .unwrap_or_else(|| panic!("missing finding {id}"))
        };
        assert_eq!(by_id("WEB-HDR-HSTS").severity, Severity::Low);
        assert_eq!(by_id("WEB-HDR-CSP").outcome, WebFindingOutcome::Issue);
        assert!(by_id("WEB-HDR-CSP").evidence.contains("unsafe-inline"));
        assert_eq!(by_id("WEB-HDR-XCTO").severity, Severity::Low);
        assert_eq!(by_id("WEB-HDR-XFO").severity, Severity::Low);
        assert_eq!(by_id("WEB-HDR-REFERRER").severity, Severity::Low);
        assert_eq!(by_id("WEB-HDR-PERMISSIONS").severity, Severity::Low);
        assert_eq!(by_id("WEB-INFO-SERVER").severity, Severity::Low);
        assert!(by_id("WEB-INFO-SERVER")
            .evidence
            .contains("ExampleServer/1.2.3"));
        assert_eq!(by_id("WEB-INFO-POWERED-BY").severity, Severity::Low);
        assert!(by_id("WEB-INFO-POWERED-BY").evidence.contains("PHP/8.1"));
    }

    #[test]
    fn hsts_is_not_evaluated_over_http_and_frame_ancestors_replaces_xfo() {
        let headers = SelectedHeaders {
            content_security_policy: Some("default-src 'self'; frame-ancestors 'self'".to_string()),
            ..SelectedHeaders::default()
        };
        let findings = header_findings(&headers, false);
        assert_eq!(
            outcome(&findings, "WEB-HDR-HSTS"),
            WebFindingOutcome::NotEvaluated
        );
        assert_eq!(outcome(&findings, "WEB-HDR-XFO"), WebFindingOutcome::Passed);
        assert!(findings
            .iter()
            .find(|finding| finding.id == "WEB-HDR-XFO")
            .unwrap()
            .evidence
            .contains("frame-ancestors"));
    }

    #[test]
    fn cookie_parser_extracts_attributes_and_never_returns_the_value() {
        let parsed = parse_set_cookie(
            "session=TOP_SECRET_VALUE; Path=/; Secure; HttpOnly; SameSite=None; Domain=example.test",
        )
        .expect("cookie should parse");
        assert_eq!(parsed.name, "session");
        assert!(parsed.secure && parsed.http_only);
        assert_eq!(parsed.same_site.as_deref(), Some("None"));
        let serialized = format!("{parsed:?}");
        assert!(!serialized.contains("TOP_SECRET_VALUE"));

        assert!(parse_set_cookie("no-equals-sign").is_none());
        assert!(parse_set_cookie("=value; Secure").is_none());
    }

    #[test]
    fn cookie_findings_report_only_names_and_missing_attributes() {
        let cookies = vec![
            CookieObservation {
                name: "session".to_string(),
                secure: false,
                http_only: false,
                same_site: None,
            },
            CookieObservation {
                name: "prefs".to_string(),
                secure: true,
                http_only: true,
                same_site: Some("None".to_string()),
            },
        ];
        let findings = cookie_findings(&cookies, true, 0);
        let find = |id: &str| {
            findings
                .iter()
                .find(|finding| finding.id == id)
                .unwrap_or_else(|| panic!("missing finding {id}"))
        };
        assert_eq!(find("WEB-COOKIE-SECURE").outcome, WebFindingOutcome::Issue);
        assert!(find("WEB-COOKIE-SECURE").evidence.contains("session"));
        assert!(!find("WEB-COOKIE-SECURE").evidence.contains("prefs"));
        assert_eq!(
            find("WEB-COOKIE-HTTPONLY").outcome,
            WebFindingOutcome::Issue
        );
        let same_site = find("WEB-COOKIE-SAMESITE");
        assert_eq!(same_site.outcome, WebFindingOutcome::Issue);
        assert!(same_site.evidence.contains("missing SameSite: session"));
        assert!(!same_site.evidence.contains("prefs"));

        let no_cookies = cookie_findings(&[], true, 0);
        assert_eq!(
            outcome(&no_cookies, "WEB-COOKIE-ATTRIBUTES"),
            WebFindingOutcome::NotEvaluated
        );

        let http = cookie_findings(&cookies, false, 1);
        assert_eq!(
            outcome(&http, "WEB-COOKIE-SECURE"),
            WebFindingOutcome::NotEvaluated
        );
        assert_eq!(
            outcome(&http, "WEB-COOKIE-MALFORMED"),
            WebFindingOutcome::Issue
        );
    }

    #[test]
    fn redirect_analysis_detects_limit_loop_and_invalid_target() {
        let initial = Url::parse("https://example.test/start").unwrap();
        let final_url = Url::parse("https://example.test/start").unwrap();
        let cases = [
            (
                RedirectProblem::LimitExceeded { max_redirects: 3 },
                "WEB-REDIRECT-LIMIT",
            ),
            (
                RedirectProblem::Loop {
                    target: "https://example.test/start".to_string(),
                },
                "WEB-REDIRECT-LOOP",
            ),
            (
                RedirectProblem::InvalidLocation { status: 302 },
                "WEB-REDIRECT-LOCATION",
            ),
        ];
        for (problem, expected_id) in cases {
            let findings =
                redirect_and_https_findings(&initial, &final_url, &[], Some(&problem), 3);
            assert_eq!(outcome(&findings, expected_id), WebFindingOutcome::Issue);
            assert!(!findings.iter().any(|finding| finding.id == "WEB-REDIRECTS"));
        }

        let passed = redirect_and_https_findings(&initial, &final_url, &[], None, 5);
        assert_eq!(outcome(&passed, "WEB-REDIRECTS"), WebFindingOutcome::Passed);
    }

    #[test]
    fn https_to_http_downgrade_and_cross_origin_are_reported() {
        let initial = Url::parse("https://a.example.test/").unwrap();
        let final_url = Url::parse("http://b.example.test/landing").unwrap();
        let redirects = vec![RedirectHop {
            from: "https://a.example.test/".to_string(),
            to: "http://b.example.test/landing".to_string(),
            status: 302,
        }];
        let findings = redirect_and_https_findings(&initial, &final_url, &redirects, None, 5);
        assert_eq!(
            outcome(&findings, "WEB-HTTPS-ENFORCEMENT"),
            WebFindingOutcome::Issue
        );
        assert_eq!(
            outcome(&findings, "WEB-REDIRECT-DOWNGRADE"),
            WebFindingOutcome::Issue
        );
        assert_eq!(
            outcome(&findings, "WEB-REDIRECT-CROSS-ORIGIN"),
            WebFindingOutcome::Issue
        );
        assert_eq!(
            findings
                .iter()
                .find(|finding| finding.id == "WEB-REDIRECT-DOWNGRADE")
                .unwrap()
                .severity,
            Severity::High
        );
    }

    #[test]
    fn tls_finding_distinguishes_skipped_passed_and_issue() {
        let skipped = tls_finding(None, false, None);
        assert_eq!(skipped.outcome, WebFindingOutcome::NotEvaluated);
        assert_eq!(skipped.id, "WEB-TLS-CERT");

        let now = Utc::now();
        let valid = TlsCertificateInfo {
            subject: "CN=example.test".to_string(),
            issuer: "CN=Test CA".to_string(),
            not_before: (now - chrono::Duration::days(1)).to_rfc3339(),
            not_after: (now + chrono::Duration::days(90)).to_rfc3339(),
            days_remaining: 90,
            expired: false,
            not_yet_valid: false,
            expiring_soon: false,
            dns_names: vec!["example.test".to_string()],
            chain_length: 2,
            self_signed: false,
            trusted: true,
            verification_error: None,
            signature_algorithm: "sha256WithRSAEncryption".to_string(),
            public_key_algorithm: "RSA".to_string(),
        };
        let passed = tls_finding(Some(&valid), true, None);
        assert_eq!(passed.outcome, WebFindingOutcome::Passed);

        let mut expired = valid.clone();
        expired.expired = true;
        expired.trusted = false;
        expired.verification_error = Some("invalid peer certificate: Expired".to_string());
        let issue = tls_finding(Some(&expired), true, None);
        assert_eq!(issue.outcome, WebFindingOutcome::Issue);
        assert_eq!(issue.severity, Severity::High);
        assert!(issue.evidence.contains("expired"));
        assert!(issue.evidence.contains("verification error"));

        let unparsed = tls_finding(None, true, Some("invalid X.509 certificate encoding"));
        assert_eq!(unparsed.outcome, WebFindingOutcome::NotEvaluated);
    }

    #[test]
    fn future_validation_time_is_used_for_expiry_checks() {
        let cert = rcgen::generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
        let der = cert.serialize_der().unwrap();
        let parsed = super::super::tls::parse_certificate(&der, 1, true, None, Utc::now()).unwrap();
        let far_future = Utc.with_ymd_and_hms(5000, 1, 1, 0, 0, 0).unwrap();
        let expired_info =
            super::super::tls::parse_certificate(&der, 1, true, None, far_future).unwrap();
        assert!(!parsed.expired);
        assert!(expired_info.expired);
        assert!(expired_info.days_remaining < 0);
    }
}
