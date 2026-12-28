//! Bounded, read-only HTTP(S) fetching with manual redirect handling and TLS
//! certificate capture through a rustls verification wrapper.

use super::analyze::{parse_set_cookie, OutOfScopeRedirect, RedirectProblem, SelectedHeaders};
use super::{
    redact_url, validate_url_object, CookieObservation, RedirectHop, WebScanOptions,
    MAX_REDIRECT_LOCATION_CHARS, MAX_SET_COOKIE_HEADERS,
};
use silber_common::{Result, SilberError};
use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use ureq::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use ureq::rustls::client::WebPkiServerVerifier;
use ureq::rustls::crypto::ring;
use ureq::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use ureq::rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore};
use ureq::{Agent, AgentBuilder, ErrorKind};
use url::Url;

const USER_AGENT: &str = concat!("silber/", env!("CARGO_PKG_VERSION"));

/// Raw TLS data captured from the handshake. Kept internal: the public report
/// exposes parsed certificate metadata only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct RawTls {
    pub chain: Option<Vec<Vec<u8>>>,
    pub verify_error: Option<String>,
}

#[derive(Default)]
struct TlsCapture {
    chain: Option<Vec<Vec<u8>>>,
    verify_error: Option<String>,
}

impl TlsCapture {
    fn clear(&mut self) {
        self.chain = None;
        self.verify_error = None;
    }

    fn snapshot(&mut self) -> RawTls {
        RawTls {
            chain: self.chain.take(),
            verify_error: self.verify_error.take(),
        }
    }
}

struct CapturingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    capture: Arc<Mutex<TlsCapture>>,
}

impl fmt::Debug for CapturingVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturingVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        {
            let mut capture = self
                .capture
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut chain = Vec::with_capacity(intermediates.len() + 1);
            chain.push(end_entity.as_ref().to_vec());
            chain.extend(intermediates.iter().map(|cert| cert.as_ref().to_vec()));
            capture.chain = Some(chain);
            capture.verify_error = None;
        }
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if let Err(error) = &result {
            let mut capture = self
                .capture
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            capture.verify_error = Some(error.to_string());
        }
        result
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<ureq::rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct TlsSetup {
    config: Arc<ClientConfig>,
    capture: Arc<Mutex<TlsCapture>>,
}

/// Builds a rustls client config with the normal webpki root set plus any
/// test-only extra trust anchors, wrapping the verifier to capture the chain.
fn build_tls_setup(extra_roots: &[Vec<u8>]) -> Result<TlsSetup> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for der in extra_roots {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| SilberError::Config(format!("invalid extra TLS root: {e}")))?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots.clone()), provider)
        .build()
        .map_err(|e| SilberError::Config(format!("TLS verifier initialization failed: {e}")))?;
    let capture = Arc::new(Mutex::new(TlsCapture::default()));
    let capturing = Arc::new(CapturingVerifier {
        inner,
        capture: capture.clone(),
    });
    #[allow(deprecated)]
    let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| SilberError::Config(format!("TLS configuration failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.dangerous().set_certificate_verifier(capturing);
    Ok(TlsSetup {
        config: Arc::new(config),
        capture,
    })
}

fn build_agent(options: &WebScanOptions, tls: &TlsSetup) -> Agent {
    AgentBuilder::new()
        .timeout(options.timeout)
        .timeout_connect(options.timeout)
        .redirects(0)
        .user_agent(USER_AGENT)
        .tls_config(tls.config.clone())
        .build()
}

pub(super) struct FetchedResponse {
    pub final_url: Url,
    pub status: u16,
    pub headers: SelectedHeaders,
    pub cookies: Vec<CookieObservation>,
    pub malformed_cookies: usize,
    pub body_bytes_read: u64,
    pub body_truncated: bool,
    pub redirects: Vec<RedirectHop>,
    pub redirect_problem: Option<RedirectProblem>,
    pub requests_made: usize,
    pub tls: Option<RawTls>,
}

pub(super) struct TlsFailure {
    pub final_url: Url,
    pub redirects: Vec<RedirectHop>,
    pub redirect_problem: Option<RedirectProblem>,
    pub requests_made: usize,
    pub tls: RawTls,
}

pub(super) enum FetchOutcome {
    Response(Box<FetchedResponse>),
    TlsFailure(TlsFailure),
}

/// Performs one GET request per followed hop (initial URL plus at most
/// `max_redirects`) and reads at most `max_body_bytes` of the final response
/// body. Intermediate responses are dropped without reading their bodies.
pub(super) fn fetch_target(
    target: &Url,
    options: &WebScanOptions,
    extra_roots: &[Vec<u8>],
) -> Result<FetchOutcome> {
    let tls = build_tls_setup(extra_roots)?;
    let mut current = target.clone();
    let mut visited = HashSet::new();
    visited.insert(current.as_str().to_string());
    let mut redirects: Vec<RedirectHop> = Vec::new();
    let mut redirect_problem: Option<RedirectProblem> = None;
    let mut requests_made = 0usize;
    let deadline = std::time::Instant::now() + super::SCAN_BUDGET;

    loop {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return Err(SilberError::Network(
                "web scan exceeded overall time budget".to_string(),
            ));
        };
        if remaining.is_zero() {
            return Err(SilberError::Network(
                "web scan exceeded overall time budget".to_string(),
            ));
        }
        debug_assert!(requests_made <= options.max_redirects);
        requests_made += 1;
        let hop_options = WebScanOptions {
            timeout: options.timeout.min(remaining),
            ..options.clone()
        };
        let agent = build_agent(&hop_options, &tls);
        clear_capture(&tls.capture);
        let response = match agent.get(current.as_str()).call() {
            Ok(response) => response,
            Err(ureq::Error::Status(_, response)) => response,
            Err(ureq::Error::Transport(transport)) => {
                let raw_tls = snapshot_capture(&tls.capture);
                if current.scheme() == "https"
                    && raw_tls.verify_error.is_some()
                    && raw_tls.chain.is_some()
                {
                    return Ok(FetchOutcome::TlsFailure(TlsFailure {
                        final_url: current,
                        redirects,
                        redirect_problem,
                        requests_made,
                        tls: raw_tls,
                    }));
                }
                return Err(classify_transport_error(&transport, &current));
            }
        };

        let status = response.status();
        let location = response
            .all("location")
            .into_iter()
            .next()
            .map(str::trim)
            .map(str::to_string);
        let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);

        if is_redirect {
            if let Some(location) = location {
                match resolve_redirect(&current, &location, status) {
                    Err(problem) => {
                        redirect_problem = Some(problem);
                        return finish_response(
                            response,
                            current,
                            status,
                            redirects,
                            redirect_problem,
                            requests_made,
                            &tls.capture,
                            options,
                        );
                    }
                    Ok(next) => {
                        let hop = RedirectHop {
                            from: redact_url(&current),
                            to: redact_url(&next),
                            status,
                        };
                        if options.same_host_redirects_only
                            && !redirect_is_in_scope(&current, &next)
                        {
                            redirect_problem =
                                Some(RedirectProblem::OutOfScope(Box::new(OutOfScopeRedirect {
                                    from: hop.from,
                                    to: hop.to,
                                })));
                            return finish_response(
                                response,
                                current,
                                status,
                                redirects,
                                redirect_problem,
                                requests_made,
                                &tls.capture,
                                options,
                            );
                        }
                        if redirects.len() >= options.max_redirects {
                            redirect_problem = Some(RedirectProblem::LimitExceeded {
                                max_redirects: options.max_redirects,
                            });
                            return finish_response(
                                response,
                                current,
                                status,
                                redirects,
                                redirect_problem,
                                requests_made,
                                &tls.capture,
                                options,
                            );
                        }
                        let next_key = next.as_str().to_string();
                        if visited.contains(&next_key) {
                            redirects.push(hop);
                            redirect_problem = Some(RedirectProblem::Loop {
                                target: redact_url(&next),
                            });
                            return finish_response(
                                response,
                                current,
                                status,
                                redirects,
                                redirect_problem,
                                requests_made,
                                &tls.capture,
                                options,
                            );
                        }
                        redirects.push(hop);
                        visited.insert(next_key);
                        current = next;
                        // Drop the redirect response without reading its body.
                        continue;
                    }
                }
            }
        }

        return finish_response(
            response,
            current,
            status,
            redirects,
            redirect_problem,
            requests_made,
            &tls.capture,
            options,
        );
    }
}

fn redirect_is_in_scope(current: &Url, next: &Url) -> bool {
    if current.host() != next.host() {
        return false;
    }
    let current_port = current.port_or_known_default();
    let next_port = next.port_or_known_default();
    if current_port.is_some_and(|port| !matches!(port, 80 | 443)) {
        current_port == next_port
    } else {
        matches!(next_port, Some(80) | Some(443))
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_response(
    response: ureq::Response,
    final_url: Url,
    status: u16,
    redirects: Vec<RedirectHop>,
    redirect_problem: Option<RedirectProblem>,
    requests_made: usize,
    capture: &Arc<Mutex<TlsCapture>>,
    options: &WebScanOptions,
) -> Result<FetchOutcome> {
    let headers =
        SelectedHeaders::capture(|name| response.all(name).into_iter().next().map(str::to_string));
    let raw_cookie_headers: Vec<String> = response
        .all("set-cookie")
        .into_iter()
        .take(MAX_SET_COOKIE_HEADERS)
        .map(str::to_string)
        .collect();
    let mut cookies = Vec::new();
    let mut malformed_cookies = 0usize;
    for raw in &raw_cookie_headers {
        match parse_set_cookie(raw) {
            Some(cookie) => cookies.push(cookie),
            None => malformed_cookies += 1,
        }
    }

    let raw_tls = snapshot_capture(capture);
    let reader = response.into_reader();
    let (body_bytes_read, body_truncated) = read_bounded(reader, options.max_body_bytes)
        .map_err(|err| classify_io_error(&err, &final_url))?;

    Ok(FetchOutcome::Response(Box::new(FetchedResponse {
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
        tls: if capture_used(&raw_tls) {
            Some(raw_tls)
        } else {
            None
        },
    })))
}

fn capture_used(raw: &RawTls) -> bool {
    raw.chain.is_some() || raw.verify_error.is_some()
}

fn clear_capture(capture: &Arc<Mutex<TlsCapture>>) {
    capture
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

fn snapshot_capture(capture: &Arc<Mutex<TlsCapture>>) -> RawTls {
    capture
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .snapshot()
}

fn read_bounded(
    reader: Box<dyn Read + Send + Sync + 'static>,
    limit: usize,
) -> io::Result<(u64, bool)> {
    let cap = (limit as u64).saturating_add(1);
    let mut limited = reader.take(cap);
    let mut sink = io::sink();
    let read = io::copy(&mut limited, &mut sink)?;
    let truncated = read > limit as u64;
    Ok((read.min(limit as u64), truncated))
}

fn resolve_redirect(
    current: &Url,
    location: &str,
    status: u16,
) -> std::result::Result<Url, RedirectProblem> {
    if location.is_empty()
        || location.chars().count() > MAX_REDIRECT_LOCATION_CHARS
        || location.chars().any(|c| c.is_control())
    {
        return Err(RedirectProblem::InvalidLocation { status });
    }
    let joined = current
        .join(location)
        .map_err(|_| RedirectProblem::InvalidLocation { status })?;
    validate_url_object(&joined).map_err(|_| RedirectProblem::InvalidLocation { status })?;
    Ok(joined)
}

fn error_chain_has_timeout(error: &(dyn StdError + 'static)) -> bool {
    let mut current: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(io) = err.downcast_ref::<io::Error>() {
            if matches!(
                io.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                return true;
            }
        }
        let text = err.to_string().to_ascii_lowercase();
        if text.contains("timed out") || text.contains("timeout") {
            return true;
        }
        current = err.source();
    }
    false
}

fn host_label(url: &Url) -> String {
    let host = url.host_str().unwrap_or("target");
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn classify_transport_error(transport: &ureq::Transport, url: &Url) -> SilberError {
    let host = host_label(url);
    let kind = transport.kind();
    if kind == ErrorKind::Dns {
        return SilberError::Network(format!("DNS resolution failed for {host}"));
    }
    if error_chain_has_timeout(transport) {
        return SilberError::Network(format!("web request timed out while contacting {host}"));
    }
    let text = transport.to_string().to_ascii_lowercase();
    match kind {
        ErrorKind::BadStatus | ErrorKind::BadHeader => {
            SilberError::Network(format!("invalid HTTP response from {host}"))
        }
        ErrorKind::ConnectionFailed | ErrorKind::Io if text.contains("tls") => {
            SilberError::Network(format!("TLS handshake failed for {host}"))
        }
        ErrorKind::ConnectionFailed | ErrorKind::Io => {
            SilberError::Network(format!("connection failed for {host}"))
        }
        _ => SilberError::Network(format!("web request failed for {host}")),
    }
}

fn classify_io_error(error: &io::Error, url: &Url) -> SilberError {
    let host = host_label(url);
    if error_chain_has_timeout(error) {
        SilberError::Network(format!(
            "web request timed out while reading the response from {host}"
        ))
    } else {
        SilberError::Network(format!(
            "connection failed while reading the response from {host}"
        ))
    }
}

/// Test-only TLS server helper keyed to the same rustls version used by ureq.
/// Builds a local HTTPS server config from a DER certificate chain and PKCS#8
/// private key.
#[cfg(test)]
#[allow(dead_code)]
pub(super) fn test_server_tls_config(
    chain_der: Vec<Vec<u8>>,
    key_pkcs8_der: Vec<u8>,
) -> Arc<ureq::rustls::ServerConfig> {
    use ureq::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let certs: Vec<CertificateDer<'static>> =
        chain_der.into_iter().map(CertificateDer::from).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der));
    #[allow(deprecated)]
    let config = ureq::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("valid test TLS server configuration");
    Arc::new(config)
}

#[cfg(test)]
mod tests {
    use super::redirect_is_in_scope;
    use url::Url;

    #[test]
    fn scoped_redirects_allow_same_host_http_https_but_reject_other_hosts_and_ports() {
        let http = Url::parse("http://example.test/").unwrap();
        let https = Url::parse("https://example.test/").unwrap();
        let other_host = Url::parse("https://other.test/").unwrap();
        let custom_port = Url::parse("http://example.test:8081/").unwrap();
        let same_custom_port = Url::parse("https://example.test:8081/").unwrap();
        let standard_port = Url::parse("https://example.test/").unwrap();

        assert!(redirect_is_in_scope(&http, &https));
        assert!(!redirect_is_in_scope(&http, &other_host));
        assert!(!redirect_is_in_scope(&http, &custom_port));
        assert!(redirect_is_in_scope(&custom_port, &same_custom_port));
        assert!(!redirect_is_in_scope(&custom_port, &standard_port));
    }
}
