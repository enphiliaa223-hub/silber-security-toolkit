//! X.509 certificate parsing and validity assessment for the Web Security module.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::{GeneralName, X509Certificate};

/// Certificates expiring within this many days are reported as a finding.
const EXPIRY_WARNING_DAYS: i64 = 30;
const MAX_NAME_CHARS: usize = 256;
const MAX_SAN_COUNT: usize = 20;
const MAX_ERROR_CHARS: usize = 200;

/// Parsed leaf-certificate details and validity assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertificateInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// Whole days until `not_after` (negative when already expired).
    pub days_remaining: i64,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub expiring_soon: bool,
    pub dns_names: Vec<String>,
    pub chain_length: usize,
    pub self_signed: bool,
    /// Whether the configured trust store accepted the certificate chain and
    /// hostname during the TLS handshake.
    pub trusted: bool,
    pub verification_error: Option<String>,
    pub signature_algorithm: String,
    pub public_key_algorithm: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ValidityStatus {
    pub days_remaining: i64,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub expiring_soon: bool,
}

pub(super) fn assess_validity(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
) -> ValidityStatus {
    let expired = now > not_after;
    let not_yet_valid = now < not_before;
    let days_remaining = (not_after - now).num_days();
    let expiring_soon = !expired && !not_yet_valid && days_remaining <= EXPIRY_WARNING_DAYS;
    ValidityStatus {
        days_remaining,
        expired,
        not_yet_valid,
        expiring_soon,
    }
}

/// Parses a DER-encoded leaf certificate and computes validity at `now`.
/// `trusted` and `verification_error` come from the rustls verifier used for
/// the actual handshake.
pub(super) fn parse_certificate(
    der: &[u8],
    chain_length: usize,
    trusted: bool,
    verification_error: Option<String>,
    now: DateTime<Utc>,
) -> std::result::Result<TlsCertificateInfo, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("invalid X.509 certificate encoding: {e}"))?;
    let not_before = cert_time_to_utc(&cert, true)?;
    let not_after = cert_time_to_utc(&cert, false)?;
    let validity = assess_validity(not_before, not_after, now);
    let subject = sanitize_text(&cert.subject().to_string(), MAX_NAME_CHARS);
    let issuer = sanitize_text(&cert.issuer().to_string(), MAX_NAME_CHARS);
    let dns_names = subject_alt_dns_names(&cert);
    Ok(TlsCertificateInfo {
        subject,
        issuer,
        not_before: not_before.to_rfc3339(),
        not_after: not_after.to_rfc3339(),
        days_remaining: validity.days_remaining,
        expired: validity.expired,
        not_yet_valid: validity.not_yet_valid,
        expiring_soon: validity.expiring_soon,
        dns_names,
        chain_length,
        self_signed: cert.subject() == cert.issuer(),
        trusted,
        verification_error: verification_error
            .map(|e| sanitize_text(&e, MAX_ERROR_CHARS))
            .filter(|e| !e.is_empty()),
        signature_algorithm: signature_algorithm_name(
            &cert.signature_algorithm.algorithm.to_id_string(),
        ),
        public_key_algorithm: public_key_algorithm_name(
            &cert.public_key().algorithm.algorithm.to_id_string(),
        ),
    })
}

fn cert_time_to_utc(
    cert: &X509Certificate<'_>,
    not_before: bool,
) -> std::result::Result<DateTime<Utc>, String> {
    let validity = cert.validity();
    let time = if not_before {
        &validity.not_before
    } else {
        &validity.not_after
    };
    utc_from_timestamp(time.timestamp())
}

fn utc_from_timestamp(timestamp: i64) -> std::result::Result<DateTime<Utc>, String> {
    DateTime::<Utc>::from_timestamp(timestamp, 0)
        .ok_or_else(|| "certificate validity timestamp is out of range".to_string())
}

fn subject_alt_dns_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(extension)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    extension
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some(sanitize_text(dns, 253)),
            _ => None,
        })
        .filter(|dns| !dns.is_empty())
        .take(MAX_SAN_COUNT)
        .collect()
}

fn sanitize_text(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        other => other.to_string(),
    }
}

fn public_key_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA".to_string(),
        "1.2.840.10045.2.1" => "EC".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn validity_flags_cover_expired_not_yet_valid_and_expiring_soon() {
        let not_before = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let not_after = Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0).unwrap();

        let valid = assess_validity(
            not_before,
            not_after,
            Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap(),
        );
        assert!(!valid.expired && !valid.not_yet_valid && !valid.expiring_soon);
        assert_eq!(valid.days_remaining, 59);

        let soon = assess_validity(
            not_before,
            not_after,
            Utc.with_ymd_and_hms(2026, 3, 20, 0, 0, 0).unwrap(),
        );
        assert!(soon.expiring_soon && !soon.expired && !soon.not_yet_valid);

        let expired = assess_validity(
            not_before,
            not_after,
            Utc.with_ymd_and_hms(2026, 4, 2, 0, 0, 0).unwrap(),
        );
        assert!(expired.expired && !expired.expiring_soon);
        assert!(expired.days_remaining < 0);

        let future = assess_validity(
            not_before,
            not_after,
            Utc.with_ymd_and_hms(2025, 12, 1, 0, 0, 0).unwrap(),
        );
        assert!(future.not_yet_valid && !future.expired && !future.expiring_soon);
    }

    #[test]
    fn generated_certificate_is_parsed_with_sans_and_validity() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "example.test".to_string(),
            "127.0.0.1".to_string(),
        ])
        .expect("generate test certificate");
        let der = cert.serialize_der().expect("serialize certificate");
        let now = Utc::now();
        let info = parse_certificate(&der, 1, true, None, now).expect("parse certificate");

        assert!(info.subject.contains("CN=rcgen self signed cert"));
        assert!(info.self_signed);
        assert!(info.trusted);
        assert_eq!(info.chain_length, 1);
        assert!(info.verification_error.is_none());
        assert!(info.dns_names.contains(&"example.test".to_string()));
        assert!(!info.not_before.is_empty());
        assert!(!info.not_after.is_empty());
        assert!(!info.signature_algorithm.is_empty());
        assert!(!info.public_key_algorithm.is_empty());
    }

    #[test]
    fn parse_rejects_invalid_der() {
        let err = parse_certificate(b"not a certificate", 1, false, None, Utc::now()).unwrap_err();
        assert!(err.contains("invalid X.509 certificate"), "err: {err}");
    }
}
