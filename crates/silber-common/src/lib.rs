//! Shared types, configuration, platform detection, and error definitions for SILBER.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use thiserror::Error;

/// Current crate version of SILBER.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Official SILBER ASCII startup banner.
pub const BANNER: &str = r#" ███████╗██╗██╗     ██████╗ ███████╗██████╗
 ██╔════╝██║██║     ██╔══██╗██╔════╝██╔══██╗
 ███████╗██║██║     ██████╔╝█████╗  ██████╔╝
 ╚════██║██║██║     ██╔══██╗██╔══╝  ██╔══██╗
 ███████║██║███████╗██████╔╝███████╗██║  ██║
 ╚══════╝╚═╝╚══════╝╚═════╝ ╚══════╝╚═╝  ╚═╝

 SECURITY TOOLKIT
 OPEN SOURCE CYBERSECURITY ENVIRONMENT"#;

/// Unified error type across SILBER crates.
#[derive(Debug, Error)]
pub enum SilberError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("network error: {0}")]
    Network(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("module '{0}' is not yet implemented")]
    NotImplemented(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, SilberError>;

/// Confidence that the reported observation is supported by its evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Confirmed,
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confirmed => "Confirmed",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }
}

/// Supported target platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Windows,
    MacOs,
    AndroidTermux,
    Other,
}

impl Platform {
    /// Detects the current runtime platform, including Android Termux.
    pub fn detect() -> Self {
        if cfg!(target_os = "android") || std::env::var_os("TERMUX_VERSION").is_some() {
            Self::AndroidTermux
        } else if cfg!(target_os = "linux") {
            Self::Linux
        } else if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Other
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::MacOs => "macOS",
            Self::AndroidTermux => "Android Termux",
            Self::Other => "Other",
        }
    }
}

/// Runtime platform and architecture metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub platform: Platform,
    pub os: &'static str,
    pub arch: &'static str,
    pub version: &'static str,
}

impl SystemInfo {
    pub fn current() -> Self {
        Self {
            platform: Platform::detect(),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            version: VERSION,
        }
    }
}

/// Adaptive user experience modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LearningMode {
    #[default]
    Beginner,
    Intermediate,
    Advanced,
    AutoAdaptive,
}

impl LearningMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Beginner => "beginner",
            Self::Intermediate => "intermediate",
            Self::Advanced => "advanced",
            Self::AutoAdaptive => "auto_adaptive",
        }
    }
}

/// Stable identifiers for the built-in offline Learning Lab lessons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LessonId {
    NetworkingBasics,
    DnsFundamentals,
    HttpAndHttps,
    TlsTrustAndCertificates,
    WebSecurityHeaders,
    AuthenticationAndAuthorization,
    SecureConfigurationReview,
    DefensiveIncidentAnalysis,
    RiskAndEvidence,
}

pub const LEARNING_PASSING_SCORE_PERCENT: u8 = 70;

impl LessonId {
    pub const fn all() -> &'static [Self] {
        &[
            Self::NetworkingBasics,
            Self::DnsFundamentals,
            Self::HttpAndHttps,
            Self::TlsTrustAndCertificates,
            Self::WebSecurityHeaders,
            Self::AuthenticationAndAuthorization,
            Self::SecureConfigurationReview,
            Self::DefensiveIncidentAnalysis,
            Self::RiskAndEvidence,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkingBasics => "networking-basics",
            Self::DnsFundamentals => "dns-fundamentals",
            Self::HttpAndHttps => "http-and-https",
            Self::TlsTrustAndCertificates => "tls-trust-and-certificates",
            Self::WebSecurityHeaders => "web-security-headers",
            Self::AuthenticationAndAuthorization => "authentication-and-authorization",
            Self::SecureConfigurationReview => "secure-configuration-review",
            Self::DefensiveIncidentAnalysis => "defensive-incident-analysis",
            Self::RiskAndEvidence => "risk-and-evidence",
        }
    }
}

impl std::fmt::Display for LessonId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for LessonId {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::all()
            .iter()
            .copied()
            .find(|lesson_id| lesson_id.as_str() == value)
            .ok_or(())
    }
}

/// Canonical identifiers for SILBER security modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    WebSecurity,
    NetworkSecurity,
    SystemSecurity,
    InformationGathering,
    VulnerabilityAssessment,
    LearningLab,
}

impl ModuleId {
    pub fn all() -> &'static [ModuleId] {
        &[
            Self::WebSecurity,
            Self::NetworkSecurity,
            Self::SystemSecurity,
            Self::InformationGathering,
            Self::VulnerabilityAssessment,
            Self::LearningLab,
        ]
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::WebSecurity => "Web Security",
            Self::NetworkSecurity => "Network Security",
            Self::SystemSecurity => "System Security",
            Self::InformationGathering => "Information Gathering",
            Self::VulnerabilityAssessment => "Vulnerability Assessment",
            Self::LearningLab => "Security Learning Lab",
        }
    }
}

/// Severity classification for findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Informational => "Informational",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

/// Application configuration with secure defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub learning_mode: LearningMode,
    pub database_path: PathBuf,
    pub api_bind_addr: String,
    pub api_enabled: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let db_path = directories::ProjectDirs::from("org", "silber", "silber")
            .map(|dirs| dirs.data_local_dir().join("silber.db"))
            .unwrap_or_else(|| PathBuf::from("silber.db"));

        Self {
            learning_mode: LearningMode::Beginner,
            database_path: db_path,
            api_bind_addr: "127.0.0.1:8787".to_string(),
            api_enabled: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_binds_loopback_and_disables_api() {
        let cfg = AppConfig::default();
        assert!(!cfg.api_enabled);
        assert!(cfg.api_bind_addr.starts_with("127.0.0.1:"));
    }

    #[test]
    fn module_ids_cover_all_six_core_modules() {
        assert_eq!(ModuleId::all().len(), 6);
    }

    #[test]
    fn lesson_ids_are_stable_unique_and_parse_canonically() {
        let ids = LessonId::all();
        let unique: std::collections::HashSet<_> = ids.iter().map(|id| id.as_str()).collect();
        assert_eq!(ids.len(), 9);
        assert_eq!(unique.len(), ids.len());
        for id in ids {
            assert_eq!(id.as_str().parse::<LessonId>(), Ok(*id));
        }
        assert!("NETWORKING-BASICS".parse::<LessonId>().is_err());
        assert!("unknown-lesson".parse::<LessonId>().is_err());
    }

    #[test]
    fn system_info_detects_non_empty_arch_and_os() {
        let info = SystemInfo::current();
        assert!(!info.arch.is_empty());
        assert!(!info.os.is_empty());
        assert_eq!(info.version, VERSION);
    }
}
