//! Read-only System Security module: system information, file hashing and
//! inspection, and baseline security auditing. No shell commands are executed
//! and no configuration is modified.
//!
//! Privacy note: audit evidence may contain absolute local paths (including
//! user names) and environment variable names. File contents, private key
//! contents, and environment variable values are never included in evidence or
//! displayed by the CLI. Review audit output before sharing it in reports.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use silber_common::{ModuleId, Platform, Result, Severity, SilberError, VERSION};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::time::SystemTime;

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

/// Size of the streaming hash buffer.
const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Detected host platform, OS, architecture, and hostname metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemDetails {
    pub platform: Platform,
    pub os: &'static str,
    pub os_version: Option<String>,
    pub arch: &'static str,
    pub hostname: Option<String>,
    pub silber_version: &'static str,
}

/// SHA-256 digest and size of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    pub path: String,
    pub sha256: String,
    /// Number of bytes read from the opened file handle and hashed.
    pub size: u64,
    /// Best-effort detection of concurrent modification while hashing. When
    /// true, the digest may not describe a single consistent file state.
    pub modified_during_hash: bool,
}

/// Result of comparing a file against an expected SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityCheck {
    pub path: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub matches: bool,
    /// True when the file may have changed while it was being hashed.
    pub modified_during_hash: bool,
}

/// Cross-platform file permission summary. Unix mode bits are `None` on
/// non-Unix platforms, where ACLs are not exposed by the standard library,
/// and for symlinks, whose own permission bits are ignored on Unix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePermissions {
    pub readonly: bool,
    pub unix_mode: Option<u32>,
    pub world_writable: Option<bool>,
}

/// Read-only metadata snapshot for an explicit file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInspection {
    pub path: String,
    pub file_type: String,
    pub size: u64,
    pub modified: Option<String>,
    /// For symlinks, the link target. Metadata in this struct describes the
    /// link itself; `hash_file` follows symlinks.
    pub symlink_target: Option<String>,
    pub permissions: FilePermissions,
}

/// Outcome of an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingOutcome {
    /// Check ran and no issue was found for the inspected target.
    Passed,
    /// Check ran and identified an issue.
    Issue,
    /// Target could not be inspected, is missing, or the check is unavailable.
    NotEvaluated,
}

impl FindingOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passed => "Passed",
            Self::Issue => "Issue",
            Self::NotEvaluated => "NotEvaluated",
        }
    }
}

/// Structured result of a single read-only system audit check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemFinding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub evidence: String,
    pub remediation: String,
    pub outcome: FindingOutcome,
}

/// How much of a real security audit the current platform build performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCoverage {
    /// All checks defined for this platform perform real permission evaluation.
    Full,
    /// Some security-relevant checks are not implemented and results are not
    /// proof of a clean system.
    Partial,
}

impl AuditCoverage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Partial => "PARTIAL",
        }
    }
}

/// Aggregated read-only system audit output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub platform: Platform,
    pub generated_at: String,
    pub coverage: AuditCoverage,
    pub coverage_note: Option<String>,
    /// Number of checks that actually ran (passed + issues).
    pub checks_run: usize,
    /// Number of checks that produced an issue.
    pub issues_found: usize,
    /// Number of checks or targets that could not be evaluated.
    pub not_evaluated: usize,
    pub findings: Vec<SystemFinding>,
}

/// System Security module registered in the SILBER core registry.
pub struct SystemSecurityModule;

impl SecurityModule for SystemSecurityModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::SystemSecurity,
            name: "System Security",
            summary: "Read-only OS info, file hashing, and permission auditing",
            status: ModuleStatus::Ready,
        }
    }

    /// Dispatches `info`, `audit`, `hash <file>`, or `inspect <file>` and
    /// returns the result as pretty-printed JSON. The path after `hash ` or
    /// `inspect ` is passed through verbatim (including spaces); only the
    /// single delimiter space is consumed.
    fn execute(&self, target: &str) -> Result<String> {
        match target.trim() {
            "info" => return to_json(&system_details()),
            "audit" => return to_json(&audit_system()),
            _ => {}
        }
        let command = target.trim_start();
        if let Some(path) = command.strip_prefix("hash ") {
            return to_json(&hash_file(Path::new(path))?);
        }
        if let Some(path) = command.strip_prefix("inspect ") {
            return to_json(&inspect_file(Path::new(path))?);
        }
        Err(SilberError::Validation(format!(
            "unsupported system security target: '{}' (expected: info, audit, hash <file>, inspect <file>)",
            target.trim()
        )))
    }
}

fn to_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string_pretty(value).map_err(|e| SilberError::Config(e.to_string()))
}

/// Returns detected system metadata without executing any external command.
pub fn system_details() -> SystemDetails {
    SystemDetails {
        platform: Platform::detect(),
        os: std::env::consts::OS,
        os_version: detect_os_version(),
        arch: std::env::consts::ARCH,
        hostname: detect_hostname(),
        silber_version: VERSION,
    }
}

fn detect_hostname() -> Option<String> {
    let from_env = ["COMPUTERNAME", "HOSTNAME"]
        .iter()
        .find_map(|key| std::env::var(key).ok());
    let hostname_file = {
        #[cfg(target_os = "linux")]
        {
            fs::read_to_string("/proc/sys/kernel/hostname").ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    };
    from_env
        .or(hostname_file)
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
}

fn detect_os_version() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        // ponytail: std has no OS-version API on Windows/macOS; add a platform crate when release names are required.
        None
    }
}

fn validate_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(SilberError::Validation(
            "file path must not be empty".to_string(),
        ));
    }
    Ok(())
}

fn unix_mode(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// Streams `reader` through SHA-256, retrying interrupted reads.
fn sha256_stream<R: Read>(reader: &mut R) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; HASH_BUFFER_SIZE];
    let mut total: u64 = 0;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                total = total.saturating_add(read as u64);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Metadata snapshot from the opened file handle, used to detect concurrent
/// modification while hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileSnapshot {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileSnapshot {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

fn changed_during_hash(before: &FileSnapshot, after: &FileSnapshot, bytes_read: u64) -> bool {
    before.len != after.len || after.len != bytes_read || before.modified != after.modified
}

/// Streams the file through SHA-256 using a single opened handle. The handle
/// is validated as a regular file, hashed, and re-checked afterwards so a
/// path swap cannot redirect hashing after validation.
pub fn hash_file(path: &Path) -> Result<FileHash> {
    validate_path(path)?;
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) => {
            // Opening a directory fails on some platforms (for example Windows)
            // before the handle metadata check; report it as a validation error.
            if fs::metadata(path).is_ok_and(|meta| !meta.is_file()) {
                return Err(SilberError::Validation(format!(
                    "not a regular file: {}",
                    path.display()
                )));
            }
            return Err(err.into());
        }
    };
    let before_meta = file.metadata()?;
    if !before_meta.is_file() {
        return Err(SilberError::Validation(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    let before = FileSnapshot::from_metadata(&before_meta);
    let (sha256, bytes_read) = sha256_stream(&mut file)?;
    let after = FileSnapshot::from_metadata(&file.metadata()?);
    // ponytail: same-size in-place edits within one filesystem timestamp tick
    // cannot be detected with std metadata alone; add OS change notifications
    // or a locking protocol if adversarial concurrent edits must be caught.
    let modified_during_hash = changed_during_hash(&before, &after, bytes_read);

    Ok(FileHash {
        path: path.display().to_string(),
        sha256,
        size: bytes_read,
        modified_during_hash,
    })
}

fn normalize_sha256(expected: &str) -> Result<String> {
    let normalized = expected.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SilberError::Validation(
            "expected SHA-256 must be exactly 64 hexadecimal characters".to_string(),
        ));
    }
    Ok(normalized)
}

/// Compares a file's SHA-256 digest against an expected baseline digest.
/// A file that changed while hashing never counts as a match.
pub fn verify_file_hash(path: &Path, expected_sha256: &str) -> Result<IntegrityCheck> {
    let expected = normalize_sha256(expected_sha256)?;
    let actual = hash_file(path)?;
    let matches = !actual.modified_during_hash && actual.sha256 == expected;
    Ok(IntegrityCheck {
        path: actual.path,
        matches,
        expected_sha256: expected,
        actual_sha256: actual.sha256,
        modified_during_hash: actual.modified_during_hash,
    })
}

/// Inspects explicit file metadata and permissions without reading file contents.
pub fn inspect_file(path: &Path) -> Result<FileInspection> {
    validate_path(path)?;
    let meta = fs::symlink_metadata(path)?;
    let is_symlink = meta.file_type().is_symlink();
    let file_type = if is_symlink {
        "symlink"
    } else if meta.is_file() {
        "file"
    } else if meta.is_dir() {
        "directory"
    } else {
        "other"
    };
    // Symlink mode bits are ignored on Unix and misleading if reported as
    // permissions, so mode-based fields are omitted for symlinks.
    let mode = if is_symlink { None } else { unix_mode(&meta) };
    let permissions = FilePermissions {
        readonly: meta.permissions().readonly(),
        unix_mode: mode,
        world_writable: mode.map(|m| m & 0o002 != 0),
    };
    let symlink_target = if is_symlink {
        fs::read_link(path).ok().map(|t| t.display().to_string())
    } else {
        None
    };
    let modified = meta
        .modified()
        .ok()
        .map(|time| DateTime::<Utc>::from(time).to_rfc3339());

    Ok(FileInspection {
        path: path.display().to_string(),
        file_type: file_type.to_string(),
        size: meta.len(),
        modified,
        symlink_target,
        permissions,
    })
}

#[allow(clippy::too_many_arguments)]
fn finding(
    id: &str,
    title: &str,
    description: &str,
    severity: Severity,
    evidence: String,
    remediation: &str,
    outcome: FindingOutcome,
) -> SystemFinding {
    SystemFinding {
        id: id.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        severity,
        evidence,
        remediation: remediation.to_string(),
        outcome,
    }
}

fn outcome_rank(outcome: FindingOutcome) -> u8 {
    match outcome {
        FindingOutcome::Issue => 0,
        FindingOutcome::NotEvaluated => 1,
        FindingOutcome::Passed => 2,
    }
}

fn io_error_category(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::NotFound => "missing",
        io::ErrorKind::PermissionDenied => "permission denied",
        _ => "other I/O error",
    }
}

#[cfg(any(unix, test))]
fn not_evaluated_finding(id: &str, subject: &str, err: &io::Error) -> SystemFinding {
    let category = io_error_category(err);
    finding(
        id,
        &format!("Check not evaluated: {subject}"),
        &format!("{subject} could not be inspected ({category}); no security conclusion was drawn."),
        Severity::Informational,
        format!("Target: {subject}; status: {category}; error: {err}"),
        "Verify that the target exists and is accessible to the current user, then re-run the audit.",
        FindingOutcome::NotEvaluated,
    )
}

/// File-specific permission policy for a sensitive Unix system file.
#[cfg(any(unix, test))]
struct SensitiveFilePolicy {
    id: &'static str,
    path: &'static str,
    forbid_group_write: bool,
    forbid_other_write: bool,
    forbid_other_read: bool,
    severity: Severity,
}

#[cfg(any(unix, test))]
const SENSITIVE_FILE_POLICIES: &[SensitiveFilePolicy] = &[
    SensitiveFilePolicy {
        id: "SYS-U-FILE-PASSWD",
        path: "/etc/passwd",
        forbid_group_write: true,
        forbid_other_write: true,
        forbid_other_read: false,
        severity: Severity::High,
    },
    SensitiveFilePolicy {
        id: "SYS-U-FILE-SHADOW",
        path: "/etc/shadow",
        forbid_group_write: true,
        forbid_other_write: true,
        forbid_other_read: true,
        severity: Severity::High,
    },
    SensitiveFilePolicy {
        id: "SYS-U-FILE-HOSTS",
        path: "/etc/hosts",
        forbid_group_write: true,
        forbid_other_write: true,
        forbid_other_read: false,
        severity: Severity::High,
    },
    SensitiveFilePolicy {
        id: "SYS-U-FILE-SSHD-CONFIG",
        path: "/etc/ssh/sshd_config",
        forbid_group_write: true,
        forbid_other_write: true,
        forbid_other_read: false,
        severity: Severity::High,
    },
    SensitiveFilePolicy {
        id: "SYS-U-FILE-SUDOERS",
        path: "/etc/sudoers",
        forbid_group_write: true,
        forbid_other_write: true,
        forbid_other_read: false,
        severity: Severity::High,
    },
];

#[cfg(any(unix, test))]
fn permission_violations(mode: u32, policy: &SensitiveFilePolicy) -> Vec<&'static str> {
    let mut violations = Vec::new();
    if policy.forbid_group_write && mode & 0o020 != 0 {
        violations.push("group-writable");
    }
    if policy.forbid_other_write && mode & 0o002 != 0 {
        violations.push("world-writable");
    }
    if policy.forbid_other_read && mode & 0o004 != 0 {
        violations.push("world-readable");
    }
    violations
}

#[cfg(any(unix, test))]
fn policy_description(policy: &SensitiveFilePolicy) -> String {
    let mut rules = Vec::new();
    if policy.forbid_group_write {
        rules.push("not group-writable");
    }
    if policy.forbid_other_write {
        rules.push("not world-writable");
    }
    if policy.forbid_other_read {
        rules.push("not world-readable");
    }
    rules.join(", ")
}

#[cfg(unix)]
fn sensitive_file_finding(policy: &SensitiveFilePolicy) -> SystemFinding {
    use std::os::unix::fs::PermissionsExt;

    match fs::metadata(policy.path) {
        Ok(meta) if meta.is_file() => {
            let mode = meta.permissions().mode() & 0o7777;
            let violations = permission_violations(mode, policy);
            if violations.is_empty() {
                finding(
                    policy.id,
                    &format!("{} permissions match policy", policy.path),
                    &format!(
                        "{} satisfies its file-specific policy ({}).",
                        policy.path,
                        policy_description(policy)
                    ),
                    Severity::Informational,
                    format!("{} mode {:04o}; violations: none", policy.path, mode),
                    "No action required; re-run the audit periodically.",
                    FindingOutcome::Passed,
                )
            } else {
                finding(
                    policy.id,
                    &format!("Unsafe permissions on {}", policy.path),
                    &format!(
                        "{} violates its file-specific policy: {}.",
                        policy.path,
                        violations.join(", ")
                    ),
                    policy.severity,
                    format!(
                        "{} mode {:04o}; violations: {}",
                        policy.path,
                        mode,
                        violations.join(", ")
                    ),
                    &format!(
                        "Remove the offending bits with `chmod` so {} satisfies: {}.",
                        policy.path,
                        policy_description(policy)
                    ),
                    FindingOutcome::Issue,
                )
            }
        }
        Ok(_) => finding(
            policy.id,
            &format!("Check not evaluated: {}", policy.path),
            &format!("{} exists but is not a regular file.", policy.path),
            Severity::Informational,
            format!("{}: not a regular file", policy.path),
            "Verify this path should be a regular file; symlinked or special-file layouts require manual review.",
            FindingOutcome::NotEvaluated,
        ),
        Err(err) => not_evaluated_finding(policy.id, policy.path, &err),
    }
}

/// Runs the built-in read-only baseline audit and returns structured findings.
pub fn audit_system() -> AuditReport {
    let mut findings = Vec::new();
    #[cfg(unix)]
    let (coverage, coverage_note) = (AuditCoverage::Full, None);
    #[cfg(not(unix))]
    let (coverage, coverage_note) = (
        AuditCoverage::Partial,
        Some(
            "Windows audit coverage is PARTIAL: native ACL/permission and OS hardening checks are not implemented. Informational observations are not proof of security."
                .to_string(),
        ),
    );

    #[cfg(unix)]
    audit_unix(&mut findings);
    #[cfg(not(unix))]
    audit_non_unix(&mut findings);
    findings.push(check_env_secret_names());

    findings.sort_by(|a, b| {
        outcome_rank(a.outcome)
            .cmp(&outcome_rank(b.outcome))
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.id.cmp(&b.id))
    });
    let issues_found = findings
        .iter()
        .filter(|f| f.outcome == FindingOutcome::Issue)
        .count();
    let not_evaluated = findings
        .iter()
        .filter(|f| f.outcome == FindingOutcome::NotEvaluated)
        .count();
    let checks_run = findings
        .iter()
        .filter(|f| matches!(f.outcome, FindingOutcome::Passed | FindingOutcome::Issue))
        .count();

    AuditReport {
        platform: Platform::detect(),
        generated_at: Utc::now().to_rfc3339(),
        coverage,
        coverage_note,
        checks_run,
        issues_found,
        not_evaluated,
        findings,
    }
}

const SSH_KEY_NAMES: &[&str] = &[
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "id_ecdsa_sk",
    "id_ed25519_sk",
];

/// A PATH entry is unsafe when it is empty or relative (including `.`).
#[cfg(any(unix, test))]
fn path_entry_is_relative(dir: &Path) -> bool {
    dir.as_os_str().is_empty() || !dir.is_absolute()
}

#[cfg(unix)]
fn audit_unix(out: &mut Vec<SystemFinding>) {
    for policy in SENSITIVE_FILE_POLICIES {
        out.push(sensitive_file_finding(policy));
    }
    audit_ssh_unix(out);
    audit_path_unix(out);
    audit_temp_dir_unix(out);
    audit_cwd_unix(out);
}

#[cfg(unix)]
fn audit_ssh_unix(out: &mut Vec<SystemFinding>) {
    use std::os::unix::fs::PermissionsExt;

    let Some(home) = std::env::var_os("HOME") else {
        out.push(finding(
            "SYS-U-SSH-DIR",
            "Check not evaluated: HOME environment variable is not set",
            "HOME is unset, so ~/.ssh could not be located. This is not a pass result and does not mean the directory is absent.",
            Severity::Informational,
            "HOME environment variable: unset".to_string(),
            "Run the audit from a login session with HOME set, or inspect ~/.ssh manually.",
            FindingOutcome::NotEvaluated,
        ));
        return;
    };
    let ssh_dir = Path::new(&home).join(".ssh");
    let is_link = fs::symlink_metadata(&ssh_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let dir_meta = match fs::metadata(&ssh_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            out.push(finding(
                "SYS-U-SSH-DIR",
                &format!("SSH directory not present: {}", ssh_dir.display()),
                "HOME is set, but the user's ~/.ssh directory does not exist; there is no SSH directory to inspect.",
                Severity::Informational,
                format!("{}: missing (HOME is set)", ssh_dir.display()),
                "No action required unless SSH keys are expected on this system.",
                FindingOutcome::NotEvaluated,
            ));
            return;
        }
        Err(err) => {
            out.push(not_evaluated_finding(
                "SYS-U-SSH-DIR",
                &ssh_dir.display().to_string(),
                &err,
            ));
            return;
        }
    };
    if !dir_meta.is_dir() {
        out.push(finding(
            "SYS-U-SSH-DIR",
            &format!("Check not evaluated: {} is not a directory", ssh_dir.display()),
            "The ~/.ssh path exists but is not a directory; its permissions were not evaluated as a directory.",
            Severity::Informational,
            format!("{}: not a directory", ssh_dir.display()),
            "Verify ~/.ssh; if it is a regular file, SSH clients may fail or behave unexpectedly.",
            FindingOutcome::NotEvaluated,
        ));
        return;
    }

    let link_note = if is_link {
        " (path is a symlink; target directory metadata was inspected)"
    } else {
        ""
    };
    let dir_mode = dir_meta.permissions().mode() & 0o777;
    if dir_mode & 0o077 != 0 {
        out.push(finding(
            "SYS-U-SSH-DIR",
            "SSH directory accessible by group or other users",
            "The ~/.ssh directory grants group or other permission bits.",
            Severity::High,
            format!("{} mode {:04o}{}", ssh_dir.display(), dir_mode, link_note),
            "Run `chmod 700 ~/.ssh`.",
            FindingOutcome::Issue,
        ));
    } else {
        out.push(finding(
            "SYS-U-SSH-DIR",
            "SSH directory permissions are restrictive",
            "The ~/.ssh directory does not grant group or other permission bits.",
            Severity::Informational,
            format!("{} mode {:04o}{}", ssh_dir.display(), dir_mode, link_note),
            "No action required; re-check after account changes.",
            FindingOutcome::Passed,
        ));
    }

    let mut keys_checked = 0usize;
    for name in SSH_KEY_NAMES {
        let id = format!("SYS-U-SSH-KEY-{}", name.to_ascii_uppercase());
        let key_path = ssh_dir.join(name);
        match fs::metadata(&key_path) {
            Ok(meta) if meta.is_file() => {
                keys_checked += 1;
                let is_link = fs::symlink_metadata(&key_path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                let note = if is_link {
                    " (symlink; target file metadata was inspected)"
                } else {
                    ""
                };
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    out.push(finding(
                        &id,
                        "SSH private key accessible by group or other users",
                        "A private key file grants group or other permission bits.",
                        Severity::High,
                        format!("{} mode {:04o}{}", key_path.display(), mode, note),
                        "Run `chmod 600` on the private key file.",
                        FindingOutcome::Issue,
                    ));
                } else {
                    out.push(finding(
                        &id,
                        "SSH private key permissions are restrictive",
                        "The private key file does not grant group or other permission bits.",
                        Severity::Informational,
                        format!("{} mode {:04o}{}", key_path.display(), mode, note),
                        "No action required; re-check after key rotation.",
                        FindingOutcome::Passed,
                    ));
                }
            }
            Ok(_) => {
                keys_checked += 1;
                out.push(finding(
                    &id,
                    &format!("Check not evaluated: {} is not a regular file", key_path.display()),
                    "A candidate key path exists but is not a regular file, so its permissions were not evaluated.",
                    Severity::Informational,
                    format!("{}: not a regular file", key_path.display()),
                    "Inspect the candidate key path manually.",
                    FindingOutcome::NotEvaluated,
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => out.push(not_evaluated_finding(
                &id,
                &key_path.display().to_string(),
                &err,
            )),
        }
    }
    if keys_checked == 0 {
        out.push(finding(
            "SYS-U-SSH-KEYS",
            "No common SSH private key files found",
            "None of the common private key names exist in ~/.ssh. Custom-named keys were not scanned.",
            Severity::Informational,
            format!("Checked names: {}", SSH_KEY_NAMES.join(", ")),
            "No action required; inspect custom-named keys manually if keys are expected.",
            FindingOutcome::Passed,
        ));
    }
}

#[cfg(unix)]
fn audit_path_unix(out: &mut Vec<SystemFinding>) {
    use std::os::unix::fs::PermissionsExt;

    let Some(path_var) = std::env::var_os("PATH") else {
        out.push(finding(
            "SYS-U-PATH",
            "Check not evaluated: PATH environment variable is not set",
            "PATH is unset, so PATH entries could not be inspected. This is not a pass result.",
            Severity::Informational,
            "PATH environment variable: unset".to_string(),
            "Run the audit from a shell session with PATH set.",
            FindingOutcome::NotEvaluated,
        ));
        return;
    };

    let mut world_writable = Vec::new();
    let mut relative = Vec::new();
    let mut unreadable = Vec::new();
    let mut inspected = 0usize;
    for dir in std::env::split_paths(&path_var) {
        let label = if dir.as_os_str().is_empty() {
            "<empty>".to_string()
        } else {
            dir.display().to_string()
        };
        if path_entry_is_relative(&dir) {
            relative.push(label.clone());
        }
        if dir.as_os_str().is_empty() {
            continue;
        }
        match fs::metadata(&dir) {
            Ok(meta) if meta.is_dir() => {
                inspected += 1;
                if meta.permissions().mode() & 0o002 != 0 {
                    world_writable.push(label);
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => unreadable.push(format!("{label} ({})", io_error_category(&err))),
        }
    }

    let mut problems = Vec::new();
    if !world_writable.is_empty() {
        problems.push(format!("world-writable: {}", world_writable.join(", ")));
    }
    if !relative.is_empty() {
        problems.push(format!(
            "relative or empty entries: {}",
            relative.join(", ")
        ));
    }
    if !unreadable.is_empty() {
        problems.push(format!("not inspected: {}", unreadable.join(", ")));
    }

    if !world_writable.is_empty() || !relative.is_empty() {
        out.push(finding(
            "SYS-U-PATH",
            "Unsafe PATH configuration detected",
            "PATH contains world-writable directories or relative/empty entries, which allow executable hijacking.",
            Severity::Medium,
            problems.join("; "),
            "Remove world-write permission from PATH directories and remove relative, empty, and `.` entries from PATH.",
            FindingOutcome::Issue,
        ));
    } else if !unreadable.is_empty() {
        out.push(finding(
            "SYS-U-PATH",
            "PATH check incomplete: some entries could not be inspected",
            "No unsafe entry was found among inspected PATH directories, but at least one entry could not be inspected. This is not a full pass result.",
            Severity::Informational,
            format!("Inspected {inspected} director(ies); {}", problems.join("; ")),
            "Verify access to the uninspected PATH entries and re-run the audit.",
            FindingOutcome::NotEvaluated,
        ));
    } else {
        out.push(finding(
            "SYS-U-PATH",
            "No unsafe PATH entries detected",
            "Inspected PATH directories are not world-writable and no relative or empty PATH entries were found.",
            Severity::Informational,
            format!("Inspected {inspected} PATH director(ies); no issues found"),
            "No action required.",
            FindingOutcome::Passed,
        ));
    }
}

#[cfg(unix)]
fn audit_temp_dir_unix(out: &mut Vec<SystemFinding>) {
    use std::os::unix::fs::PermissionsExt;

    let temp_dir = std::env::temp_dir();
    let is_link = fs::symlink_metadata(&temp_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    match fs::metadata(&temp_dir) {
        Ok(meta) if meta.is_dir() => {
            let mode = meta.permissions().mode() & 0o7777;
            let note = if is_link {
                " (path is a symlink; target directory metadata was inspected)"
            } else {
                ""
            };
            if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                out.push(finding(
                    "SYS-U-TMP",
                    "Temporary directory is world-writable without sticky bit",
                    "Any local user can delete or replace files owned by others in the temporary directory.",
                    Severity::High,
                    format!("{} mode {:04o}{}", temp_dir.display(), mode, note),
                    "Set the sticky bit: `chmod +t <temp_dir>` (typically 1777 for /tmp).",
                    FindingOutcome::Issue,
                ));
            } else {
                out.push(finding(
                    "SYS-U-TMP",
                    "Temporary directory permissions are acceptable",
                    "The temporary directory is either not world-writable or has the sticky bit set.",
                    Severity::Informational,
                    format!("{} mode {:04o}{}", temp_dir.display(), mode, note),
                    "No action required.",
                    FindingOutcome::Passed,
                ));
            }
        }
        Ok(_) => out.push(finding(
            "SYS-U-TMP",
            "Check not evaluated: temporary directory path is not a directory",
            "The temporary directory path exists but is not a directory.",
            Severity::Informational,
            format!("{}: not a directory", temp_dir.display()),
            "Verify the temporary directory configuration (TMPDIR).",
            FindingOutcome::NotEvaluated,
        )),
        Err(err) => out.push(not_evaluated_finding(
            "SYS-U-TMP",
            &temp_dir.display().to_string(),
            &err,
        )),
    }
}

#[cfg(unix)]
fn audit_cwd_unix(out: &mut Vec<SystemFinding>) {
    use std::os::unix::fs::PermissionsExt;

    let result = std::env::current_dir().and_then(|dir| fs::metadata(&dir).map(|meta| (dir, meta)));
    match result {
        Ok((dir, meta)) if meta.is_dir() => {
            let mode = meta.permissions().mode() & 0o7777;
            if mode & 0o002 != 0 {
                out.push(finding(
                    "SYS-U-CWD",
                    "Working directory is world-writable",
                    "Any local user can add or replace files in the current working directory.",
                    Severity::Medium,
                    format!("{} mode {:04o}", dir.display(), mode),
                    "Change to a directory not writable by other users, or remove world-write permission.",
                    FindingOutcome::Issue,
                ));
            } else {
                out.push(finding(
                    "SYS-U-CWD",
                    "Working directory is not world-writable",
                    "The current working directory does not grant write access to all users.",
                    Severity::Informational,
                    format!("{} mode {:04o}", dir.display(), mode),
                    "No action required.",
                    FindingOutcome::Passed,
                ));
            }
        }
        Ok((dir, _)) => out.push(finding(
            "SYS-U-CWD",
            "Check not evaluated: working directory path is not a directory",
            "The current working directory path exists but is not a directory.",
            Severity::Informational,
            format!("{}: not a directory", dir.display()),
            "Verify the working directory.",
            FindingOutcome::NotEvaluated,
        )),
        Err(err) => out.push(not_evaluated_finding(
            "SYS-U-CWD",
            "current working directory",
            &err,
        )),
    }
}

#[cfg(not(unix))]
fn audit_non_unix(out: &mut Vec<SystemFinding>) {
    // ponytail: std does not expose Windows ACLs; add a tested native ACL check
    // before marking Windows audit coverage as full.
    out.push(finding(
        "SYS-WIN-ACL-UNSUPPORTED",
        "Native Windows permission/ACL audit not implemented",
        "This build cannot inspect Windows NTFS ACLs or other Windows-specific hardening settings with the standard library. No permission or ACL security conclusion is drawn.",
        Severity::Informational,
        "Windows ACL, service, update, and policy checks are unavailable in this build"
            .to_string(),
        "Use `icacls` or PowerShell `Get-Acl` for manual ACL review; do not treat this audit as a clean security result.",
        FindingOutcome::NotEvaluated,
    ));

    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from);
    let Some(home) = home else {
        out.push(finding(
            "SYS-WIN-SSH-KEYS",
            "Check not evaluated: user profile directory could not be determined",
            "Neither USERPROFILE nor HOME is set, so the user .ssh directory could not be located.",
            Severity::Informational,
            "USERPROFILE and HOME environment variables: unset".to_string(),
            "Run from a normal user session; inspect the .ssh directory manually.",
            FindingOutcome::NotEvaluated,
        ));
        return;
    };

    let ssh_dir = home.join(".ssh");
    let mut found = Vec::new();
    let mut errors = Vec::new();
    for name in SSH_KEY_NAMES {
        let key_path = ssh_dir.join(name);
        // Follow links on Windows: ACL protection applies to the target file.
        match fs::metadata(&key_path) {
            Ok(meta) if meta.is_file() => found.push(key_path.display().to_string()),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!(
                "{} ({})",
                key_path.display(),
                io_error_category(&err)
            )),
        }
    }
    if !errors.is_empty() {
        out.push(finding(
            "SYS-WIN-SSH-KEYS",
            "SSH key presence check incomplete",
            "Some candidate key paths could not be inspected; no security conclusion was drawn for them.",
            Severity::Informational,
            format!("Inspection errors: {}", errors.join("; ")),
            "Review ~/.ssh manually with an account that can access it.",
            FindingOutcome::NotEvaluated,
        ));
    } else if found.is_empty() {
        out.push(finding(
            "SYS-WIN-SSH-KEYS",
            "No common SSH private key files found",
            "Looked for common private key file names without reading contents. This is a presence observation, not an ACL or security verification.",
            Severity::Informational,
            format!(
                "Checked names under {}: {}",
                ssh_dir.display(),
                SSH_KEY_NAMES.join(", ")
            ),
            "No action required for this presence check; ACL protection of SSH files was not evaluated.",
            FindingOutcome::Passed,
        ));
    } else {
        out.push(finding(
            "SYS-WIN-SSH-KEYS",
            "SSH private key files present; ACL permissions not evaluated",
            "Private key files exist in the user .ssh directory, but this build does not inspect Windows ACLs, so access restrictions were not verified.",
            Severity::Informational,
            format!("Key files present (metadata only): {}", found.join(", ")),
            "Confirm that only your account can read these keys (for example with `Get-Acl` or `icacls`) and protect keys with a passphrase.",
            FindingOutcome::NotEvaluated,
        ));
    }
}

/// Token-boundary heuristic: matches credential-like name segments, not
/// arbitrary substrings (for example `TOKENIZERS_PARALLELISM` does not match).
fn is_secret_like_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    const SINGLE_TOKEN_MARKERS: &[&str] = &[
        "SECRET",
        "SECRETS",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "CREDENTIAL",
        "CREDENTIALS",
    ];
    if tokens
        .iter()
        .any(|token| SINGLE_TOKEN_MARKERS.contains(token))
    {
        return true;
    }
    const KEY_PAIRS: &[(&str, &str)] = &[
        ("API", "KEY"),
        ("ACCESS", "KEY"),
        ("PRIVATE", "KEY"),
        ("SECRET", "KEY"),
        ("AUTH", "KEY"),
        ("ENCRYPTION", "KEY"),
        ("SIGNING", "KEY"),
    ];
    tokens.windows(2).any(|pair| {
        KEY_PAIRS
            .iter()
            .any(|(first, second)| pair[0] == *first && pair[1] == *second)
    })
}

fn check_env_secret_names() -> SystemFinding {
    let total = std::env::vars_os().count();
    let mut names: Vec<String> = std::env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter(|key| is_secret_like_env_name(key))
        .collect();
    names.sort();
    names.dedup();

    if names.is_empty() {
        finding(
            "SYS-ENV-SECRET-NAMES",
            "No secret-like environment variable names detected",
            "Scanned environment variable names only; no credential-like names were present. Values were never displayed.",
            Severity::Informational,
            format!("Scanned {total} environment variable names"),
            "No action required. Never commit secrets or expose them in shared shells.",
            FindingOutcome::Passed,
        )
    } else {
        finding(
            "SYS-ENV-SECRET-NAMES",
            "Secret-like environment variable names present in process environment",
            "Environment variable names suggest credentials are present in this process environment and may be inherited by child processes. Values are not displayed. Evidence in shared reports may reveal that these variable names exist.",
            Severity::Low,
            format!("Variable names only: {}", names.join(", ")),
            "Confirm these variables are intended for this session, avoid exporting long-lived secrets globally, and prefer scoped credential stores.",
            FindingOutcome::Issue,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    struct TempPath(std::path::PathBuf);

    impl TempPath {
        fn new(name: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("silber-core-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir.join(name))
        }
    }

    impl Drop for TempPath {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }

    struct InterruptingReader {
        steps: Vec<std::result::Result<&'static [u8], io::ErrorKind>>,
        index: usize,
    }

    impl Read for InterruptingReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.index >= self.steps.len() {
                return Ok(0);
            }
            let step = self.steps[self.index];
            self.index += 1;
            match step {
                Ok(data) => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(n)
                }
                Err(kind) => Err(io::Error::new(kind, "simulated interruption")),
            }
        }
    }

    #[test]
    fn sha256_matches_known_vectors() {
        let empty = TempPath::new("empty.txt");
        fs::write(&empty.0, b"").unwrap();
        let hash = hash_file(&empty.0).unwrap();
        assert_eq!(hash.size, 0);
        assert!(!hash.modified_during_hash);
        assert_eq!(
            hash.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let abc = TempPath::new("abc.txt");
        fs::write(&abc.0, b"abc").unwrap();
        let hash = hash_file(&abc.0).unwrap();
        assert_eq!(hash.size, 3);
        assert!(!hash.modified_during_hash);
        assert_eq!(hash.sha256, ABC_SHA256);
    }

    #[test]
    fn hash_stream_retries_interrupted_reads() {
        let mut reader = InterruptingReader {
            steps: vec![
                Err(io::ErrorKind::Interrupted),
                Ok(b"a".as_slice()),
                Err(io::ErrorKind::Interrupted),
                Ok(b"bc".as_slice()),
                Err(io::ErrorKind::Interrupted),
            ],
            index: 0,
        };
        let (digest, total) = sha256_stream(&mut reader).unwrap();
        assert_eq!(digest, ABC_SHA256);
        assert_eq!(total, 3);
    }

    #[test]
    fn hash_handles_boundary_and_large_files() {
        for size in [0usize, 1, 64, 65_535, 65_536, 65_537, 131_072, 131_073] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let file = TempPath::new(&format!("boundary-{size}.bin"));
            fs::write(&file.0, &data).unwrap();
            let hash = hash_file(&file.0).unwrap();
            let expected = hex::encode(Sha256::digest(&data));
            assert_eq!(hash.sha256, expected, "digest mismatch at size {size}");
            assert_eq!(hash.size, size as u64, "size mismatch at size {size}");
            assert!(
                !hash.modified_during_hash,
                "unexpected change at size {size}"
            );
        }

        let large = TempPath::new("large.bin");
        fs::write(&large.0, vec![b'a'; 1_000_000]).unwrap();
        let hash = hash_file(&large.0).unwrap();
        assert_eq!(
            hash.sha256,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(hash.size, 1_000_000);
        assert!(!hash.modified_during_hash);
    }

    #[test]
    fn file_snapshot_change_detection() {
        let t0 = SystemTime::UNIX_EPOCH;
        let t1 = t0 + Duration::from_secs(1);
        let stable = FileSnapshot {
            len: 10,
            modified: Some(t0),
        };
        assert!(!changed_during_hash(&stable, &stable, 10));
        assert!(changed_during_hash(
            &stable,
            &FileSnapshot {
                len: 11,
                modified: Some(t0)
            },
            10
        ));
        assert!(changed_during_hash(&stable, &stable, 9));
        assert!(changed_during_hash(
            &stable,
            &FileSnapshot {
                len: 10,
                modified: Some(t1)
            },
            10
        ));
        assert!(changed_during_hash(
            &stable,
            &FileSnapshot {
                len: 10,
                modified: None
            },
            10
        ));
    }

    #[test]
    fn hash_rejects_invalid_paths() {
        let file = TempPath::new("plain.txt");
        fs::write(&file.0, b"data").unwrap();

        let empty = hash_file(Path::new("")).unwrap_err();
        assert!(matches!(empty, SilberError::Validation(_)));

        let dir = file.0.parent().unwrap();
        let dir_err = hash_file(dir).unwrap_err();
        assert!(matches!(dir_err, SilberError::Validation(_)));

        let missing = file.0.with_file_name("does-not-exist.txt");
        let missing_err = hash_file(&missing).unwrap_err();
        assert!(matches!(
            missing_err,
            SilberError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn integrity_comparison_detects_match_and_mismatch() {
        let file = TempPath::new("integrity.txt");
        fs::write(&file.0, b"abc").unwrap();
        let expected = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";

        let ok = verify_file_hash(&file.0, expected).unwrap();
        assert!(ok.matches);
        assert!(!ok.modified_during_hash);
        assert_eq!(ok.expected_sha256, expected.to_ascii_lowercase());
        assert_eq!(ok.actual_sha256, ok.expected_sha256);

        fs::write(&file.0, b"tampered").unwrap();
        let changed = verify_file_hash(&file.0, expected).unwrap();
        assert!(!changed.matches);
        assert_ne!(changed.actual_sha256, changed.expected_sha256);

        let short = verify_file_hash(&file.0, "abc").unwrap_err();
        assert!(matches!(short, SilberError::Validation(_)));
        let non_hex = verify_file_hash(&file.0, &"z".repeat(64)).unwrap_err();
        assert!(matches!(non_hex, SilberError::Validation(_)));
    }

    #[test]
    fn inspect_reports_metadata_and_readonly_flag() {
        let file = TempPath::new("meta.txt");
        fs::write(&file.0, b"hello").unwrap();

        let info = inspect_file(&file.0).unwrap();
        assert_eq!(info.file_type, "file");
        assert_eq!(info.size, 5);
        assert!(info.modified.is_some());
        assert_eq!(info.symlink_target, None);
        assert!(!info.permissions.readonly);

        let mut perms = fs::metadata(&file.0).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&file.0, perms).unwrap();
        let readonly = inspect_file(&file.0).unwrap();
        assert!(readonly.permissions.readonly);

        let mut perms = fs::metadata(&file.0).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(&file.0, perms).unwrap();
    }

    #[test]
    fn inspect_rejects_missing_and_empty_paths() {
        let empty = inspect_file(Path::new("")).unwrap_err();
        assert!(matches!(empty, SilberError::Validation(_)));

        let dir = TempPath::new("x");
        let missing = dir.0.with_file_name("missing.txt");
        let err = inspect_file(&missing).unwrap_err();
        assert!(matches!(
            err,
            SilberError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_permissions_are_reported_in_octal() {
        use std::os::unix::fs::PermissionsExt;

        let file = TempPath::new("perms.txt");
        fs::write(&file.0, b"x").unwrap();
        fs::set_permissions(&file.0, fs::Permissions::from_mode(0o640)).unwrap();
        let info = inspect_file(&file.0).unwrap();
        assert_eq!(info.permissions.unix_mode, Some(0o640));
        assert_eq!(info.permissions.world_writable, Some(false));
        assert!(!info.permissions.readonly);

        fs::set_permissions(&file.0, fs::Permissions::from_mode(0o666)).unwrap();
        let world = inspect_file(&file.0).unwrap();
        assert_eq!(world.permissions.world_writable, Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn unix_inaccessible_file_returns_permission_error() {
        use std::os::unix::fs::PermissionsExt;

        let file = TempPath::new("secret.txt");
        fs::write(&file.0, b"secret").unwrap();
        fs::set_permissions(&file.0, fs::Permissions::from_mode(0o000)).unwrap();

        let result = hash_file(&file.0);
        fs::set_permissions(&file.0, fs::Permissions::from_mode(0o600)).unwrap();

        match result {
            Ok(_) => {
                // Running as root bypasses permission bits; nothing to assert.
            }
            Err(err) => assert!(
                matches!(err, SilberError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
                "expected PermissionDenied, got: {err}"
            ),
        }
    }

    #[cfg(unix)]
    #[test]
    fn inspect_reports_symlink_unambiguously_and_hash_follows_link() {
        use std::os::unix::fs::symlink;

        let target = TempPath::new("target.txt");
        fs::write(&target.0, b"abc").unwrap();
        let link_path = target.0.with_file_name("link.txt");
        symlink(&target.0, &link_path).unwrap();

        let link = inspect_file(&link_path).unwrap();
        assert_eq!(link.file_type, "symlink");
        assert_eq!(
            link.symlink_target.as_deref(),
            Some(target.0.to_string_lossy().as_ref())
        );
        assert_eq!(link.permissions.unix_mode, None);
        assert_eq!(link.permissions.world_writable, None);

        let target_info = inspect_file(&target.0).unwrap();
        assert_eq!(target_info.file_type, "file");
        assert_eq!(target_info.symlink_target, None);
        assert!(target_info.permissions.unix_mode.is_some());

        let hash = hash_file(&link_path).unwrap();
        assert_eq!(hash.sha256, ABC_SHA256);
        assert_eq!(hash.size, 3);
    }

    #[test]
    fn secret_like_env_names_use_token_boundaries() {
        for name in [
            "GITHUB_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "MY_API_KEY",
            "DB_PASSWORD",
            "SSH_PRIVATE_KEY",
            "SECRET",
            "APP_CREDENTIALS",
            "SIGNING_KEY_ID",
            "SECRET_KEY_BASE",
        ] {
            assert!(is_secret_like_env_name(name), "{name} should match");
        }
        for name in [
            "TOKENIZERS_PARALLELISM",
            "TOKEN_COUNT",
            "PATH",
            "HOME",
            "KEYBOARD_LAYOUT",
            "MONKEY",
            "PWD",
            "AUTHOR",
        ] {
            if name == "TOKEN_COUNT" {
                // A standalone TOKEN segment is intentionally matched.
                assert!(is_secret_like_env_name(name));
            } else {
                assert!(!is_secret_like_env_name(name), "{name} should not match");
            }
        }
    }

    #[test]
    fn io_errors_are_classified_as_not_evaluated() {
        for (kind, expected) in [
            (io::ErrorKind::NotFound, "missing"),
            (io::ErrorKind::PermissionDenied, "permission denied"),
            (io::ErrorKind::Other, "other I/O error"),
        ] {
            let err = io::Error::new(kind, "simulated");
            assert_eq!(io_error_category(&err), expected);
            let f = not_evaluated_finding("SYS-TEST", "/tmp/target", &err);
            assert_eq!(f.id, "SYS-TEST");
            assert_eq!(f.outcome, FindingOutcome::NotEvaluated);
            assert_eq!(f.severity, Severity::Informational);
            assert!(f.title.contains("not evaluated"), "title: {}", f.title);
            assert!(f.evidence.contains(expected), "evidence: {}", f.evidence);
            assert!(!f.description.is_empty());
            assert!(!f.remediation.is_empty());
        }
    }

    #[test]
    fn sensitive_file_policies_are_file_specific() {
        let policy = |id: &str| {
            SENSITIVE_FILE_POLICIES
                .iter()
                .find(|p| p.id == id)
                .expect("policy should exist")
        };

        let passwd = policy("SYS-U-FILE-PASSWD");
        assert!(permission_violations(0o644, passwd).is_empty());
        assert_eq!(
            permission_violations(0o666, passwd),
            vec!["group-writable", "world-writable"]
        );

        let shadow = policy("SYS-U-FILE-SHADOW");
        assert_eq!(shadow.path, "/etc/shadow");
        assert_eq!(shadow.severity, Severity::High);
        assert!(policy_description(shadow).contains("not world-readable"));
        assert!(permission_violations(0o640, shadow).is_empty());
        assert_eq!(permission_violations(0o644, shadow), vec!["world-readable"]);
        assert!(permission_violations(0o777, shadow).contains(&"world-readable"));

        let sudoers = policy("SYS-U-FILE-SUDOERS");
        assert!(permission_violations(0o440, sudoers).is_empty());
        assert_eq!(
            permission_violations(0o660, sudoers),
            vec!["group-writable"]
        );

        let sshd = policy("SYS-U-FILE-SSHD-CONFIG");
        assert!(permission_violations(0o600, sshd).is_empty());
        assert_eq!(permission_violations(0o620, sshd), vec!["group-writable"]);

        let hosts = policy("SYS-U-FILE-HOSTS");
        assert!(permission_violations(0o644, hosts).is_empty());
        assert_eq!(permission_violations(0o646, hosts), vec!["world-writable"]);

        let ids: BTreeSet<&str> = SENSITIVE_FILE_POLICIES.iter().map(|p| p.id).collect();
        assert_eq!(ids.len(), SENSITIVE_FILE_POLICIES.len());
    }

    #[cfg(unix)]
    #[test]
    fn unix_sensitive_file_missing_target_is_not_evaluated() {
        let missing = TempPath::new("missing-sensitive");
        let path: &'static str = Box::leak(missing.0.display().to_string().into_boxed_str());
        let policy = SensitiveFilePolicy {
            id: "SYS-TEST-MISSING",
            path,
            forbid_group_write: true,
            forbid_other_write: true,
            forbid_other_read: false,
            severity: Severity::High,
        };
        let f = sensitive_file_finding(&policy);
        assert_eq!(f.id, "SYS-TEST-MISSING");
        assert_eq!(f.outcome, FindingOutcome::NotEvaluated);
        assert_eq!(f.severity, Severity::Informational);
        assert!(f.evidence.contains("missing"), "evidence: {}", f.evidence);
    }

    #[cfg(unix)]
    #[test]
    fn unix_sensitive_file_permission_denied_is_not_evaluated() {
        use std::os::unix::fs::PermissionsExt;

        let file = TempPath::new("secret-sensitive");
        fs::write(&file.0, b"x").unwrap();
        let dir = file.0.parent().unwrap().to_path_buf();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        let path: &'static str = Box::leak(file.0.display().to_string().into_boxed_str());
        let policy = SensitiveFilePolicy {
            id: "SYS-TEST-DENIED",
            path,
            forbid_group_write: true,
            forbid_other_write: true,
            forbid_other_read: false,
            severity: Severity::High,
        };
        let f = sensitive_file_finding(&policy);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        if f.outcome != FindingOutcome::NotEvaluated {
            // Running as root bypasses directory traversal restrictions.
            return;
        }
        assert!(
            f.evidence.contains("permission denied"),
            "evidence: {}",
            f.evidence
        );
    }

    #[test]
    fn path_entry_is_relative_flags_relative_and_empty_entries() {
        assert!(path_entry_is_relative(Path::new("")));
        assert!(path_entry_is_relative(Path::new(".")));
        assert!(path_entry_is_relative(Path::new("bin")));
        assert!(path_entry_is_relative(Path::new("relative/dir")));
        assert!(!path_entry_is_relative(&std::env::temp_dir()));
    }

    #[test]
    fn audit_produces_consistent_metrics_and_stable_ids() {
        let report = audit_system();
        assert!(!report.findings.is_empty());
        assert!(report.generated_at.ends_with('Z') || report.generated_at.contains('+'));

        let passed_or_issue = report
            .findings
            .iter()
            .filter(|f| matches!(f.outcome, FindingOutcome::Passed | FindingOutcome::Issue))
            .count();
        let issues = report
            .findings
            .iter()
            .filter(|f| f.outcome == FindingOutcome::Issue)
            .count();
        let not_evaluated = report
            .findings
            .iter()
            .filter(|f| f.outcome == FindingOutcome::NotEvaluated)
            .count();
        assert_eq!(report.checks_run, passed_or_issue);
        assert_eq!(report.issues_found, issues);
        assert_eq!(report.not_evaluated, not_evaluated);
        assert_eq!(
            report.findings.len(),
            report.checks_run + report.not_evaluated
        );

        let mut ids = BTreeSet::new();
        for f in &report.findings {
            assert!(f.id.starts_with("SYS-"), "id: {}", f.id);
            assert!(ids.insert(f.id.clone()), "duplicate finding id {}", f.id);
            assert!(!f.title.is_empty());
            assert!(!f.description.is_empty());
            assert!(!f.evidence.is_empty());
            assert!(!f.remediation.is_empty());
            assert!(matches!(
                f.severity,
                Severity::Informational
                    | Severity::Low
                    | Severity::Medium
                    | Severity::High
                    | Severity::Critical
            ));
            if f.outcome == FindingOutcome::NotEvaluated {
                assert_eq!(f.severity, Severity::Informational);
            }
        }

        let ranks: Vec<u8> = report
            .findings
            .iter()
            .map(|f| outcome_rank(f.outcome))
            .collect();
        assert!(ranks.windows(2).all(|pair| pair[0] <= pair[1]));
        for pair in report.findings.windows(2) {
            if pair[0].outcome == pair[1].outcome {
                assert!(pair[0].severity >= pair[1].severity);
                if pair[0].severity == pair[1].severity {
                    assert!(pair[0].id <= pair[1].id);
                }
            }
        }

        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "SYS-ENV-SECRET-NAMES"));

        #[cfg(windows)]
        {
            assert_eq!(report.coverage, AuditCoverage::Partial);
            assert!(report
                .coverage_note
                .as_deref()
                .is_some_and(|note| note.contains("PARTIAL")));
            assert!(report.findings.iter().any(|f| {
                f.id == "SYS-WIN-ACL-UNSUPPORTED" && f.outcome == FindingOutcome::NotEvaluated
            }));
            assert!(report.not_evaluated >= 1);
        }
        #[cfg(unix)]
        {
            assert_eq!(report.coverage, AuditCoverage::Full);
            assert!(report.coverage_note.is_none());
            assert!(report.findings.iter().any(|f| f.id == "SYS-U-PATH"));
            assert!(report
                .findings
                .iter()
                .any(|f| f.id.starts_with("SYS-U-FILE-")));
        }
    }

    #[test]
    fn module_is_ready_and_dispatches_commands() {
        let module = SystemSecurityModule;
        let descriptor = module.descriptor();
        assert_eq!(descriptor.id, ModuleId::SystemSecurity);
        assert_eq!(descriptor.status, ModuleStatus::Ready);

        let info = module.execute("info").unwrap();
        assert!(info.contains("arch"));
        assert!(info.contains("hostname"));

        let audit = module.execute("audit").unwrap();
        assert!(audit.contains("SYS-"));

        let file = TempPath::new("dispatch.txt");
        fs::write(&file.0, b"abc").unwrap();
        let hash = module
            .execute(&format!("hash {}", file.0.display()))
            .unwrap();
        assert!(hash.contains(ABC_SHA256));
        assert!(hash.contains("\"modified_during_hash\": false"));
        let inspect = module
            .execute(&format!("inspect {}", file.0.display()))
            .unwrap();
        assert!(inspect.contains("permissions"));

        let spaced = TempPath::new("name with spaces.txt");
        fs::write(&spaced.0, b"abc").unwrap();
        let spaced_hash = module
            .execute(&format!("hash {}", spaced.0.display()))
            .unwrap();
        assert!(spaced_hash.contains(ABC_SHA256));
        let spaced_inspect = module
            .execute(&format!("inspect {}", spaced.0.display()))
            .unwrap();
        assert!(spaced_inspect.contains("name with spaces.txt"));

        let empty_hash = module.execute("hash ").unwrap_err();
        assert!(matches!(empty_hash, SilberError::Validation(_)));

        let unsupported = module.execute("bogus").unwrap_err();
        assert!(matches!(unsupported, SilberError::Validation(_)));
    }
}
