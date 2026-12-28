//! SILBER Security Toolkit CLI entrypoint.

use clap::{Parser, Subcommand, ValueEnum};
use silber_common::{AppConfig, SilberError, SystemInfo, BANNER, VERSION};
use silber_core::info_gathering::{
    gather_async, DnsLookupStatus, DnsRecordType, DEFAULT_RECORD_TYPES,
};
use silber_core::learning_lab::{self, QuizResult};
use silber_core::network::{check_network, parse_ports, NetworkFindingOutcome, DEFAULT_PORTS};
use silber_core::reporting::{
    assessment_status, information_gathering_report, network_assessment_report,
    system_audit_report, web_assessment_report,
};
use silber_core::system::{
    audit_system, hash_file, inspect_file, system_details, verify_file_hash, AuditCoverage,
};
use silber_core::vulnerability_assessment::{assess, AssessmentProfile, VaExecutionStatus};
use silber_core::web::{scan_url_with, WebFindingOutcome, WebScanOptions};
use silber_core::ModuleRegistry;
use silber_report::{AssessmentReport, ReportFormat};
use silber_storage::{HistoryQuery, Storage};
use std::io::Read;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliMode {
    Beginner,
    Intermediate,
    Advanced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliReportFormat {
    Json,
    Markdown,
    Html,
    Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliAssessmentProfile {
    Web,
    System,
    Network,
}

impl From<CliAssessmentProfile> for AssessmentProfile {
    fn from(value: CliAssessmentProfile) -> Self {
        match value {
            CliAssessmentProfile::Web => Self::Web,
            CliAssessmentProfile::System => Self::System,
            CliAssessmentProfile::Network => Self::Network,
        }
    }
}

impl From<CliMode> for silber_tui::ExperienceMode {
    fn from(value: CliMode) -> Self {
        match value {
            CliMode::Beginner => Self::Beginner,
            CliMode::Intermediate => Self::Intermediate,
            CliMode::Advanced => Self::Advanced,
        }
    }
}

impl From<CliReportFormat> for ReportFormat {
    fn from(value: CliReportFormat) -> Self {
        match value {
            CliReportFormat::Json => Self::Json,
            CliReportFormat::Markdown => Self::Markdown,
            CliReportFormat::Html => Self::Html,
            CliReportFormat::Csv => Self::Csv,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "silber",
    version = VERSION,
    about = "SILBER Security Toolkit — Open Source Cybersecurity Environment"
)]
struct Cli {
    /// Output detail level: beginner, intermediate, or advanced
    #[arg(long, global = true, value_enum, default_value_t = CliMode::Intermediate)]
    mode: CliMode,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Display platform, architecture, and registered module status
    Status,
    /// Read-only system information, hashing, inspection, and audit
    System {
        #[command(subcommand)]
        command: SystemCommands,
    },
    /// Read-only HTTP(S) web security inspection
    Web {
        #[command(subcommand)]
        command: WebCommands,
    },
    /// Bounded DNS resolution and authorized TCP port diagnostics
    Network {
        #[command(subcommand)]
        command: NetworkCommands,
    },
    /// Gather bounded DNS records and IP classification for an explicit target
    Gather {
        /// Explicit domain name or IPv4/IPv6 address
        target: String,
        /// Comma-separated DNS record types (A,AAAA,MX,NS,TXT,CNAME)
        #[arg(long, default_value = "A,AAAA,MX,NS,TXT,CNAME")]
        records: String,
        /// Output the persisted structured assessment as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a bounded, evidence-based Web, local System, or Network assessment
    Assess {
        /// Explicit host, IP, or HTTP(S) URL (required for web/network profiles)
        target: Option<String>,
        /// Assessment profile (web, system, or network)
        #[arg(long, value_enum, default_value_t = CliAssessmentProfile::Web)]
        profile: CliAssessmentProfile,
        /// Confirm a non-default port explicitly present in a web target URL
        #[arg(long)]
        port: Option<u16>,
        /// Output the persisted structured assessment as JSON
        #[arg(long)]
        json: bool,
    },
    /// Browse offline defensive lessons, take quizzes, and view learning progress
    Learn {
        #[command(subcommand)]
        command: LearnCommands,
    },
    /// Launch the interactive terminal UI
    Tui,
    /// List saved assessment history or display one assessment by ID
    History {
        /// Assessment ID to display; omit to list history
        id: Option<String>,
        /// Filter the list by module identifier
        #[arg(long)]
        module: Option<String>,
        /// Filter the list by assessment status
        #[arg(long)]
        status: Option<String>,
        /// Maximum records to display (1-100)
        #[arg(long, default_value_t = 20)]
        limit: i64,
        /// Number of matching records to skip
        #[arg(long, default_value_t = 0)]
        offset: i64,
        /// Format used for a retrieved report
        #[arg(long, value_enum, default_value_t = CliReportFormat::Markdown)]
        format: CliReportFormat,
    },
    /// Start the optional localhost-only API server
    Serve {
        /// Loopback bind address (default: 127.0.0.1:8787)
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: SocketAddr,
    },
}

#[derive(Debug, Subcommand)]
enum LearnCommands {
    /// List the built-in offline lessons
    List,
    /// Display a lesson and its quiz questions without revealing answers
    Show {
        /// Stable lesson ID (see `silber learn list`)
        lesson_id: String,
    },
    /// Take a lesson quiz and save its progress
    Practice {
        /// Stable lesson ID (see `silber learn list`)
        lesson_id: String,
    },
    /// Display saved lesson completion and score summaries
    Progress,
}

const MAX_LEARNING_ANSWER_LINE_BYTES: usize = 64;

#[derive(Debug, Subcommand)]
enum SystemCommands {
    /// Show OS, architecture, platform, and hostname details
    Info,
    /// Compute a file's SHA-256 digest and optionally compare with a baseline
    Hash {
        /// Explicit file path to hash
        file: PathBuf,
        /// Expected SHA-256 hex digest for integrity comparison
        #[arg(long)]
        expected: Option<String>,
    },
    /// Run the built-in read-only baseline security audit
    Audit,
    /// Inspect file metadata and permissions without reading contents
    Inspect {
        /// Explicit file path to inspect
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum WebCommands {
    /// Inspect an explicit http:// or https:// URL (read-only GET, bounded)
    Scan {
        /// Explicit target URL (http:// or https://)
        url: String,
        /// Explicit non-default port to allow for authorized local/lab targets
        #[arg(long)]
        port: Option<u16>,
        /// Output structured JSON instead of human-readable text
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum NetworkCommands {
    /// Check DNS resolution and bounded TCP reachability for an explicit host
    Check {
        /// Explicit target hostname or IP address
        host: String,
        /// Comma-separated TCP ports (max 16, default: 22,80,443)
        #[arg(long)]
        ports: Option<String>,
        /// Output structured JSON instead of human-readable text
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> silber_common::Result<()> {
    match cli.command {
        None => silber_tui::run_tui_with_mode(cli.mode.into()),
        Some(Commands::Status) => {
            print_banner_and_info();
            let registry = ModuleRegistry::with_defaults();
            println!("\nRegistered Modules:");
            for m in registry.list() {
                println!("  - {} ({:?})", m.name, m.status);
            }
            Ok(())
        }
        Some(Commands::System { command }) => run_system(command).await,
        Some(Commands::Web { command }) => run_web(command, cli.mode).await,
        Some(Commands::Network { command }) => run_network(command, cli.mode).await,
        Some(Commands::Gather {
            target,
            records,
            json,
        }) => run_gather(&target, &records, json).await,
        Some(Commands::Assess {
            target,
            profile,
            port,
            json,
        }) => run_assess(target.as_deref(), profile.into(), port, json, cli.mode).await,
        Some(Commands::Learn { command }) => run_learn(command).await,
        Some(Commands::Tui) => silber_tui::run_tui_with_mode(cli.mode.into()),
        Some(Commands::History {
            id,
            module,
            status,
            limit,
            offset,
            format,
        }) => run_history(id, module, status, limit, offset, format).await,
        Some(Commands::Serve { bind }) => {
            if !bind.ip().is_loopback() {
                return Err(silber_common::SilberError::Config(
                    "refusing non-loopback bind by default; use 127.0.0.1".to_string(),
                ));
            }
            let _cfg = AppConfig::default();
            println!("Starting SILBER API server on http://{bind}");
            silber_api::serve(bind).await
        }
    }
}

async fn run_learn(command: LearnCommands) -> silber_common::Result<()> {
    let needs_storage = matches!(
        &command,
        LearnCommands::Practice { .. } | LearnCommands::Progress
    );
    let storage = if needs_storage {
        Some(Storage::connect_configured().await?)
    } else {
        None
    };
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    run_learn_with_io(command, storage.as_ref(), &mut input, &mut output).await
}

async fn run_learn_with_io<R: BufRead, W: Write>(
    command: LearnCommands,
    storage: Option<&Storage>,
    input: &mut R,
    output: &mut W,
) -> silber_common::Result<()> {
    learning_lab::validate_catalog()?;
    match command {
        LearnCommands::List => {
            writeln!(output, "Offline Learning Lab lessons:")?;
            for lesson in learning_lab::catalog() {
                writeln!(
                    output,
                    "{} | {} | {}",
                    lesson.id(),
                    lesson.level().as_str(),
                    lesson.title()
                )?;
            }
        }
        LearnCommands::Show { lesson_id } => {
            let lesson = learning_lab::lesson_by_id_str(&lesson_id)?;
            write_lesson(output, lesson, true)?;
        }
        LearnCommands::Practice { lesson_id } => {
            let storage = storage.ok_or_else(|| {
                SilberError::Config("Learning Lab progress storage is not available".to_string())
            })?;
            let lesson = learning_lab::lesson_by_id_str(&lesson_id)?;
            write_lesson(output, lesson, false)?;
            writeln!(output, "\nQuiz (choose the numbered option):")?;
            let mut answers = Vec::with_capacity(lesson.questions().len());
            for (index, question) in lesson.questions().iter().enumerate() {
                answers.push(read_quiz_answer(
                    input,
                    output,
                    index + 1,
                    question.prompt(),
                    question.choices(),
                )?);
            }
            let result = learning_lab::grade_quiz(lesson.id(), &answers)?;
            write_quiz_result(output, &result)?;
            let progress = storage
                .record_learning_attempt(lesson.id().as_str(), result.score_percent)
                .await?;
            writeln!(
                output,
                "Progress saved: {} | attempts: {} | best score: {}% | completed: {}",
                lesson.id(),
                progress.attempt_count,
                progress.best_score,
                progress.completed_at.is_some()
            )?;
        }
        LearnCommands::Progress => {
            let storage = storage.ok_or_else(|| {
                SilberError::Config("Learning Lab progress storage is not available".to_string())
            })?;
            let progress = storage.list_learning_progress().await?;
            if progress.is_empty() {
                writeln!(
                    output,
                    "No learning progress saved yet. Use `silber learn practice <lesson-id>` to begin."
                )?;
            } else {
                writeln!(output, "Learning progress:")?;
                for record in progress {
                    writeln!(
                        output,
                        "{} | {} | attempts: {} | best: {}% | last: {} | completed: {}",
                        record.lesson_id,
                        record.status.as_str(),
                        record.attempt_count,
                        record.best_score,
                        record.last_attempt_at.to_rfc3339(),
                        record
                            .completed_at
                            .map(|timestamp| timestamp.to_rfc3339())
                            .unwrap_or_else(|| "not completed".to_string())
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn write_lesson<W: Write>(
    output: &mut W,
    lesson: &'static silber_core::learning_lab::Lesson,
    include_quiz: bool,
) -> silber_common::Result<()> {
    writeln!(
        output,
        "{} — {} ({})\n{}\n",
        lesson.id(),
        lesson.title(),
        lesson.level().as_str(),
        lesson.summary()
    )?;
    writeln!(output, "Learning objectives:")?;
    for objective in lesson.objectives() {
        writeln!(output, "- {objective}")?;
    }
    writeln!(output, "\n{}", lesson.content())?;
    if include_quiz {
        writeln!(
            output,
            "\nQuiz questions (answers and explanations appear after submission):"
        )?;
        for (index, question) in lesson.questions().iter().enumerate() {
            writeln!(output, "{}. {}", index + 1, question.prompt())?;
            for (choice_index, choice) in question.choices().iter().enumerate() {
                writeln!(output, "   {}. {}", choice_index + 1, choice)?;
            }
        }
    }
    Ok(())
}

fn read_quiz_answer<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
    question_number: usize,
    prompt: &str,
    choices: &[&str],
) -> silber_common::Result<usize> {
    writeln!(output, "\n{}. {}", question_number, prompt)?;
    for (index, choice) in choices.iter().enumerate() {
        writeln!(output, "   {}. {}", index + 1, choice)?;
    }
    loop {
        write!(output, "Answer (1-{}): ", choices.len())?;
        output.flush()?;
        let mut bytes = Vec::new();
        if (&mut *input)
            .take((MAX_LEARNING_ANSWER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?
            == 0
        {
            return Err(SilberError::Validation(
                "input ended before the quiz was submitted".to_string(),
            ));
        }
        if bytes.len() > MAX_LEARNING_ANSWER_LINE_BYTES {
            return Err(SilberError::Validation(
                "quiz answer input exceeds the maximum length".to_string(),
            ));
        }
        let line = std::str::from_utf8(&bytes)
            .map_err(|_| SilberError::Validation("quiz answer must be UTF-8".to_string()))?;
        match line.trim().parse::<usize>() {
            Ok(answer) if (1..=choices.len()).contains(&answer) => return Ok(answer - 1),
            _ => writeln!(
                output,
                "Invalid choice; enter a number from 1 to {}.",
                choices.len()
            )?,
        }
    }
}

fn write_quiz_result<W: Write>(output: &mut W, result: &QuizResult) -> silber_common::Result<()> {
    writeln!(
        output,
        "\nScore: {}% ({}/{})",
        result.score_percent, result.correct_count, result.total_questions
    )?;
    for (index, feedback) in result.feedback.iter().enumerate() {
        writeln!(
            output,
            "{}. {}",
            index + 1,
            if feedback.correct {
                "Correct"
            } else {
                "Incorrect"
            }
        )?;
        writeln!(output, "   Correct answer: {}", feedback.correct_choice)?;
        writeln!(output, "   Explanation: {}", feedback.explanation)?;
    }
    Ok(())
}

async fn run_assess(
    target: Option<&str>,
    profile: AssessmentProfile,
    port: Option<u16>,
    json: bool,
    mode: CliMode,
) -> silber_common::Result<()> {
    let report = assess(profile, target, port)?;
    let source_result = serde_json::to_value(&report)
        .map_err(|error| SilberError::Config(format!("serialize VA result: {error}")))?;
    let assessment_report = silber_core::reporting::vulnerability_assessment_report(&report)?;
    let storage = Storage::connect_configured().await?;
    let saved = storage
        .save_assessment(
            "vulnerability_assessment",
            &report.target,
            report.execution_status.as_str(),
            assessment_report,
            source_result,
        )
        .await
        .map_err(|error| {
            SilberError::Storage(format!(
                "assessment completed but could not be saved: {error}"
            ))
        })?;

    if json {
        let output = serde_json::to_string_pretty(&saved)
            .map_err(|error| SilberError::Config(format!("serialize saved assessment: {error}")))?;
        println!("{output}");
    } else {
        println!("Assessment ID: {}", saved.id);
        println!("Target: {}", report.target);
        println!("Profile: {}", report.profile.as_str());
        println!("Status: {}", report.execution_status.as_str());
        println!("Checks run: {}", report.checks_run);
        println!("Findings: {}", report.findings.len());
        if report.findings.is_empty() {
            println!("No findings reported by the checks that completed.");
        }
        for finding in &report.findings {
            println!(
                "  [{:?}] [{:?}] {} ({:?})",
                finding.classification, finding.confidence, finding.title, finding.severity
            );
            println!("      id: {}", finding.id);
            println!(
                "      target/module: {} / {}",
                finding.affected_target, finding.assessment_module
            );
            if mode != CliMode::Advanced
                || finding.classification
                    != silber_core::vulnerability_assessment::VaFindingClassification::Informational
            {
                println!("      evidence: {}", finding.evidence);
            }
            if mode == CliMode::Beginner
                || finding.classification
                    != silber_core::vulnerability_assessment::VaFindingClassification::Informational
            {
                println!("      remediation: {}", finding.remediation);
            }
        }
        for error in &report.errors {
            println!("  [NOT_ASSESSABLE] {error}");
        }
    }

    if report.execution_status == VaExecutionStatus::Failed {
        return Err(SilberError::Network(format!(
            "assessment failed; failure record {} was saved",
            saved.id
        )));
    }
    Ok(())
}

async fn run_gather(target: &str, records: &str, json: bool) -> silber_common::Result<()> {
    let record_types = parse_dns_record_types(records)?;
    let report = gather_async(target, &record_types).await?;
    let source_result = serde_json::to_value(&report)
        .map_err(|error| SilberError::Config(format!("serialize DNS result: {error}")))?;
    let assessment_report = information_gathering_report(&report)?;
    let saved = persist_assessment(
        "information_gathering",
        &report.target,
        assessment_report,
        source_result,
    )
    .await?;

    if json {
        let output = serde_json::to_string_pretty(&saved)
            .map_err(|error| SilberError::Config(format!("serialize saved assessment: {error}")))?;
        println!("{output}");
        return Ok(());
    }

    println!("Information Gathering");
    println!("Assessment ID: {}", saved.id);
    println!("Target: {} ({:?})", report.target, report.target_kind);
    println!("Generated: {}", report.generated_at);
    for record in &report.dns_records {
        let tag = match record.status {
            DnsLookupStatus::Found => "FOUND",
            DnsLookupStatus::NoRecords => "NO_RECORDS",
            DnsLookupStatus::NxDomain => "NXDOMAIN",
            DnsLookupStatus::ServFail => "SERVFAIL",
            DnsLookupStatus::TimedOut => "TIMEOUT",
            DnsLookupStatus::ResolverError => "RESOLVER_ERROR",
            DnsLookupStatus::NotApplicable => "NOT_APPLICABLE",
        };
        println!("  [{}] {}", tag, record.record_type.as_str());
        for value in &record.records {
            println!("      {value}");
        }
        if let Some(error) = &record.error {
            println!("      error: {error}");
        }
    }
    for classification in &report.ip_classifications {
        println!(
            "  IP: {} | {} | {}",
            classification.ip, classification.family, classification.kind
        );
    }
    Ok(())
}

fn parse_dns_record_types(value: &str) -> silber_common::Result<Vec<DnsRecordType>> {
    let mut record_types = Vec::new();
    for item in value.split(',') {
        let record_type = match item.trim().to_ascii_uppercase().as_str() {
            "A" => DnsRecordType::A,
            "AAAA" => DnsRecordType::Aaaa,
            "MX" => DnsRecordType::Mx,
            "NS" => DnsRecordType::Ns,
            "TXT" => DnsRecordType::Txt,
            "CNAME" => DnsRecordType::Cname,
            _ => {
                return Err(SilberError::Validation(format!(
                    "unsupported DNS record type: {}",
                    item.trim()
                )))
            }
        };
        record_types.push(record_type);
    }
    if record_types.is_empty() || record_types.len() > DEFAULT_RECORD_TYPES.len() {
        return Err(SilberError::Validation(
            "select between one and six DNS record types".into(),
        ));
    }
    if record_types
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>()
        .len()
        != record_types.len()
    {
        return Err(SilberError::Validation("duplicate DNS record type".into()));
    }
    Ok(record_types)
}

async fn run_system(command: SystemCommands) -> silber_common::Result<()> {
    match command {
        SystemCommands::Info => {
            let info = system_details();
            println!("Platform: {}", info.platform.as_str());
            println!("OS: {}", info.os);
            println!(
                "OS Version: {}",
                info.os_version.as_deref().unwrap_or("unknown")
            );
            println!("Architecture: {}", info.arch);
            println!(
                "Hostname: {}",
                info.hostname.as_deref().unwrap_or("unknown")
            );
            println!("SILBER Version: {}", info.silber_version);
            Ok(())
        }
        SystemCommands::Hash { file, expected } => match expected {
            Some(expected) => {
                let check = verify_file_hash(&file, &expected)?;
                println!("Path: {}", check.path);
                println!("SHA-256: {}", check.actual_sha256);
                println!("Expected: {}", check.expected_sha256);
                println!("Modified during hash: {}", check.modified_during_hash);
                println!("Match: {}", check.matches);
                if check.modified_during_hash {
                    return Err(SilberError::Validation(format!(
                        "file changed while hashing: {}",
                        check.path
                    )));
                }
                if !check.matches {
                    return Err(SilberError::Validation(format!(
                        "integrity mismatch for {}",
                        check.path
                    )));
                }
                Ok(())
            }
            None => {
                let hash = hash_file(&file)?;
                println!("Path: {}", hash.path);
                println!("SHA-256: {}", hash.sha256);
                println!("Size: {} bytes", hash.size);
                println!("Modified during hash: {}", hash.modified_during_hash);
                if hash.modified_during_hash {
                    return Err(SilberError::Validation(format!(
                        "file changed while hashing: {}",
                        hash.path
                    )));
                }
                Ok(())
            }
        },
        SystemCommands::Audit => {
            let report = audit_system();
            let persistence = persist_assessment(
                "system_security",
                "local system",
                system_audit_report(&report)?,
                serde_json::to_value(&report).map_err(|e| SilberError::Config(e.to_string()))?,
            )
            .await
            .map_err(|error| {
                SilberError::Storage(format!(
                    "assessment completed but could not be saved: {error}"
                ))
            });
            println!("System Audit");
            println!("Platform: {}", report.platform.as_str());
            println!("Coverage: {}", report.coverage.as_str());
            if let Some(note) = &report.coverage_note {
                println!("Coverage note: {note}");
            }
            println!("Generated: {}", report.generated_at);
            println!("Checks evaluated: {}", report.checks_run);
            println!("Issues found: {}", report.issues_found);
            println!("Not evaluated: {}", report.not_evaluated);
            println!("Findings: {}", report.findings.len());
            if report.coverage == AuditCoverage::Partial {
                println!(
                    "WARNING: Audit coverage is PARTIAL; informational observations are not proof of security and this is not a clean audit result."
                );
            }
            if report.not_evaluated > 0 {
                println!(
                    "WARNING: {} check(s) or target(s) were not evaluated; the audit is incomplete.",
                    report.not_evaluated
                );
            }
            for f in &report.findings {
                println!("\n[{}] ({}) {}", f.id, f.severity.as_str(), f.title);
                println!("  Outcome: {}", f.outcome.as_str());
                println!("  Description: {}", f.description);
                println!("  Severity: {}", f.severity.as_str());
                println!("  Evidence: {}", f.evidence);
                println!("  Remediation: {}", f.remediation);
            }
            println!(
                "Assessment ID: {}",
                persistence
                    .as_ref()
                    .map(|record| record.id.as_str())
                    .unwrap_or("not saved")
            );
            persistence?;
            Ok(())
        }
        SystemCommands::Inspect { file } => {
            let info = inspect_file(&file)?;
            println!("Path: {}", info.path);
            println!("Type: {}", info.file_type);
            println!("Size: {} bytes", info.size);
            println!(
                "Modified: {}",
                info.modified.as_deref().unwrap_or("unknown")
            );
            println!("Read-only: {}", info.permissions.readonly);
            if let Some(target) = &info.symlink_target {
                println!("Symlink target: {target}");
                println!(
                    "Note: metadata above describes the symlink itself; `silber system hash` follows symlinks."
                );
                println!("Mode: not applicable (symlink permission bits are ignored on Unix)");
            } else {
                match info.permissions.unix_mode {
                    Some(mode) => println!("Mode: {mode:04o}"),
                    None => println!("Mode: not available on this platform (ACL-based)"),
                }
                if let Some(world_writable) = info.permissions.world_writable {
                    println!("World-writable: {world_writable}");
                }
            }
            Ok(())
        }
    }
}

async fn run_web(command: WebCommands, mode: CliMode) -> silber_common::Result<()> {
    match command {
        WebCommands::Scan { url, port, json } => {
            let report = scan_url_with(&url, &WebScanOptions::default(), port)?;
            let source =
                serde_json::to_value(&report).map_err(|e| SilberError::Config(e.to_string()))?;
            let persistence = persist_assessment(
                "web_security",
                &report.requested_url,
                web_assessment_report(&report)?,
                source.clone(),
            )
            .await
            .map_err(|error| {
                SilberError::Storage(format!(
                    "web assessment completed but could not be saved: {error}"
                ))
            });
            if json {
                let mut output = source;
                if let (Some(fields), Ok(record)) = (output.as_object_mut(), persistence.as_ref()) {
                    fields.insert(
                        "assessment_id".to_string(),
                        serde_json::Value::String(record.id.clone()),
                    );
                }
                let serialized = serde_json::to_string_pretty(&output)
                    .map_err(|e| SilberError::Config(e.to_string()))?;
                println!("{serialized}");
            } else {
                let final_status = report
                    .responses
                    .last()
                    .map(|r| r.status.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                println!("Target: {}", report.requested_url);
                println!(
                    "Assessment ID: {}",
                    persistence
                        .as_ref()
                        .map(|record| record.id.as_str())
                        .unwrap_or("not saved")
                );
                println!("Final URL: {}", report.final_url);
                println!("HTTP Status: {final_status}");
                println!("Redirects followed: {}", report.redirects.len());
                println!(
                    "Checks: {} | Issues: {} | Not Evaluated: {}",
                    report.checks_run(),
                    report.issues_found(),
                    report.not_evaluated()
                );
                for finding in &report.findings {
                    let tag = match finding.outcome {
                        WebFindingOutcome::Passed => "PASS",
                        WebFindingOutcome::Issue => "ISSUE",
                        WebFindingOutcome::NotEvaluated => "NOT_EVALUATED",
                    };
                    println!(
                        "  [{tag}] {} ({:?}) - {}",
                        finding.id, finding.severity, finding.title
                    );
                    if mode != CliMode::Advanced || finding.outcome == WebFindingOutcome::Issue {
                        println!("      evidence: {}", finding.evidence);
                    }
                    if mode == CliMode::Beginner
                        || (mode == CliMode::Intermediate
                            && finding.outcome == WebFindingOutcome::Issue)
                    {
                        println!("      remediation: {}", finding.remediation);
                    }
                }
            }
            persistence?;
            Ok(())
        }
    }
}

async fn run_network(command: NetworkCommands, mode: CliMode) -> silber_common::Result<()> {
    match command {
        NetworkCommands::Check { host, ports, json } => {
            let port_list = match ports {
                Some(raw) => parse_ports(&raw)?,
                None => DEFAULT_PORTS.to_vec(),
            };
            let report = check_network(&host, &port_list)?;
            let source =
                serde_json::to_value(&report).map_err(|e| SilberError::Config(e.to_string()))?;
            let persistence = persist_assessment(
                "network_security",
                &report.target_host,
                network_assessment_report(&report)?,
                source.clone(),
            )
            .await
            .map_err(|error| {
                SilberError::Storage(format!(
                    "network assessment completed but could not be saved: {error}"
                ))
            });
            if json {
                let mut output = source;
                if let (Some(fields), Ok(record)) = (output.as_object_mut(), persistence.as_ref()) {
                    fields.insert(
                        "assessment_id".to_string(),
                        serde_json::Value::String(record.id.clone()),
                    );
                }
                let serialized = serde_json::to_string_pretty(&output)
                    .map_err(|e| SilberError::Config(e.to_string()))?;
                println!("{serialized}");
            } else {
                println!("Target Host: {}", report.target_host);
                println!(
                    "Assessment ID: {}",
                    persistence
                        .as_ref()
                        .map(|record| record.id.as_str())
                        .unwrap_or("not saved")
                );
                println!("Resolved IPs: {}", report.resolved_ips.join(", "));
                for obs in &report.ports_checked {
                    println!(
                        "  Port {:>5} ({}) : {}",
                        obs.port,
                        obs.service_hint,
                        if obs.reachable {
                            "REACHABLE"
                        } else {
                            "closed/filtered"
                        }
                    );
                }
                println!(
                    "Checks: {} | Issues: {} | Not Evaluated: {}",
                    report.checks_run(),
                    report.issues_found(),
                    report.not_evaluated()
                );
                for finding in &report.findings {
                    let tag = match finding.outcome {
                        NetworkFindingOutcome::Passed => "PASS",
                        NetworkFindingOutcome::Issue => "ISSUE",
                        NetworkFindingOutcome::NotEvaluated => "NOT_EVALUATED",
                    };
                    println!(
                        "  [{tag}] {} ({:?}) - {}",
                        finding.id, finding.severity, finding.title
                    );
                    if mode != CliMode::Advanced || finding.outcome == NetworkFindingOutcome::Issue
                    {
                        println!("      evidence: {}", finding.evidence);
                    }
                    if mode == CliMode::Beginner
                        || (mode == CliMode::Intermediate
                            && finding.outcome == NetworkFindingOutcome::Issue)
                    {
                        println!("      remediation: {}", finding.remediation);
                    }
                }
            }
            persistence?;
            Ok(())
        }
    }
}

async fn persist_assessment(
    module_id: &str,
    target: &str,
    report: AssessmentReport,
    source_result: serde_json::Value,
) -> silber_common::Result<silber_storage::AssessmentRecord> {
    let status = assessment_status(&report);
    let storage = Storage::connect_configured().await?;
    storage
        .save_assessment(module_id, target, status, report, source_result)
        .await
}

async fn run_history(
    id: Option<String>,
    module: Option<String>,
    status: Option<String>,
    limit: i64,
    offset: i64,
    format: CliReportFormat,
) -> silber_common::Result<()> {
    if let Some(id) = id {
        if module.is_some() || status.is_some() {
            return Err(SilberError::Validation(
                "module/status filters cannot be combined with an assessment ID".to_string(),
            ));
        }
        silber_storage::validate_assessment_id(&id)?;
        let storage = Storage::connect_configured().await?;
        let record = storage
            .get_assessment(&id)
            .await?
            .ok_or_else(|| SilberError::Validation("assessment ID was not found".to_string()))?;
        if format == CliReportFormat::Json {
            let json = serde_json::to_string_pretty(&record)
                .map_err(|e| SilberError::Config(e.to_string()))?;
            println!("{json}");
        } else if let Some(report) = record.report {
            println!("{}", report.render(format.into())?);
        } else {
            println!("Assessment ID: {}", record.id);
            println!("Module: {}", record.module_id);
            println!("Status: {}", record.status);
            println!("Target: {}", record.target);
            println!("Created: {}", record.created_at.to_rfc3339());
            println!("Full report is unavailable for this legacy metadata-only assessment.");
        }
        return Ok(());
    }

    let query = HistoryQuery {
        module_id: module,
        status,
        limit,
        offset,
    };
    query.validate()?;
    let storage = Storage::connect_configured().await?;
    let records = storage.query_assessments(&query).await?;
    if records.is_empty() {
        println!("No saved assessments found.");
        return Ok(());
    }
    for record in records {
        println!(
            "{} | {} | {} | {} | {}",
            record.id,
            record.module_id,
            record.status,
            record.created_at.to_rfc3339(),
            record.target
        );
    }
    Ok(())
}

fn print_banner_and_info() {
    let info = SystemInfo::current();
    println!("{BANNER}\n");
    println!(
        "Version: {} | Platform: {} ({}) | Arch: {}",
        info.version,
        info.platform.as_str(),
        info.os,
        info.arch
    );
    println!("Notice: Authorized defensive security assessment and educational use only.");
}

#[cfg(test)]
mod learning_tests {
    use super::*;
    use silber_storage::LearningCompletionStatus;
    use std::io::Cursor;

    async fn test_storage() -> Storage {
        Storage::connect(std::path::Path::new(":memory:"))
            .await
            .expect("in-memory database initializes")
    }

    #[test]
    fn learn_subcommands_parse_as_documented() {
        assert!(matches!(
            Cli::try_parse_from(["silber", "learn", "list"])
                .expect("list command parses")
                .command,
            Some(Commands::Learn {
                command: LearnCommands::List
            })
        ));
        assert!(matches!(
            Cli::try_parse_from(["silber", "learn", "show", "dns-fundamentals"])
                .expect("show command parses")
                .command,
            Some(Commands::Learn {
                command: LearnCommands::Show { lesson_id }
            }) if lesson_id == "dns-fundamentals"
        ));
        assert!(matches!(
            Cli::try_parse_from(["silber", "learn", "progress"])
                .expect("progress command parses")
                .command,
            Some(Commands::Learn {
                command: LearnCommands::Progress
            })
        ));
    }

    #[tokio::test]
    async fn learn_list_and_show_display_offline_content_without_answer_feedback() {
        let mut output = Vec::new();
        let mut input = Cursor::new(Vec::<u8>::new());
        run_learn_with_io(LearnCommands::List, None, &mut input, &mut output)
            .await
            .expect("lesson list displays");
        let listed = String::from_utf8(output).expect("UTF-8 output");
        assert!(listed.contains("networking-basics | Beginner"));
        assert!(listed.contains("risk-and-evidence | Advanced"));

        let mut output = Vec::new();
        run_learn_with_io(
            LearnCommands::Show {
                lesson_id: "dns-fundamentals".to_string(),
            },
            None,
            &mut input,
            &mut output,
        )
        .await
        .expect("lesson details display");
        let shown = String::from_utf8(output).expect("UTF-8 output");
        assert!(shown.contains("DNS Fundamentals"));
        assert!(shown.contains("Learning objectives"));
        assert!(shown.contains("Quiz questions"));
        assert!(!shown.contains("Correct answer:"));
        assert!(!shown.contains("Explanation:"));
    }

    #[tokio::test]
    async fn practice_retries_invalid_input_grades_and_persists_progress() {
        let storage = test_storage().await;
        let mut input = Cursor::new(b"bogus\n1\n2\n".to_vec());
        let mut output = Vec::new();
        run_learn_with_io(
            LearnCommands::Practice {
                lesson_id: "networking-basics".to_string(),
            },
            Some(&storage),
            &mut input,
            &mut output,
        )
        .await
        .expect("practice completes");

        let text = String::from_utf8(output).expect("UTF-8 output");
        assert!(text.contains("Invalid choice"));
        assert!(text.contains("Score: 100% (2/2)"));
        assert!(text.contains("Correct answer:"));
        assert!(text.contains("Explanation:"));
        assert!(text.contains("Progress saved"));
        let progress = storage
            .get_learning_progress("networking-basics")
            .await
            .expect("progress query succeeds")
            .expect("attempt persisted");
        assert_eq!(progress.status, LearningCompletionStatus::Completed);
        assert_eq!(progress.attempt_count, 1);
        assert!(storage
            .list_assessments(10)
            .await
            .expect("assessment history query succeeds")
            .is_empty());
    }

    #[tokio::test]
    async fn progress_shows_empty_and_saved_states() {
        let storage = test_storage().await;
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut output = Vec::new();
        run_learn_with_io(
            LearnCommands::Progress,
            Some(&storage),
            &mut input,
            &mut output,
        )
        .await
        .expect("empty progress displays");
        assert!(String::from_utf8(output)
            .expect("UTF-8 output")
            .contains("No learning progress saved"));

        storage
            .record_learning_attempt("dns-fundamentals", 50)
            .await
            .expect("in-progress attempt saves");
        let mut output = Vec::new();
        run_learn_with_io(
            LearnCommands::Progress,
            Some(&storage),
            &mut input,
            &mut output,
        )
        .await
        .expect("saved progress displays");
        let text = String::from_utf8(output).expect("UTF-8 output");
        assert!(text.contains("dns-fundamentals"));
        assert!(text.contains("In Progress"));
        assert!(text.contains("attempts: 1"));
    }

    #[tokio::test]
    async fn unknown_lesson_and_ended_quiz_input_return_clear_errors() {
        let storage = test_storage().await;
        let mut input = Cursor::new(Vec::<u8>::new());
        let mut output = Vec::new();
        assert!(run_learn_with_io(
            LearnCommands::Show {
                lesson_id: "unknown".to_string(),
            },
            None,
            &mut input,
            &mut output,
        )
        .await
        .is_err());
        assert!(run_learn_with_io(
            LearnCommands::Practice {
                lesson_id: "networking-basics".to_string(),
            },
            Some(&storage),
            &mut input,
            &mut output,
        )
        .await
        .is_err());
        let mut oversized_input = Cursor::new(format!("{}\n", "9".repeat(100)).into_bytes());
        assert!(run_learn_with_io(
            LearnCommands::Practice {
                lesson_id: "networking-basics".to_string(),
            },
            Some(&storage),
            &mut oversized_input,
            &mut output,
        )
        .await
        .is_err());
        assert!(storage
            .get_learning_progress("networking-basics")
            .await
            .expect("progress query succeeds")
            .is_none());
    }

    #[test]
    fn no_arguments_select_the_interactive_tui_entry_point() {
        let cli = Cli::try_parse_from(["silber"]).expect("no-argument invocation parses");
        assert!(cli.command.is_none());
        assert_eq!(cli.mode, CliMode::Intermediate);

        let configured = Cli::try_parse_from(["silber", "--mode", "advanced"])
            .expect("global mode parses without a subcommand");
        assert!(configured.command.is_none());
        assert_eq!(configured.mode, CliMode::Advanced);
    }
}
