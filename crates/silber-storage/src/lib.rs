//! SQLite persistence layer for SILBER using SQLx.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use silber_common::{AppConfig, Result, SilberError};
use silber_report::AssessmentReport;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use std::path::{Path, PathBuf};

/// Persisted assessment record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentRecord {
    pub id: String,
    pub module_id: String,
    pub target: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
    /// Full report payload. `None` represents an assessment saved by a legacy version.
    pub report: Option<AssessmentReport>,
    /// Original structured module output, retained for lossless reconstruction.
    pub result: Option<serde_json::Value>,
}

/// Bounded, parameterized history query.
#[derive(Debug, Clone)]
pub struct HistoryQuery {
    pub module_id: Option<String>,
    pub status: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

impl Default for HistoryQuery {
    fn default() -> Self {
        Self {
            module_id: None,
            status: None,
            limit: 20,
            offset: 0,
        }
    }
}

impl HistoryQuery {
    pub fn validate(&self) -> Result<()> {
        validate_query(self)
    }
}

/// SQLite storage handle with migration management.
#[derive(Debug, Clone)]
pub struct Storage {
    pool: SqlitePool,
}

impl Storage {
    /// Initializes SQLite storage at `db_path` (or `:memory:` for tests) and runs migrations.
    pub async fn connect(db_path: &Path) -> Result<Self> {
        let is_memory = db_path == Path::new(":memory:");
        if !is_memory {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }

        let options = if is_memory {
            SqliteConnectOptions::new().in_memory(true)
        } else {
            SqliteConnectOptions::new()
                .filename(db_path)
                .create_if_missing(true)
        };

        let pool = SqlitePoolOptions::new()
            .max_connections(if is_memory { 1 } else { 5 })
            .connect_with(options)
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;

        Ok(Self { pool })
    }

    /// Connects using `SILBER_DATABASE_PATH`, or the platform-local app data path.
    pub async fn connect_configured() -> Result<Self> {
        let path = configured_database_path()?;
        Self::connect(&path).await
    }

    /// Saves or updates an application setting.
    pub async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| SilberError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Retrieves an application setting by key.
    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value FROM app_settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;
        Ok(row.map(|r| r.get::<String, _>("value")))
    }

    /// Records a new assessment entry.
    pub async fn record_assessment(&self, record: &AssessmentRecord) -> Result<()> {
        validate_record(record)?;
        let mut stored = record.clone();
        let report_json = if let Some(report) = &mut stored.report {
            report.assessment_id = Some(stored.id.clone());
            report.module_id = Some(stored.module_id.clone());
            report.status = Some(stored.status.clone());
            let json = serde_json::to_string(report)
                .map_err(|e| SilberError::Storage(format!("serialize assessment report: {e}")))?;
            if json.len() > MAX_REPORT_BYTES {
                return Err(SilberError::Validation(format!(
                    "assessment report exceeds the {MAX_REPORT_BYTES}-byte storage limit"
                )));
            }
            Some(json)
        } else {
            None
        };
        let result_json = stored
            .result
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| SilberError::Storage(format!("serialize module result: {e}")))?;
        if result_json
            .as_ref()
            .is_some_and(|json| json.len() > MAX_RESULT_BYTES)
        {
            return Err(SilberError::Validation(format!(
                "module result exceeds the {MAX_RESULT_BYTES}-byte storage limit"
            )));
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;
        sqlx::query(
            "INSERT INTO assessments
             (id, module_id, target, status, created_at, report_json, result_json)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&stored.id)
        .bind(&stored.module_id)
        .bind(&stored.target)
        .bind(&stored.status)
        .bind(stored.created_at.to_rfc3339())
        .bind(report_json)
        .bind(result_json)
        .execute(&mut *tx)
        .await
        .map_err(|e| SilberError::Storage(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Creates a report-backed assessment and returns its persisted identity.
    pub async fn save_assessment(
        &self,
        module_id: &str,
        target: &str,
        status: &str,
        report: AssessmentReport,
        result: serde_json::Value,
    ) -> Result<AssessmentRecord> {
        let record = AssessmentRecord {
            id: uuid::Uuid::new_v4().to_string(),
            module_id: module_id.to_string(),
            target: target.to_string(),
            status: status.to_string(),
            created_at: Utc::now(),
            report: Some(report),
            result: Some(result),
        };
        self.record_assessment(&record).await?;
        let mut saved = record;
        if let Some(report) = &mut saved.report {
            report.assessment_id = Some(saved.id.clone());
            report.module_id = Some(saved.module_id.clone());
            report.status = Some(saved.status.clone());
        }
        Ok(saved)
    }

    /// Retrieves one assessment, including its reconstructable report when available.
    pub async fn get_assessment(&self, id: &str) -> Result<Option<AssessmentRecord>> {
        validate_text("assessment id", id, 128)?;
        let row = sqlx::query(
            "SELECT id, module_id, target, status, created_at, report_json, result_json
             FROM assessments WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| SilberError::Storage(e.to_string()))?;
        row.map(row_to_record).transpose()
    }

    /// Lists recent assessments using bounded filters and pagination.
    pub async fn query_assessments(&self, query: &HistoryQuery) -> Result<Vec<AssessmentRecord>> {
        validate_query(query)?;
        let mut builder = QueryBuilder::<Sqlite>::new(
            "SELECT id, module_id, target, status, created_at, report_json, result_json
             FROM assessments",
        );
        if query.module_id.is_some() || query.status.is_some() {
            builder.push(" WHERE ");
            let mut separated = builder.separated(" AND ");
            if let Some(module_id) = &query.module_id {
                separated
                    .push("module_id = ")
                    .push_bind_unseparated(module_id);
            }
            if let Some(status) = &query.status {
                separated.push("status = ").push_bind_unseparated(status);
            }
        }
        builder
            .push(" ORDER BY created_at DESC, id ASC LIMIT ")
            .push_bind(query.limit)
            .push(" OFFSET ")
            .push_bind(query.offset);
        let rows = builder
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;
        rows.into_iter().map(row_to_record).collect()
    }

    /// Compatibility wrapper for the original unfiltered history method.
    pub async fn list_assessments(&self, limit: i64) -> Result<Vec<AssessmentRecord>> {
        let query = HistoryQuery {
            limit: limit.clamp(1, MAX_HISTORY_PAGE_SIZE),
            ..HistoryQuery::default()
        };
        self.query_assessments(&query).await
    }
}

const MAX_HISTORY_PAGE_SIZE: i64 = 100;
const MAX_REPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESULT_BYTES: usize = 2 * 1024 * 1024;
const MAX_TARGET_CHARS: usize = 2_048;

pub fn configured_database_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("SILBER_DATABASE_PATH") {
        if path.is_empty() {
            return Err(SilberError::Config(
                "SILBER_DATABASE_PATH must not be empty".to_string(),
            ));
        }
        return Ok(PathBuf::from(path));
    }
    Ok(AppConfig::default().database_path)
}

fn validate_record(record: &AssessmentRecord) -> Result<()> {
    validate_assessment_id(&record.id)?;
    validate_token("module id", &record.module_id, 64)?;
    validate_token("assessment status", &record.status, 64)?;
    validate_text("assessment target", &record.target, MAX_TARGET_CHARS)?;
    Ok(())
}

pub fn validate_assessment_id(id: &str) -> Result<()> {
    validate_text("assessment id", id, 128)
}

fn validate_query(query: &HistoryQuery) -> Result<()> {
    if !(1..=MAX_HISTORY_PAGE_SIZE).contains(&query.limit) {
        return Err(SilberError::Validation(format!(
            "history limit must be between 1 and {MAX_HISTORY_PAGE_SIZE}"
        )));
    }
    if !(0..=i32::MAX as i64).contains(&query.offset) {
        return Err(SilberError::Validation(
            "history offset must be between 0 and 2147483647".to_string(),
        ));
    }
    if let Some(module_id) = &query.module_id {
        validate_token("module id filter", module_id, 64)?;
    }
    if let Some(status) = &query.status {
        validate_token("status filter", status, 64)?;
    }
    Ok(())
}

fn validate_text(label: &str, value: &str, max_chars: usize) -> Result<()> {
    if value.trim().is_empty()
        || value.chars().count() > max_chars
        || value.chars().any(char::is_control)
    {
        return Err(SilberError::Validation(format!("invalid {label}")));
    }
    Ok(())
}

fn validate_token(label: &str, value: &str, max_chars: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > max_chars
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(SilberError::Validation(format!("invalid {label}")));
    }
    Ok(())
}

fn row_to_record(row: sqlx::sqlite::SqliteRow) -> Result<AssessmentRecord> {
    let timestamp: String = row.get("created_at");
    let created_at = DateTime::parse_from_rfc3339(&timestamp)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| SilberError::Storage(format!("invalid assessment timestamp: {e}")))?;
    let report_json: Option<String> = row
        .try_get("report_json")
        .map_err(|e| SilberError::Storage(format!("read assessment report: {e}")))?;
    let report = report_json
        .map(|json| {
            serde_json::from_str(&json)
                .map_err(|e| SilberError::Storage(format!("decode assessment report: {e}")))
        })
        .transpose()?;
    let result_json: Option<String> = row
        .try_get("result_json")
        .map_err(|e| SilberError::Storage(format!("read module result: {e}")))?;
    let result = result_json
        .map(|json| {
            if json.len() > MAX_RESULT_BYTES {
                return Err(SilberError::Storage(
                    "stored module result exceeds the size limit".to_string(),
                ));
            }
            serde_json::from_str(&json)
                .map_err(|e| SilberError::Storage(format!("decode module result: {e}")))
        })
        .transpose()?;
    Ok(AssessmentRecord {
        id: row.get("id"),
        module_id: row.get("module_id"),
        target: row.get("target"),
        status: row.get("status"),
        created_at,
        report,
        result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use silber_common::Severity;
    use silber_report::{Finding, ReportFormat};
    use sqlx::{Connection, SqliteConnection};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("silber-storage-test-{}-{id}", std::process::id()));
            fs::create_dir_all(&path).expect("temporary database directory");
            Self(path)
        }

        fn database(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_report() -> AssessmentReport {
        AssessmentReport {
            assessment_id: None,
            module_id: None,
            status: None,
            assessment_name: "Web Security Assessment".to_string(),
            timestamp: Utc::now(),
            platform: "Windows".to_string(),
            authorized_scope: "http://127.0.0.1".to_string(),
            analysis_methods: vec!["bounded local HTTP check".to_string()],
            findings: vec![Finding {
                id: Some("WEB-HDR-CSP".to_string()),
                title: "Content Security Policy".to_string(),
                severity: Severity::Medium,
                outcome: Some("Issue".to_string()),
                confidence: None,
                classification: None,
                timestamp: None,
                affected_target: None,
                assessment_module: None,
                evidence: "Header missing".to_string(),
                explanation: "No CSP header observed".to_string(),
                remediation: "Configure a CSP".to_string(),
            }],
            known_limitations: vec!["Response body was not inspected".to_string()],
        }
    }

    #[tokio::test]
    async fn settings_and_legacy_assessments_roundtrip_in_memory() {
        let storage = Storage::connect(Path::new(":memory:"))
            .await
            .expect("in-memory sqlite should initialize");

        storage
            .set_setting("learning_mode", "beginner")
            .await
            .expect("setting should save");
        let val = storage
            .get_setting("learning_mode")
            .await
            .expect("setting should load");
        assert_eq!(val.as_deref(), Some("beginner"));

        let record = AssessmentRecord {
            id: uuid::Uuid::new_v4().to_string(),
            module_id: "web_security".to_string(),
            target: "https://example.com".to_string(),
            status: "recorded".to_string(),
            created_at: Utc::now(),
            report: None,
            result: None,
        };
        storage
            .record_assessment(&record)
            .await
            .expect("assessment should save");
        let list = storage
            .list_assessments(10)
            .await
            .expect("assessments should list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].target, "https://example.com");
        assert!(list[0].report.is_none());
        assert!(list[0].result.is_none());
    }

    #[tokio::test]
    async fn report_and_module_result_roundtrip_with_filters_and_pagination() {
        let temp = TempDir::new();
        let storage = Storage::connect(&temp.database("history.sqlite"))
            .await
            .expect("file-backed storage initializes");
        let first = storage
            .save_assessment(
                "web_security",
                "http://127.0.0.1/",
                "completed_with_issues",
                sample_report(),
                serde_json::json!({"requests_made": 1, "findings": [{"id": "WEB-HDR-CSP"}]}),
            )
            .await
            .expect("assessment saved");
        storage
            .save_assessment(
                "network_security",
                "127.0.0.1",
                "completed",
                sample_report(),
                serde_json::json!({"ports_checked": []}),
            )
            .await
            .expect("second assessment saved");
        storage
            .save_assessment(
                "web_security",
                "http://localhost/",
                "completed",
                sample_report(),
                serde_json::json!({"requests_made": 1}),
            )
            .await
            .expect("third assessment saved");

        let loaded = storage
            .get_assessment(&first.id)
            .await
            .expect("lookup succeeds")
            .expect("assessment exists");
        let report = loaded.report.expect("full report round-trips");
        assert_eq!(report.assessment_id.as_deref(), Some(first.id.as_str()));
        assert_eq!(report.module_id.as_deref(), Some("web_security"));
        assert_eq!(report.status.as_deref(), Some("completed_with_issues"));
        assert_eq!(report.findings[0].id.as_deref(), Some("WEB-HDR-CSP"));
        for format in [
            ReportFormat::Json,
            ReportFormat::Markdown,
            ReportFormat::Html,
            ReportFormat::Csv,
        ] {
            let rendered = report.render(format).expect("stored report renders");
            assert!(
                rendered.contains(&first.id),
                "format {format:?} retains assessment ID"
            );
            assert!(
                rendered.contains("WEB-HDR-CSP"),
                "format {format:?} retains finding ID"
            );
        }
        assert_eq!(
            loaded
                .result
                .expect("structured source result")
                .get("requests_made"),
            Some(&serde_json::json!(1))
        );

        let filtered = storage
            .query_assessments(&HistoryQuery {
                module_id: Some("web_security".to_string()),
                status: Some("completed".to_string()),
                limit: 10,
                offset: 0,
            })
            .await
            .expect("parameterized filters work");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].target, "http://localhost/");

        let page_one = storage
            .query_assessments(&HistoryQuery {
                module_id: Some("web_security".to_string()),
                status: None,
                limit: 1,
                offset: 0,
            })
            .await
            .expect("first page");
        let page_two = storage
            .query_assessments(&HistoryQuery {
                module_id: Some("web_security".to_string()),
                status: None,
                limit: 1,
                offset: 1,
            })
            .await
            .expect("second page");
        assert_eq!(page_one.len(), 1);
        assert_eq!(page_two.len(), 1);
        assert_ne!(page_one[0].id, page_two[0].id);
    }

    #[tokio::test]
    async fn empty_history_missing_ids_and_invalid_pagination_are_explicit() {
        let storage = Storage::connect(Path::new(":memory:"))
            .await
            .expect("in-memory storage initializes");
        assert!(storage
            .query_assessments(&HistoryQuery::default())
            .await
            .expect("empty history")
            .is_empty());
        assert!(storage
            .get_assessment("missing-id")
            .await
            .expect("missing ID is not a database error")
            .is_none());
        assert!(storage.get_assessment("  ").await.is_err());
        assert!(storage
            .query_assessments(&HistoryQuery {
                limit: -1,
                ..HistoryQuery::default()
            })
            .await
            .is_err());
        assert!(storage
            .query_assessments(&HistoryQuery {
                module_id: Some("web_security' OR 1=1 --".to_string()),
                ..HistoryQuery::default()
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn duplicate_assessment_id_does_not_overwrite_existing_data() {
        let storage = Storage::connect(Path::new(":memory:"))
            .await
            .expect("in-memory storage initializes");
        let record = AssessmentRecord {
            id: "fixed-id".to_string(),
            module_id: "web_security".to_string(),
            target: "http://127.0.0.1/first".to_string(),
            status: "completed".to_string(),
            created_at: Utc::now(),
            report: None,
            result: None,
        };
        storage
            .record_assessment(&record)
            .await
            .expect("first insert succeeds");
        let mut duplicate = record.clone();
        duplicate.target = "http://127.0.0.1/second".to_string();
        assert!(storage.record_assessment(&duplicate).await.is_err());
        let stored = storage
            .get_assessment("fixed-id")
            .await
            .expect("lookup succeeds")
            .expect("original remains present");
        assert_eq!(stored.target, record.target);
    }

    #[tokio::test]
    async fn migration_preserves_assessments_written_with_the_original_schema() {
        let temp = TempDir::new();
        let path = temp.database("legacy.sqlite");
        let mut connection = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .expect("legacy SQLite file opens");
        sqlx::raw_sql(include_str!("../migrations/0001_init.sql"))
            .execute(&mut connection)
            .await
            .expect("original schema applies");
        sqlx::query(
            "INSERT INTO assessments (id, module_id, target, status, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind("legacy-assessment")
        .bind("web_security")
        .bind("http://127.0.0.1/")
        .bind("recorded")
        .bind(Utc::now().to_rfc3339())
        .execute(&mut connection)
        .await
        .expect("legacy row inserted");
        connection.close().await.expect("legacy connection closes");

        let storage = Storage::connect(&path)
            .await
            .expect("new migration upgrades legacy database");
        let legacy = storage
            .get_assessment("legacy-assessment")
            .await
            .expect("legacy row reads")
            .expect("legacy row preserved");
        assert!(legacy.report.is_none());
        assert!(legacy.result.is_none());
    }

    #[tokio::test]
    async fn corrupt_database_returns_storage_error() {
        let temp = TempDir::new();
        let path = temp.database("corrupt.sqlite");
        fs::write(&path, b"not a sqlite database").expect("corrupt fixture written");
        assert!(matches!(
            Storage::connect(&path).await,
            Err(SilberError::Storage(_))
        ));
    }
}
