//! SQLite persistence layer for SILBER using SQLx.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use silber_common::{Result, SilberError};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;

/// Persisted assessment record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssessmentRecord {
    pub id: String,
    pub module_id: String,
    pub target: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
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

        let url = if is_memory {
            "sqlite::memory:".to_string()
        } else {
            format!("sqlite://{}", db_path.display())
        };

        let options = SqliteConnectOptions::from_str(&url)
            .map_err(|e| SilberError::Storage(e.to_string()))?
            .create_if_missing(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| SilberError::Storage(e.to_string()))?;

        Ok(Self { pool })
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
        sqlx::query(
            "INSERT INTO assessments (id, module_id, target, status, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&record.id)
        .bind(&record.module_id)
        .bind(&record.target)
        .bind(&record.status)
        .bind(record.created_at.to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(|e| SilberError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists recent assessment records.
    pub async fn list_assessments(&self, limit: i64) -> Result<Vec<AssessmentRecord>> {
        let rows = sqlx::query(
            "SELECT id, module_id, target, status, created_at
             FROM assessments ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| SilberError::Storage(e.to_string()))?;

        let mut results = Vec::with_capacity(rows.len());
        for row in rows {
            let ts_str: String = row.get("created_at");
            let created_at = DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| SilberError::Storage(e.to_string()))?;
            results.push(AssessmentRecord {
                id: row.get("id"),
                module_id: row.get("module_id"),
                target: row.get("target"),
                status: row.get("status"),
                created_at,
            });
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn settings_and_assessments_roundtrip_in_memory() {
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
    }
}
