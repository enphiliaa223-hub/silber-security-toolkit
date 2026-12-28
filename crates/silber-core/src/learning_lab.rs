//! Read-only Learning Lab module: defensive cybersecurity education.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use silber_common::{ModuleId, Result, SilberError};

use crate::{ModuleDescriptor, ModuleStatus, SecurityModule};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lesson {
    pub title: String,
    pub level: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabReport {
    pub generated_at: String,
    pub lessons: Vec<Lesson>,
}

pub struct LearningLabModule;

impl SecurityModule for LearningLabModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: ModuleId::LearningLab,
            name: "Security Learning Lab",
            summary: "Defensive cybersecurity lessons",
            status: ModuleStatus::PendingImplementation,
        }
    }
    fn execute(&self, _target: &str) -> Result<String> {
        let report = LabReport {
            generated_at: Utc::now().to_rfc3339(),
            lessons: vec![Lesson {
                title: "Cybersecurity Fundamentals".into(),
                level: "Beginner".into(),
                summary: "Core concepts".into(),
            }],
        };
        serde_json::to_string_pretty(&report).map_err(|e| SilberError::Config(format!("{e}")))
    }
}
