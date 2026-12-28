//! Core module registry and shared security assessment interfaces for SILBER.

pub mod info_gathering;
pub mod learning_lab;
pub mod network;
pub mod reporting;
pub mod system;
pub mod vulnerability_assessment;
pub mod web;

use info_gathering::InformationGatheringModule;
use learning_lab::LearningLabModule;
use network::NetworkSecurityModule;
use serde::{Deserialize, Serialize};
use silber_common::{ModuleId, Result, SilberError};
use system::SystemSecurityModule;
use vulnerability_assessment::VulnerabilityAssessmentModule;
use web::WebSecurityModule;

/// Implementation readiness of a security module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleStatus {
    Ready,
    Partial,
    PendingImplementation,
}

/// Metadata describing a registered SILBER security module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDescriptor {
    pub id: ModuleId,
    pub name: &'static str,
    pub summary: &'static str,
    pub status: ModuleStatus,
}

/// Trait implemented by all SILBER security modules.
pub trait SecurityModule: Send + Sync {
    fn descriptor(&self) -> ModuleDescriptor;

    fn execute(&self, _target: &str) -> Result<String> {
        Err(SilberError::NotImplemented(
            self.descriptor().name.to_string(),
        ))
    }
}

/// Central registry of SILBER security modules.
pub struct ModuleRegistry {
    modules: Vec<Box<dyn SecurityModule>>,
}

impl ModuleRegistry {
    /// Builds the default registry with all six core SILBER modules.
    pub fn with_defaults() -> Self {
        let modules: Vec<Box<dyn SecurityModule>> = vec![
            Box::new(SystemSecurityModule),
            Box::new(WebSecurityModule),
            Box::new(NetworkSecurityModule),
            Box::new(InformationGatheringModule),
            Box::new(VulnerabilityAssessmentModule),
            Box::new(LearningLabModule),
        ];
        Self { modules }
    }

    pub fn list(&self) -> Vec<ModuleDescriptor> {
        self.modules.iter().map(|m| m.descriptor()).collect()
    }

    pub fn get(&self, id: ModuleId) -> Option<&dyn SecurityModule> {
        self.modules
            .iter()
            .find(|m| m.descriptor().id == id)
            .map(|m| m.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_marks_implemented_modules_ready_and_keeps_others_pending() {
        let registry = ModuleRegistry::with_defaults();
        let list = registry.list();
        assert_eq!(list.len(), 6);
        for m in &list {
            let expected = match m.id {
                ModuleId::SystemSecurity | ModuleId::WebSecurity | ModuleId::NetworkSecurity => {
                    ModuleStatus::Ready
                }
                ModuleId::InformationGathering => ModuleStatus::Ready,
                ModuleId::VulnerabilityAssessment => ModuleStatus::Ready,
                ModuleId::LearningLab => ModuleStatus::PendingImplementation,
            };
            assert_eq!(m.status, expected);
        }

        let web = registry.get(ModuleId::WebSecurity).expect("web module");
        assert_eq!(web.descriptor().status, ModuleStatus::Ready);
        let err = web.execute("ftp://example.com").unwrap_err();
        assert!(matches!(err, SilberError::Validation(_)));

        let net = registry
            .get(ModuleId::NetworkSecurity)
            .expect("network module");
        assert_eq!(net.descriptor().status, ModuleStatus::Ready);
        let err = net.execute("").unwrap_err();
        assert!(matches!(err, SilberError::Validation(_)));

        let info = registry
            .get(ModuleId::InformationGathering)
            .expect("info gathering module");
        assert_eq!(info.descriptor().status, ModuleStatus::Ready);
        let err = info.execute("").unwrap_err();
        assert!(matches!(err, SilberError::Validation(_)));

        let va = registry
            .get(ModuleId::VulnerabilityAssessment)
            .expect("VA module");
        assert_eq!(va.descriptor().status, ModuleStatus::Ready);
        let err = va.execute("").unwrap_err();
        assert!(matches!(err, SilberError::Validation(_)));

        let system = registry
            .get(ModuleId::SystemSecurity)
            .expect("system module");
        assert_eq!(system.descriptor().status, ModuleStatus::Ready);
        assert!(system.execute("info").unwrap().contains("arch"));
    }
}
