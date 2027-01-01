//! Application adapter SDK contracts: identity, detection, actions, verification.
//!
//! The core daemon owns safe execution; adapters own application knowledge.
//! An adapter never executes anything itself — it reports what is installed,
//! how to ask the application to act, and how to recognize the result, while
//! the daemon authorizes, runs, verifies, and audits. Adding an application
//! means implementing [`Adapter`], never touching the core.

pub mod vscode;

use std::path::PathBuf;

/// One installed application an adapter knows how to drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    /// Adapter that owns this app, e.g. `vscode`.
    pub adapter_id: String,
    /// Human name, e.g. `Visual Studio Code`.
    pub name: String,
    /// Application version when cheaply known.
    pub version: Option<String>,
    /// Application bundle or binary directory.
    pub path: PathBuf,
    /// Command-line entry point, when one exists.
    pub cli: Option<PathBuf>,
}

/// What an application adapter promises. Object-safe so registries can hold
/// many adapters behind one trait.
pub trait Adapter: Send + Sync {
    /// Stable id used in logs and configs, e.g. `vscode`.
    fn id(&self) -> &'static str;
    /// Human name for messages.
    fn display_name(&self) -> &'static str;
    /// Adapter implementation version, not the application version.
    fn adapter_version(&self) -> &'static str;
    /// Platforms this adapter knows how to drive.
    fn supported_platforms(&self) -> Vec<please_core::Platform>;
    /// The installed application, or `None` when it is absent. Must be
    /// cheap and side-effect free apart from reading the filesystem and, at
    /// most, one short version probe.
    fn detect(&self) -> Option<InstalledApp>;
}

/// How adapter work fails. Execution failures (spawn, timeout) come from the
/// daemon's own error types; these cover adapter-level outcomes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdapterError {
    /// The application is not installed.
    #[error("application not installed for adapter {adapter}")]
    NotInstalled { adapter: String },
    /// The application refused to act.
    #[error("application action failed: {reason}")]
    LaunchFailed { reason: String },
    /// This adapter does not drive the current platform.
    #[error("adapter {adapter} is not supported on this platform")]
    UnsupportedPlatform { adapter: String },
}

/// The known adapters, by id. Detection order is registration order.
#[derive(Default)]
pub struct AdapterRegistry {
    adapters: Vec<Box<dyn Adapter>>,
}

impl AdapterRegistry {
    /// Empty registry; callers register what they ship.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one adapter. Duplicate ids are rejected: two owners for one
    /// application would make detection ambiguous.
    pub fn register(&mut self, adapter: Box<dyn Adapter>) -> Result<(), String> {
        if self.adapters.iter().any(|a| a.id() == adapter.id()) {
            return Err(format!("adapter `{}` is already registered", adapter.id()));
        }
        self.adapters.push(adapter);
        Ok(())
    }

    /// Look up an adapter by id.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&dyn Adapter> {
        self.adapters
            .iter()
            .find(|adapter| adapter.id() == id)
            .map(AsRef::as_ref)
    }

    /// Registered adapter ids, in order.
    #[must_use]
    pub fn ids(&self) -> Vec<&str> {
        self.adapters.iter().map(|a| a.id()).collect()
    }

    /// Run every adapter's detection, skipping the absent.
    #[must_use]
    pub fn detect_all(&self) -> Vec<InstalledApp> {
        self.adapters.iter().filter_map(|a| a.detect()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Present;
    struct Absent;

    impl Adapter for Present {
        fn id(&self) -> &'static str {
            "present"
        }

        fn display_name(&self) -> &'static str {
            "Present App"
        }

        fn adapter_version(&self) -> &'static str {
            "0.1.0"
        }

        fn supported_platforms(&self) -> Vec<please_core::Platform> {
            vec![please_core::Platform::MacOs]
        }

        fn detect(&self) -> Option<InstalledApp> {
            Some(InstalledApp {
                adapter_id: self.id().to_string(),
                name: self.display_name().to_string(),
                version: None,
                path: PathBuf::from("/Applications/Present.app"),
                cli: None,
            })
        }
    }

    impl Adapter for Absent {
        fn id(&self) -> &'static str {
            "absent"
        }

        fn display_name(&self) -> &'static str {
            "Absent App"
        }

        fn adapter_version(&self) -> &'static str {
            "0.1.0"
        }

        fn supported_platforms(&self) -> Vec<please_core::Platform> {
            vec![]
        }

        fn detect(&self) -> Option<InstalledApp> {
            None
        }
    }

    #[test]
    fn registry_rejects_duplicates_and_skips_absent() {
        let mut registry = AdapterRegistry::new();
        registry.register(Box::new(Present)).unwrap();
        registry.register(Box::new(Absent)).unwrap();
        assert!(registry.register(Box::new(Present)).is_err());
        assert_eq!(registry.ids(), vec!["present", "absent"]);
        assert!(registry.get("nope").is_none());
        let found = registry.detect_all();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].adapter_id, "present");
    }
}
