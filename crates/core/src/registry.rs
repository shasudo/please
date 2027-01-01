//! Capability registry: the single source of truth for what PLEASE can do.
//!
//! Every operation the daemon exposes — read-only or mutating — is described
//! here first: its name, the permissions it needs, its risk level, and the
//! platforms it runs on. Adapters and interfaces (MCP, CLI, REST) share these
//! contracts, so the core never needs to understand an adapter's internals.
//!
//! # Example
//!
//! ```
//! use please_core::registry::{Capability, CapabilityRegistry};
//! use please_core::{Platform, RiskLevel};
//!
//! let mut registry = CapabilityRegistry::new();
//! registry.register(
//!     Capability::new(
//!         "system.info",
//!         "Inspect OS version, architecture, and permissions.",
//!         vec![please_core::registry::PermissionScope::SystemRead],
//!         RiskLevel::ReadOnly,
//!         vec![Platform::MacOs],
//!     )
//!     .unwrap(),
//! )
//! .unwrap();
//!
//! assert_eq!(registry.len(), 1);
//! assert!(registry.get("system.info").is_some());
//! ```

use std::collections::HashMap;

use crate::system::Platform;
use crate::RiskLevel;

/// Granular permission scope, from the security model.
///
/// Scopes serialize to their dotted form (`system.read`) in audit logs and
/// policy files, so renaming a variant must keep [`PermissionScope::as_str`]
/// stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionScope {
    SystemRead,
    SystemModify,
    FilesystemRead,
    FilesystemWrite,
    ProcessRead,
    ProcessManage,
    TerminalExec,
    PackageInstall,
    ApplicationLaunch,
    ApplicationControl,
    DesktopCapture,
    DesktopControl,
    NetworkRead,
    NetworkManage,
    SecurityManage,
}

impl PermissionScope {
    /// Stable dotted identifier used in logs and policy files.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemRead => "system.read",
            Self::SystemModify => "system.modify",
            Self::FilesystemRead => "filesystem.read",
            Self::FilesystemWrite => "filesystem.write",
            Self::ProcessRead => "process.read",
            Self::ProcessManage => "process.manage",
            Self::TerminalExec => "terminal.exec",
            Self::PackageInstall => "package.install",
            Self::ApplicationLaunch => "application.launch",
            Self::ApplicationControl => "application.control",
            Self::DesktopCapture => "desktop.capture",
            Self::DesktopControl => "desktop.control",
            Self::NetworkRead => "network.read",
            Self::NetworkManage => "network.manage",
            Self::SecurityManage => "security.manage",
        }
    }
}

/// A single operation PLEASE can perform, described for agents and auditors.
///
/// Input/output schemas and verification live with the operation
/// implementation; the registry records the contract the security engine
/// enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    name: String,
    description: String,
    required_permissions: Vec<PermissionScope>,
    risk: RiskLevel,
    platforms: Vec<Platform>,
}

impl Capability {
    /// Describe a capability. The name must be namespaced lowercase
    /// (`system.info`): it is the stable key agents and logs use.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidName`] when the name is empty,
    /// unnamespaced, or contains characters outside `[a-z0-9.-]`.
    pub fn new(
        name: &str,
        description: &str,
        required_permissions: Vec<PermissionScope>,
        risk: RiskLevel,
        platforms: Vec<Platform>,
    ) -> Result<Self, RegistryError> {
        validate_name(name)?;
        Ok(Self {
            name: name.to_string(),
            description: description.to_string(),
            required_permissions,
            risk,
            platforms,
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    #[must_use]
    pub fn required_permissions(&self) -> &[PermissionScope] {
        &self.required_permissions
    }

    #[must_use]
    pub fn risk(&self) -> RiskLevel {
        self.risk
    }

    /// Platforms this capability is implemented for.
    #[must_use]
    pub fn platforms(&self) -> &[Platform] {
        &self.platforms
    }

    /// Whether this capability may run on the given platform.
    #[must_use]
    pub fn supports(&self, platform: Platform) -> bool {
        self.platforms.contains(&platform)
    }
}

/// Failure modes for registry writes and lookups.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// A capability with this name is already registered.
    #[error("capability `{name}` is already registered")]
    Duplicate { name: String },
    /// The capability name breaks the naming contract.
    #[error("invalid capability name `{name}`: {reason}")]
    InvalidName { name: String, reason: &'static str },
    /// No capability is registered under this name.
    #[error("unknown capability `{name}`")]
    Unknown { name: String },
}

/// The set of capabilities this daemon build exposes.
#[derive(Debug, Default)]
pub struct CapabilityRegistry {
    capabilities: HashMap<String, Capability>,
}

impl CapabilityRegistry {
    /// An empty registry. The daemon populates it at startup from compiled-in
    /// capabilities and adapter SDK registrations.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a capability. Names are unique: re-registering is an error, not
    /// an overwrite, so two adapters cannot silently shadow each other.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Duplicate`] when `capability.name()` exists.
    pub fn register(&mut self, capability: Capability) -> Result<(), RegistryError> {
        let name = capability.name().to_string();
        if self.capabilities.contains_key(&name) {
            return Err(RegistryError::Duplicate { name });
        }
        self.capabilities.insert(name, capability);
        Ok(())
    }

    /// Look up a capability by its namespaced name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Capability> {
        self.capabilities.get(name)
    }

    /// Look up a capability, or report it as unknown for structured errors.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::Unknown`] when `name` is not registered.
    pub fn require(&self, name: &str) -> Result<&Capability, RegistryError> {
        self.capabilities
            .get(name)
            .ok_or_else(|| RegistryError::Unknown {
                name: name.to_string(),
            })
    }

    /// All registered capabilities, in name order for stable output.
    #[must_use]
    pub fn list(&self) -> Vec<&Capability> {
        let mut all: Vec<&Capability> = self.capabilities.values().collect();
        all.sort_by(|a, b| a.name().cmp(b.name()));
        all
    }

    /// Capabilities implemented for `platform`, in name order.
    #[must_use]
    pub fn supported_for(&self, platform: Platform) -> Vec<&Capability> {
        let mut supported: Vec<&Capability> = self
            .capabilities
            .values()
            .filter(|c| c.supports(platform))
            .collect();
        supported.sort_by(|a, b| a.name().cmp(b.name()));
        supported
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }
}

/// Names are stable keys: lowercase, namespaced, `[a-z0-9.-]`.
fn validate_name(name: &str) -> Result<(), RegistryError> {
    let invalid = |reason: &'static str| RegistryError::InvalidName {
        name: name.to_string(),
        reason,
    };
    if name.is_empty() {
        return Err(invalid("name must not be empty"));
    }
    if !name.contains('.') {
        return Err(invalid("name must be namespaced, e.g. `system.info`"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        return Err(invalid("name must match `[a-z0-9.-]`"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system_info() -> Capability {
        Capability::new(
            "system.info",
            "Inspect OS version, architecture, and permissions.",
            vec![PermissionScope::SystemRead],
            RiskLevel::ReadOnly,
            vec![Platform::MacOs],
        )
        .unwrap()
    }

    #[test]
    fn register_and_look_up() {
        let mut registry = CapabilityRegistry::new();
        assert!(registry.is_empty());
        registry.register(system_info()).unwrap();
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.require("system.info").unwrap(), &system_info());
    }

    #[test]
    fn duplicate_registration_is_rejected() {
        let mut registry = CapabilityRegistry::new();
        registry.register(system_info()).unwrap();
        let err = registry.register(system_info()).unwrap_err();
        assert_eq!(
            err,
            RegistryError::Duplicate {
                name: "system.info".to_string()
            }
        );
    }

    #[test]
    fn unknown_lookup_reports_name() {
        let registry = CapabilityRegistry::new();
        assert_eq!(registry.get("nope.missing"), None);
        assert_eq!(
            registry.require("nope.missing").unwrap_err(),
            RegistryError::Unknown {
                name: "nope.missing".to_string()
            }
        );
    }

    #[test]
    fn invalid_names_are_rejected() {
        for bad in [
            "",
            "systeminfo",
            "System.info",
            "system info",
            "system_info",
        ] {
            assert!(
                Capability::new(bad, "d", vec![], RiskLevel::ReadOnly, vec![]).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn supported_for_filters_platforms() {
        let mut registry = CapabilityRegistry::new();
        registry.register(system_info()).unwrap();
        assert_eq!(registry.supported_for(Platform::MacOs).len(), 1);
        assert!(registry.supported_for(Platform::Unsupported).is_empty());
    }

    #[test]
    fn permission_scopes_have_stable_identifiers() {
        assert_eq!(PermissionScope::SystemRead.as_str(), "system.read");
        assert_eq!(
            PermissionScope::ApplicationControl.as_str(),
            "application.control"
        );
        assert_eq!(PermissionScope::SecurityManage.as_str(), "security.manage");
        assert_eq!(PermissionScope::TerminalExec.as_str(), "terminal.exec");
    }
}
