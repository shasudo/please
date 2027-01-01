//! macOS-first system information (Phase 1).
//!
//! v0.1 targets macOS only. Detection is runtime-checked so the same
//! contracts can later gate Linux/Windows as Unsupported instead of
//! silently misbehaving. No new dependencies: pure std file I/O.

/// Operating system the daemon is running on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Unsupported,
}

/// Versioned OS identity for audit logs and compatibility checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsInfo {
    pub platform: Platform,
    pub release: String,
    pub arch: &'static str,
}

impl OsInfo {
    /// Detect the current OS. Cheap enough to call rarely; cache at the call site.
    pub fn current() -> Self {
        let platform = match std::env::consts::OS {
            "macos" => Platform::MacOs,
            _ => Platform::Unsupported,
        };
        let release = match platform {
            Platform::MacOs => macos_release().unwrap_or_else(|| "unknown".to_string()),
            Platform::Unsupported => "unknown".to_string(),
        };
        Self {
            platform,
            release,
            arch: std::env::consts::ARCH,
        }
    }

    pub fn is_supported(&self) -> bool {
        self.platform == Platform::MacOs
    }
}

/// macOS product version from the system plist (no process spawn, no deps).
fn macos_release() -> Option<String> {
    let plist = std::fs::read_to_string(
        "/System/Library/CoreServices/SystemVersion.plist",
    )
    .ok()?;
    parse_product_version(&plist)
}

/// Minimal plist scan: value of the `<string>` following `<key>ProductVersion</key>`.
fn parse_product_version(plist: &str) -> Option<String> {
    let key = "<key>ProductVersion</key>";
    let at = plist.find(key)?;
    let after = &plist[at + key.len()..];
    let open = "<string>";
    let start = after.find(open)? + open.len();
    let end = after[start..].find("</string>")?;
    Some(after[start..start + end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_reports_macos_on_this_machine() {
        let info = OsInfo::current();
        assert_eq!(info.platform, Platform::MacOs);
        assert!(info.is_supported());
        assert!(!info.release.is_empty());
        assert_eq!(info.arch, std::env::consts::ARCH);
    }

    #[test]
    fn malformed_plist_yields_none() {
        assert_eq!(parse_product_version("not a plist"), None);
        assert_eq!(
            parse_product_version("<key>ProductVersion</key>"),
            None
        );
    }

    #[test]
    fn parses_product_version() {
        let plist = "<key>ProductVersion</key>\n<string>27.3.1</string>";
        assert_eq!(parse_product_version(plist).as_deref(), Some("27.3.1"));
    }
}
