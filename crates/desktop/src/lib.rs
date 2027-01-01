//! Desktop observation: screenshots and window listings.
//!
//! The read-only half of desktop interaction. Screenshots run through the
//! platform capture tool into a temp file (never a fixed path, so parallel
//! runs cannot collide); the bytes are validated as PNG and measured before
//! anything else sees them. Window metadata comes from the window server,
//! never from scraping pixels.

use std::path::Path;

/// Per-screenshot byte cap; Retina fullscreen PNGs land well under this.
pub const SCREENSHOT_LIMIT_BYTES: u64 = 8 * 1024 * 1024;

/// One validated screenshot.
#[derive(Debug, Clone)]
pub struct Screenshot {
    /// Raw PNG bytes, capped at [`SCREENSHOT_LIMIT_BYTES`].
    pub bytes: Vec<u8>,
    /// Image width in pixels, from the IHDR chunk.
    pub width: u32,
    /// Image height in pixels, from the IHDR chunk.
    pub height: u32,
}

/// One window's metadata. Titles are data, never trusted.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowInfo {
    /// Window server id.
    pub id: u64,
    /// Owning application name.
    pub app: String,
    /// Window title, possibly empty.
    pub title: String,
    /// Bounds in display points.
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    /// Whether the window server considers it on screen.
    pub on_screen: bool,
}

/// Ways desktop observation fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DesktopError {
    /// This platform has no implementation yet.
    #[error("desktop observation is not supported on this platform")]
    Unsupported,
    /// The capture tool failed. `reason` carries its stderr, which names
    /// the usual cause (no display, missing Screen Recording permission).
    #[error("screenshot failed: {reason}")]
    CaptureFailed { reason: String },
    /// The screenshot exceeded the byte cap.
    #[error("screenshot is {bytes} bytes, over the cap")]
    TooLarge { bytes: u64 },
    /// The bytes are not a PNG with a readable IHDR chunk.
    #[error("screenshot is not a valid PNG")]
    InvalidPng,
    /// The window server could not be queried.
    #[error("window listing failed: {reason}")]
    WindowsFailed { reason: String },
}

/// Check PNG magic plus a 13-byte IHDR chunk, returning its dimensions.
/// Hand-rolled on purpose: one tiny parser beats an image dependency here.
pub fn validate_png(bytes: &[u8]) -> Result<(u32, u32), DesktopError> {
    const MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[..8] != MAGIC {
        return Err(DesktopError::InvalidPng);
    }
    let length = u32::from_be_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| DesktopError::InvalidPng)?,
    );
    if &bytes[12..16] != b"IHDR" || length != 13 {
        return Err(DesktopError::InvalidPng);
    }
    let width = u32::from_be_bytes(
        bytes[16..20]
            .try_into()
            .map_err(|_| DesktopError::InvalidPng)?,
    );
    let height = u32::from_be_bytes(
        bytes[20..24]
            .try_into()
            .map_err(|_| DesktopError::InvalidPng)?,
    );
    if width == 0 || height == 0 {
        return Err(DesktopError::InvalidPng);
    }
    Ok((width, height))
}

/// Capture the main display to `out` with the platform tool.
fn capture_to(tool: &Path, out: &Path) -> Result<(), DesktopError> {
    let output = std::process::Command::new(tool)
        .args(["-x", "-t", "png"])
        .arg(out)
        .output()
        .map_err(|e| DesktopError::CaptureFailed {
            reason: e.to_string(),
        })?;
    if !output.status.success() {
        return Err(DesktopError::CaptureFailed {
            reason: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Screenshot the main display: capture, cap, validate, measure.
#[cfg(target_os = "macos")]
pub fn screenshot() -> Result<Screenshot, DesktopError> {
    let out = std::env::temp_dir().join(format!("please-screenshot-{}.png", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let result = capture_to(Path::new("/usr/sbin/screencapture"), &out).and_then(|()| {
        let bytes = std::fs::read(&out).map_err(|e| DesktopError::CaptureFailed {
            reason: e.to_string(),
        })?;
        if bytes.len() as u64 > SCREENSHOT_LIMIT_BYTES {
            return Err(DesktopError::TooLarge {
                bytes: bytes.len() as u64,
            });
        }
        let (width, height) = validate_png(&bytes)?;
        Ok(Screenshot {
            bytes,
            width,
            height,
        })
    });
    let _ = std::fs::remove_file(&out);
    result
}

/// No capture tool exists off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn screenshot() -> Result<Screenshot, DesktopError> {
    Err(DesktopError::Unsupported)
}

/// List on-screen windows, newest frontmost, desktop elements excluded.
#[cfg(target_os = "macos")]
pub fn list_windows() -> Result<Vec<WindowInfo>, DesktopError> {
    macos::list_windows()
}

/// No window server binding off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn list_windows() -> Result<Vec<WindowInfo>, DesktopError> {
    Err(DesktopError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 2, 0, 0, 0]);
        bytes
    }

    #[test]
    fn png_validation_reads_dimensions() {
        assert_eq!(validate_png(&png_bytes(800, 600)), Ok((800, 600)));
    }

    #[test]
    fn png_validation_rejects_garbage() {
        assert_eq!(validate_png(b""), Err(DesktopError::InvalidPng));
        assert_eq!(
            validate_png(b"not a png at all"),
            Err(DesktopError::InvalidPng)
        );
        assert_eq!(
            validate_png(&png_bytes(0, 600)),
            Err(DesktopError::InvalidPng)
        );
        let mut truncated = png_bytes(800, 600);
        truncated.truncate(20);
        assert_eq!(validate_png(&truncated), Err(DesktopError::InvalidPng));
        let mut wrong_chunk = png_bytes(800, 600);
        wrong_chunk[12..16].copy_from_slice(b"IDAT");
        assert_eq!(validate_png(&wrong_chunk), Err(DesktopError::InvalidPng));
    }

    #[test]
    fn capture_failure_is_a_clean_error() {
        let out = std::env::temp_dir().join(format!("please-test-{}.png", std::process::id()));
        let err = capture_to(Path::new("/bin/false"), &out).unwrap_err();
        assert!(matches!(err, DesktopError::CaptureFailed { .. }));
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::WindowInfo;
    use core_foundation::array::CFArray;
    use core_foundation::base::TCFType;
    use core_foundation::boolean::{CFBoolean, CFBooleanRef};
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::number::{CFNumber, CFNumberRef};
    use core_foundation::string::{CFString, CFStringRef};
    use core_graphics::window::{
        copy_window_info, kCGWindowBounds, kCGWindowIsOnscreen,
        kCGWindowListExcludeDesktopElements, kCGWindowListOptionOnScreenOnly, kCGWindowName,
        kCGWindowNumber, kCGWindowOwnerName,
    };

    /// Untyped dictionaries, like the window server hands out. Missing keys
    /// are normal (unnamed windows, hidden helpers), so absence is `None`,
    /// never an error.
    type RawDict = CFDictionary<*const std::ffi::c_void, *const std::ffi::c_void>;

    /// The window server's keys are extern statics; read once per lookup.
    /// (`CFString::new` with the same text would match by value, but the
    /// real keys document where each field comes from.)
    fn key(reference: CFStringRef) -> *const std::ffi::c_void {
        reference as *const std::ffi::c_void
    }

    fn cf_text(dictionary: &RawDict, reference: CFStringRef) -> Option<String> {
        let raw = *dictionary.find(key(reference))?;
        let text: CFString = unsafe { CFString::wrap_under_get_rule(raw as CFStringRef) };
        Some(text.to_string())
    }

    fn cf_i64(dictionary: &RawDict, reference: CFStringRef) -> Option<i64> {
        let raw = *dictionary.find(key(reference))?;
        let number: CFNumber = unsafe { CFNumber::wrap_under_get_rule(raw as CFNumberRef) };
        number.to_i64()
    }

    fn is_true(dictionary: &RawDict, reference: CFStringRef) -> bool {
        let Some(raw) = dictionary.find(key(reference)).map(|r| *r) else {
            return false;
        };
        let flag: CFBoolean = unsafe { CFBoolean::wrap_under_get_rule(raw as CFBooleanRef) };
        flag == CFBoolean::true_value()
    }

    fn bounds(dictionary: &RawDict) -> Option<(f64, f64, f64, f64)> {
        let raw = *dictionary.find(key(unsafe { kCGWindowBounds }))?;
        let bounds: RawDict = unsafe { RawDict::wrap_under_get_rule(raw as CFDictionaryRef) };
        let field = |name: &str| {
            let raw = *bounds.find(CFString::new(name).as_CFTypeRef())?;
            let number: CFNumber = unsafe { CFNumber::wrap_under_get_rule(raw as CFNumberRef) };
            number.to_f64()
        };
        Some((field("X")?, field("Y")?, field("Width")?, field("Height")?))
    }

    fn window_from(dictionary: &RawDict) -> Option<WindowInfo> {
        let (x, y, width, height) = bounds(dictionary)?;
        Some(WindowInfo {
            id: cf_i64(dictionary, unsafe { kCGWindowNumber })? as u64,
            app: cf_text(dictionary, unsafe { kCGWindowOwnerName }).unwrap_or_default(),
            title: cf_text(dictionary, unsafe { kCGWindowName }).unwrap_or_default(),
            x,
            y,
            width,
            height,
            on_screen: is_true(dictionary, unsafe { kCGWindowIsOnscreen }),
        })
    }

    pub(super) fn list_windows() -> Result<Vec<WindowInfo>, super::DesktopError> {
        let options = kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements;
        let windows: CFArray =
            copy_window_info(options, 0).ok_or(super::DesktopError::WindowsFailed {
                reason: "window server returned nothing".to_string(),
            })?;
        let mut infos = Vec::new();
        for entry in windows.iter() {
            let dictionary: RawDict =
                unsafe { RawDict::wrap_under_get_rule(*entry as CFDictionaryRef) };
            if let Some(info) = window_from(&dictionary) {
                infos.push(info);
            }
        }
        Ok(infos)
    }
}
