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

/// Which mouse button a click presses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
}

/// Modifier keys held during a key press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modifier {
    Cmd,
    Shift,
    Alt,
    Ctrl,
}

/// One pressable key: a printable character, or a named non-printable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedKey {
    Char(char),
    Enter,
    Tab,
    Space,
    Delete,
    ForwardDelete,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Function(u8),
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
    /// The process is not trusted for accessibility control. Grant it under
    /// System Settings > Privacy & Security > Accessibility, then retry.
    #[error(
        "not trusted for accessibility control (enable under Privacy & Security > Accessibility)"
    )]
    NotTrusted,
    /// A control event could not be built or posted.
    #[error("control failed: {reason}")]
    ControlFailed { reason: String },
    /// No such key name. Single characters type literally; anything else
    /// must be a documented name (`enter`, `escape`, `f5`, ...).
    #[error("unknown key: {name}")]
    UnknownKey { name: String },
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

/// Parse a key name: one character types literally, otherwise a documented
/// name, case-insensitive (`enter`, `escape`, `tab`, `space`, `delete`,
/// `fwddelete`, arrows, `home`, `end`, `pageup`, `pagedown`, `f1`-`f12`).
pub fn parse_key(name: &str) -> Result<NamedKey, DesktopError> {
    let mut chars = name.chars();
    if let (Some(first), None) = (chars.next(), chars.next()) {
        return Ok(NamedKey::Char(first));
    }
    match name.to_lowercase().as_str() {
        "enter" | "return" => Ok(NamedKey::Enter),
        "tab" => Ok(NamedKey::Tab),
        "space" => Ok(NamedKey::Space),
        "delete" | "backspace" => Ok(NamedKey::Delete),
        "fwddelete" | "forwarddelete" => Ok(NamedKey::ForwardDelete),
        "escape" | "esc" => Ok(NamedKey::Escape),
        "up" => Ok(NamedKey::Up),
        "down" => Ok(NamedKey::Down),
        "left" => Ok(NamedKey::Left),
        "right" => Ok(NamedKey::Right),
        "home" => Ok(NamedKey::Home),
        "end" => Ok(NamedKey::End),
        "pageup" => Ok(NamedKey::PageUp),
        "pagedown" => Ok(NamedKey::PageDown),
        _ => {
            let lower = name.to_lowercase();
            if let Some(number) = lower.strip_prefix('f') {
                if let Ok(n @ 1..=12) = number.parse::<u8>() {
                    return Ok(NamedKey::Function(n));
                }
            }
            Err(DesktopError::UnknownKey {
                name: name.to_string(),
            })
        }
    }
}

/// Read the cursor position in display points.
#[cfg(target_os = "macos")]
pub fn mouse_position() -> Result<(f64, f64), DesktopError> {
    macos::mouse_position()
}

/// No cursor off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn mouse_position() -> Result<(f64, f64), DesktopError> {
    Err(DesktopError::Unsupported)
}

/// Move to (`x`, `y`) and click, returning the measured cursor position
/// afterwards so the caller can verify the pointer actually arrived.
#[cfg(target_os = "macos")]
pub fn mouse_click(x: f64, y: f64, button: MouseButton) -> Result<(f64, f64), DesktopError> {
    macos::mouse_click(x, y, button)
}

/// No clicking off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn mouse_click(_x: f64, _y: f64, _button: MouseButton) -> Result<(f64, f64), DesktopError> {
    Err(DesktopError::Unsupported)
}

/// Type text into the focused application as Unicode, without a shell.
#[cfg(target_os = "macos")]
pub fn type_text(text: &str) -> Result<(), DesktopError> {
    macos::type_text(text)
}

/// No typing off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn type_text(_text: &str) -> Result<(), DesktopError> {
    Err(DesktopError::Unsupported)
}

/// Press one key with modifiers held (empty for none).
#[cfg(target_os = "macos")]
pub fn press_key(key: NamedKey, modifiers: &[Modifier]) -> Result<(), DesktopError> {
    macos::press_key(key, modifiers)
}

/// No keys off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn press_key(_key: NamedKey, _modifiers: &[Modifier]) -> Result<(), DesktopError> {
    Err(DesktopError::Unsupported)
}

/// Scroll (`dx` right, `dy` down) in lines at the cursor.
#[cfg(target_os = "macos")]
pub fn scroll(dx: i32, dy: i32) -> Result<(), DesktopError> {
    macos::scroll(dx, dy)
}

/// No scrolling off macOS yet.
#[cfg(not(target_os = "macos"))]
pub fn scroll(_dx: i32, _dy: i32) -> Result<(), DesktopError> {
    Err(DesktopError::Unsupported)
}

/// Parse a modifier name, case-insensitive (`cmd`, `shift`, `alt`/`option`,
/// `ctrl`/`control`).
pub fn parse_modifier(name: &str) -> Result<Modifier, DesktopError> {
    match name.to_lowercase().as_str() {
        "cmd" | "command" => Ok(Modifier::Cmd),
        "shift" => Ok(Modifier::Shift),
        "alt" | "option" => Ok(Modifier::Alt),
        "ctrl" | "control" => Ok(Modifier::Ctrl),
        _ => Err(DesktopError::UnknownKey {
            name: name.to_string(),
        }),
    }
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

    #[test]
    fn key_names_parse() {
        assert_eq!(parse_key("c"), Ok(NamedKey::Char('c')));
        assert_eq!(parse_key("Enter"), Ok(NamedKey::Enter));
        assert_eq!(parse_key("ESC"), Ok(NamedKey::Escape));
        assert_eq!(parse_key("f5"), Ok(NamedKey::Function(5)));
        assert_eq!(parse_key("F12"), Ok(NamedKey::Function(12)));
        assert!(matches!(
            parse_key("f13"),
            Err(DesktopError::UnknownKey { .. })
        ));
        assert!(matches!(
            parse_key("hyper"),
            Err(DesktopError::UnknownKey { .. })
        ));
    }

    #[test]
    fn modifier_names_parse() {
        assert_eq!(parse_modifier("cmd"), Ok(Modifier::Cmd));
        assert_eq!(parse_modifier("Option"), Ok(Modifier::Alt));
        assert_eq!(parse_modifier("CONTROL"), Ok(Modifier::Ctrl));
        assert!(matches!(
            parse_modifier("hyper"),
            Err(DesktopError::UnknownKey { .. })
        ));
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

    use super::{Modifier, MouseButton, NamedKey};
    use core_graphics::event::{
        CGEvent, CGEventFlags, CGEventTapLocation, CGEventType, CGMouseButton, KeyCode,
        ScrollEventUnit,
    };
    use core_graphics::event_source::{CGEventSource, CGEventSourceStateID};
    use core_graphics::geometry::CGPoint;

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        fn AXIsProcessTrusted() -> u8;
    }

    /// Refuse before touching the event stream when macOS would silently
    /// drop the events. A loud error with the Settings path beats a click
    /// that never happened.
    pub(super) fn ensure_trusted() -> Result<(), super::DesktopError> {
        if unsafe { AXIsProcessTrusted() } == 0 {
            return Err(super::DesktopError::NotTrusted);
        }
        Ok(())
    }

    fn event_source() -> Result<CGEventSource, super::DesktopError> {
        CGEventSource::new(CGEventSourceStateID::HIDSystemState).map_err(|()| {
            super::DesktopError::ControlFailed {
                reason: "could not create event source".to_string(),
            }
        })
    }

    fn post(event: &CGEvent) {
        event.post(CGEventTapLocation::HID);
    }

    pub(super) fn mouse_position() -> Result<(f64, f64), super::DesktopError> {
        let probe =
            CGEvent::new(event_source()?).map_err(|()| super::DesktopError::ControlFailed {
                reason: "could not read cursor position".to_string(),
            })?;
        let at = probe.location();
        Ok((at.x, at.y))
    }

    pub(super) fn mouse_click(
        x: f64,
        y: f64,
        button: MouseButton,
    ) -> Result<(f64, f64), super::DesktopError> {
        ensure_trusted()?;
        let at = CGPoint { x, y };
        let press = |kind| {
            CGEvent::new_mouse_event(
                event_source()?,
                kind,
                at,
                match button {
                    MouseButton::Left => CGMouseButton::Left,
                    MouseButton::Right => CGMouseButton::Right,
                },
            )
            .map_err(|()| super::DesktopError::ControlFailed {
                reason: "could not build mouse event".to_string(),
            })
        };
        post(&press(CGEventType::MouseMoved)?);
        let (down, up) = match button {
            MouseButton::Left => (CGEventType::LeftMouseDown, CGEventType::LeftMouseUp),
            MouseButton::Right => (CGEventType::RightMouseDown, CGEventType::RightMouseUp),
        };
        post(&press(down)?);
        post(&press(up)?);
        mouse_position()
    }

    pub(super) fn type_text(text: &str) -> Result<(), super::DesktopError> {
        ensure_trusted()?;
        for half in [true, false] {
            let event = CGEvent::new_keyboard_event(event_source()?, 0, half).map_err(|()| {
                super::DesktopError::ControlFailed {
                    reason: "could not build key event".to_string(),
                }
            })?;
            event.set_string(text);
            post(&event);
        }
        Ok(())
    }

    fn modifier_flags(modifiers: &[Modifier]) -> CGEventFlags {
        let mut flags = CGEventFlags::empty();
        for modifier in modifiers {
            flags |= match modifier {
                Modifier::Cmd => CGEventFlags::CGEventFlagCommand,
                Modifier::Shift => CGEventFlags::CGEventFlagShift,
                Modifier::Alt => CGEventFlags::CGEventFlagAlternate,
                Modifier::Ctrl => CGEventFlags::CGEventFlagControl,
            };
        }
        flags
    }

    fn special_keycode(key: NamedKey) -> Option<u16> {
        Some(match key {
            NamedKey::Char(_) => return None,
            NamedKey::Enter => KeyCode::RETURN,
            NamedKey::Tab => KeyCode::TAB,
            NamedKey::Space => KeyCode::SPACE,
            NamedKey::Delete => KeyCode::DELETE,
            NamedKey::ForwardDelete => KeyCode::FORWARD_DELETE,
            NamedKey::Escape => KeyCode::ESCAPE,
            NamedKey::Up => KeyCode::UP_ARROW,
            NamedKey::Down => KeyCode::DOWN_ARROW,
            NamedKey::Left => KeyCode::LEFT_ARROW,
            NamedKey::Right => KeyCode::RIGHT_ARROW,
            NamedKey::Home => KeyCode::HOME,
            NamedKey::End => KeyCode::END,
            NamedKey::PageUp => KeyCode::PAGE_UP,
            NamedKey::PageDown => KeyCode::PAGE_DOWN,
            NamedKey::Function(1) => KeyCode::F1,
            NamedKey::Function(2) => KeyCode::F2,
            NamedKey::Function(3) => KeyCode::F3,
            NamedKey::Function(4) => KeyCode::F4,
            NamedKey::Function(5) => KeyCode::F5,
            NamedKey::Function(6) => KeyCode::F6,
            NamedKey::Function(7) => KeyCode::F7,
            NamedKey::Function(8) => KeyCode::F8,
            NamedKey::Function(9) => KeyCode::F9,
            NamedKey::Function(10) => KeyCode::F10,
            NamedKey::Function(11) => KeyCode::F11,
            NamedKey::Function(12) => KeyCode::F12,
            NamedKey::Function(_) => return None,
        })
    }

    pub(super) fn press_key(
        key: NamedKey,
        modifiers: &[Modifier],
    ) -> Result<(), super::DesktopError> {
        ensure_trusted()?;
        let flags = modifier_flags(modifiers);
        let down_up = |code: u16, text: Option<&str>| -> Result<(), super::DesktopError> {
            for half in [true, false] {
                let event =
                    CGEvent::new_keyboard_event(event_source()?, code, half).map_err(|()| {
                        super::DesktopError::ControlFailed {
                            reason: "could not build key event".to_string(),
                        }
                    })?;
                if !flags.is_empty() {
                    event.set_flags(flags);
                }
                if let Some(characters) = text.filter(|_| half) {
                    event.set_string(characters);
                }
                post(&event);
            }
            Ok(())
        };
        match key {
            NamedKey::Char(character) => down_up(0, Some(&character.to_string())),
            special => {
                let code = special_keycode(special).ok_or(super::DesktopError::UnknownKey {
                    name: format!("{special:?}"),
                })?;
                down_up(code, None)
            }
        }
    }

    pub(super) fn scroll(dx: i32, dy: i32) -> Result<(), super::DesktopError> {
        ensure_trusted()?;
        let event = CGEvent::new_scroll_event(event_source()?, ScrollEventUnit::LINE, 2, dy, dx, 0)
            .map_err(|()| super::DesktopError::ControlFailed {
                reason: "could not build scroll event".to_string(),
            })?;
        post(&event);
        Ok(())
    }
}
