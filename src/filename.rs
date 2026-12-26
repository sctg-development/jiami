//! Validation of the filename stored inside a container.
//!
//! The stored name is attacker-controlled: anyone able to hand you a PNG
//! encrypted to your public key chooses it. Writing it to disk as-is would
//! allow path traversal (`../../.ssh/authorized_keys`), device-name tricks on
//! Windows (`CON`, `NUL`) or NTFS alternate data streams (`a.txt:stream`).
//! We validate on every platform, so an archive extracted on Linux is also
//! safe to copy to Windows later.

use crate::error::JiamiError;

/// Device names Windows treats specially whatever the extension.
const WINDOWS_RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Characters Windows forbids in file names (`:` also opens NTFS streams).
const FORBIDDEN_CHARS: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

/// Maximum accepted name length in bytes (common file-system limit).
const MAX_NAME_BYTES: usize = 255;

/// Returns a file name that is safe to create inside a chosen directory.
///
/// Directory components are dropped (only the last `/` or `\` separated part
/// is kept) because a harmless `holiday/photo.jpg` should still extract.
///
/// # Errors
/// [`JiamiError::UnsafeFilename`] when the remaining name is empty, `.`/`..`,
/// too long, contains control or forbidden characters, ends with a dot or
/// space, or is a reserved Windows device name.
pub fn sanitize_stored_filename(stored: &str) -> Result<String, JiamiError> {
    let reject = || JiamiError::UnsafeFilename(stored.to_string());

    let name = stored.rsplit(['/', '\\']).next().unwrap_or("");
    if name.is_empty() || name == "." || name == ".." || name.len() > MAX_NAME_BYTES {
        return Err(reject());
    }
    if name
        .chars()
        .any(|c| c.is_control() || FORBIDDEN_CHARS.contains(&c))
    {
        return Err(reject());
    }
    // Windows silently strips trailing dots and spaces, which would let
    // `evil.exe.` pass a naive extension check.
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(reject());
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let is_numbered_device = (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && stem.as_bytes()[3].is_ascii_digit()
        && stem.as_bytes()[3] != b'0';
    if WINDOWS_RESERVED.contains(&stem.as_str()) || is_numbered_device {
        return Err(reject());
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_names() {
        assert_eq!(sanitize_stored_filename("photo.jpg").unwrap(), "photo.jpg");
        assert_eq!(
            sanitize_stored_filename("été 2026.png").unwrap(),
            "été 2026.png"
        );
    }

    #[test]
    fn keeps_only_the_last_component() {
        assert_eq!(sanitize_stored_filename("a/b/c.txt").unwrap(), "c.txt");
        assert_eq!(sanitize_stored_filename("..\\..\\c.txt").unwrap(), "c.txt");
        assert_eq!(
            sanitize_stored_filename("../../etc/passwd").unwrap(),
            "passwd"
        );
    }

    #[test]
    fn rejects_dangerous_names() {
        for bad in [
            "",
            ".",
            "..",
            "a/..",
            "dir/",
            "nul",
            "CON.txt",
            "com1",
            "LPT9.log",
            "a.txt:stream",
            "bad\0name",
            "tab\tname",
            "evil.exe.",
            "trailing ",
            "what?.txt",
            "pipe|.txt",
        ] {
            assert!(
                sanitize_stored_filename(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_lookalikes_of_reserved_names() {
        for ok in ["console.txt", "com10", "com0", "lpt", "auxiliary"] {
            assert!(
                sanitize_stored_filename(ok).is_ok(),
                "{ok:?} must be accepted"
            );
        }
    }
}
