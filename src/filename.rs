//! Validation of the filename and of the path stored inside a container.
//!
//! The stored name is attacker-controlled: anyone able to hand you a PNG
//! encrypted to your public key chooses it. Writing it to disk as-is would
//! allow path traversal (`../../.ssh/authorized_keys`), device-name tricks on
//! Windows (`CON`, `NUL`) or NTFS alternate data streams (`a.txt:stream`).
//! We validate on every platform, so an archive extracted on Linux is also
//! safe to copy to Windows later.

use std::path::PathBuf;

use crate::error::JiamiError;

/// Device names Windows treats specially whatever the extension.
const WINDOWS_RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Characters Windows forbids in file names (`:` also opens NTFS streams).
const FORBIDDEN_CHARS: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

/// Maximum accepted name length in bytes (common file-system limit).
const MAX_NAME_BYTES: usize = 255;

/// Maximum accepted length of a whole relative path in bytes. It matches the
/// usual `PATH_MAX` and bounds how many directories one image can create.
const MAX_PATH_BYTES: usize = 4096;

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
    let name = stored.rsplit(['/', '\\']).next().unwrap_or("");
    if is_safe_component(name) {
        Ok(name.to_string())
    } else {
        Err(JiamiError::UnsafeFilename(stored.to_string()))
    }
}

/// Returns a relative path that is safe to create below a chosen directory.
///
/// `stored` uses `/` as separator on every platform. Unlike
/// [`sanitize_stored_filename`], nothing is dropped or repaired: a path with
/// one suspicious component was not written by an honest `jiami`, and guessing
/// what it meant could put the file in an unexpected place.
///
/// The check is purely textual. Symbolic links that already exist in the
/// output directory have to be handled by the caller.
///
/// # Errors
/// [`JiamiError::UnsafeFilename`] when the path is absolute, longer than 4096
/// bytes, contains a backslash, or has a component that
/// [`sanitize_stored_filename`] would refuse (including an empty one).
pub fn sanitize_relative_path(stored: &str) -> Result<PathBuf, JiamiError> {
    // An absolute path starts with an empty component, so it is refused too.
    // The backslash is a separator on Windows only: accepting it would give a
    // different tree on each platform.
    let safe = stored.len() <= MAX_PATH_BYTES
        && !stored.contains('\\')
        && stored.split('/').all(is_safe_component);
    if safe {
        Ok(stored.split('/').collect())
    } else {
        Err(JiamiError::UnsafeFilename(stored.to_string()))
    }
}

/// Tells whether `name` can be created as one file or directory on every
/// supported platform. Separators must have been split off by the caller.
fn is_safe_component(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." || name.len() > MAX_NAME_BYTES {
        return false;
    }
    if name
        .chars()
        .any(|c| c.is_control() || FORBIDDEN_CHARS.contains(&c))
    {
        return false;
    }
    // Windows silently strips trailing dots and spaces, which would let
    // `evil.exe.` pass a naive extension check.
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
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
    !WINDOWS_RESERVED.contains(&stem.as_str()) && !is_numbered_device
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
    fn accepts_paths_and_keeps_their_directories() {
        for ok in ["a.txt", "2026/été/photo.jpg", ".config/x"] {
            let expected: PathBuf = ok.split('/').collect();
            assert_eq!(sanitize_relative_path(ok).unwrap(), expected);
        }
    }

    /// Every component counts, not only the last one as for a plain name.
    #[test]
    fn rejects_dangerous_paths() {
        let too_long = "a/".repeat(MAX_PATH_BYTES) + "b";
        for bad in [
            "",
            "/etc/passwd",
            "../a.txt",
            "a/../../b.txt",
            "a/./b.txt",
            "a//b.txt",
            "a/",
            "a\\b.txt",
            "..\\b.txt",
            "C:/b.txt",
            "NUL/b.txt",
            "dir./b.txt",
            &too_long,
        ] {
            assert!(
                sanitize_relative_path(bad).is_err(),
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
