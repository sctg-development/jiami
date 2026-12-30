//! Inner container: the plaintext that age encrypts.
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! [format version: u16][header length: u32][header fields (TLV)...][file content...]
//! ```
//!
//! The header is a list of TLV fields (`tag: u16`, `length: u32`, `value`).
//! The raw file content follows the header and runs to the end of the stream,
//! so large files never need an extra length prefix or an in-memory copy.
//!
//! # Evolving the format
//!
//! * New optional information => allocate a new tag. Old readers skip tags
//!   they do not know and keep them in [`Header::extra`] so a rewrite does not
//!   lose them.
//! * Information a reader must understand to decode the file correctly =>
//!   allocate a tag with the [`CRITICAL`] bit (`0x8000`) set. Old readers then
//!   refuse the file instead of silently misinterpreting it.
//! * Incompatible layout change => bump [`FORMAT_VERSION`].
//!
//! The whole container sits inside the age payload, so the fields are
//! confidential and authenticated by age; no extra MAC is needed here.

use std::io::{Read, Write};

use crate::error::JiamiError;

/// Highest container format version this build can read and the one it writes.
pub const FORMAT_VERSION: u16 = 1;

/// Tag bit marking a field that a reader must understand or refuse the file.
pub const CRITICAL: u16 = 0x8000;

/// Upper bound for the header size. It stops a forged file from making us
/// allocate gigabytes before authentication has had any chance to fail.
const MAX_HEADER_BYTES: u32 = 1 << 20;

/// Known field tags. Never reuse or renumber a tag once released.
pub mod tag {
    /// Original filename, UTF-8. Untrusted on read: see `filename` module.
    pub const FILENAME: u16 = 0x0001;
    /// Original modification time, `u64` seconds since the Unix epoch.
    pub const MTIME: u16 = 0x0002;
    /// Path below the encrypted directory, UTF-8, with `/` separators and the
    /// file name included. Untrusted on read: see `filename` module.
    ///
    /// Deliberately not critical: a 0.1 reader skips it and still restores the
    /// file under its plain [`FILENAME`], losing only the directories.
    pub const RELATIVE_PATH: u16 = 0x0003;
}

/// Metadata stored next to the file content.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// Original file name (as written by the encrypting side, not sanitised).
    pub filename: Option<String>,
    /// Original modification time in seconds since the Unix epoch.
    pub mtime: Option<u64>,
    /// Path of the file below the directory given to `encrypt`, for example
    /// `2026/summer/photo.jpg`. `None` when the file was not in a
    /// sub-directory, which is always the case for files written by 0.1.
    /// Validate it with [`crate::filename::sanitize_relative_path`].
    pub relative_path: Option<String>,
    /// Non-critical fields written by a newer version that we do not know.
    /// Kept verbatim so that re-writing a container does not drop them.
    pub extra: Vec<(u16, Vec<u8>)>,
}

impl Header {
    /// Writes the container prologue (version, header length, header fields).
    ///
    /// The caller writes the file content right after this call.
    ///
    /// # Errors
    /// Fails if the serialised header exceeds the size limit or on I/O errors.
    pub fn write_to<W: Write>(&self, out: &mut W) -> Result<(), JiamiError> {
        let mut body = Vec::new();
        let mut put = |tag: u16, value: &[u8]| {
            body.extend_from_slice(&tag.to_le_bytes());
            body.extend_from_slice(&(value.len() as u32).to_le_bytes());
            body.extend_from_slice(value);
        };
        if let Some(name) = &self.filename {
            put(tag::FILENAME, name.as_bytes());
        }
        if let Some(mtime) = self.mtime {
            put(tag::MTIME, &mtime.to_le_bytes());
        }
        if let Some(path) = &self.relative_path {
            put(tag::RELATIVE_PATH, path.as_bytes());
        }
        for (tag, value) in &self.extra {
            put(*tag, value);
        }
        if body.len() as u64 > u64::from(MAX_HEADER_BYTES) {
            return Err(JiamiError::InvalidContainer("header too large"));
        }
        out.write_all(&FORMAT_VERSION.to_le_bytes())?;
        out.write_all(&(body.len() as u32).to_le_bytes())?;
        out.write_all(&body)?;
        Ok(())
    }

    /// Reads the container prologue and leaves `input` positioned at the first
    /// byte of the file content.
    ///
    /// # Errors
    /// * the format version is newer than [`FORMAT_VERSION`];
    /// * the header is truncated, oversized or holds a malformed field;
    /// * a field with the [`CRITICAL`] bit is unknown to this build.
    pub fn read_from<R: Read>(input: &mut R) -> Result<Self, JiamiError> {
        let mut version = [0u8; 2];
        input.read_exact(&mut version)?;
        if u16::from_le_bytes(version) > FORMAT_VERSION {
            return Err(JiamiError::InvalidContainer(
                "format version is newer than this tool supports",
            ));
        }

        let mut length = [0u8; 4];
        input.read_exact(&mut length)?;
        let length = u32::from_le_bytes(length);
        if length > MAX_HEADER_BYTES {
            return Err(JiamiError::InvalidContainer("header too large"));
        }
        let mut body = vec![0u8; length as usize];
        input.read_exact(&mut body)?;

        let mut header = Header::default();
        let mut rest = body.as_slice();
        while !rest.is_empty() {
            if rest.len() < 6 {
                return Err(JiamiError::InvalidContainer("truncated field"));
            }
            let tag = u16::from_le_bytes([rest[0], rest[1]]);
            let len = u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]) as usize;
            rest = &rest[6..];
            if rest.len() < len {
                return Err(JiamiError::InvalidContainer("truncated field"));
            }
            let (value, tail) = rest.split_at(len);
            rest = tail;

            match tag {
                tag::FILENAME => {
                    let name = String::from_utf8(value.to_vec())
                        .map_err(|_| JiamiError::InvalidContainer("filename is not UTF-8"))?;
                    header.filename = Some(name);
                }
                tag::MTIME => {
                    let bytes: [u8; 8] = value
                        .try_into()
                        .map_err(|_| JiamiError::InvalidContainer("invalid mtime field"))?;
                    header.mtime = Some(u64::from_le_bytes(bytes));
                }
                tag::RELATIVE_PATH => {
                    let path = String::from_utf8(value.to_vec())
                        .map_err(|_| JiamiError::InvalidContainer("path is not UTF-8"))?;
                    header.relative_path = Some(path);
                }
                unknown if unknown & CRITICAL != 0 => {
                    return Err(JiamiError::InvalidContainer("unknown critical field"));
                }
                unknown => header.extra.push((unknown, value.to_vec())),
            }
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(header: &Header) -> Header {
        let mut bytes = Vec::new();
        header.write_to(&mut bytes).unwrap();
        bytes.extend_from_slice(b"content");
        let mut cursor = bytes.as_slice();
        let read = Header::read_from(&mut cursor).unwrap();
        assert_eq!(
            cursor, b"content",
            "reader must stop right after the header"
        );
        read
    }

    #[test]
    fn known_fields_roundtrip() {
        let header = Header {
            filename: Some("photo.jpg".into()),
            mtime: Some(1_700_000_000),
            relative_path: Some("été/photo.jpg".into()),
            extra: vec![],
        };
        assert_eq!(roundtrip(&header), header);
    }

    #[test]
    fn empty_header_roundtrip() {
        assert_eq!(roundtrip(&Header::default()), Header::default());
    }

    #[test]
    fn unknown_non_critical_field_is_preserved() {
        let header = Header {
            relative_path: None,
            extra: vec![(0x0100, b"future".to_vec())],
            ..Header::default()
        };
        assert_eq!(roundtrip(&header), header);
    }

    #[test]
    fn unknown_critical_field_is_rejected() {
        let mut bytes = Vec::new();
        Header {
            relative_path: None,
            extra: vec![(0x0100 | CRITICAL, vec![1])],
            ..Header::default()
        }
        .write_to(&mut bytes)
        .unwrap();
        assert!(Header::read_from(&mut bytes.as_slice()).is_err());
    }

    #[test]
    fn newer_format_version_is_rejected() {
        let mut bytes = (FORMAT_VERSION + 1).to_le_bytes().to_vec();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        assert!(Header::read_from(&mut bytes.as_slice()).is_err());
    }

    #[test]
    fn truncated_header_is_rejected() {
        let mut bytes = Vec::new();
        Header {
            filename: Some("a.txt".into()),
            ..Header::default()
        }
        .write_to(&mut bytes)
        .unwrap();
        bytes.truncate(bytes.len() - 2);
        assert!(Header::read_from(&mut bytes.as_slice()).is_err());
    }

    #[test]
    fn oversized_header_length_is_rejected_without_allocating() {
        let mut bytes = FORMAT_VERSION.to_le_bytes().to_vec();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Header::read_from(&mut bytes.as_slice()).is_err());
    }
}
