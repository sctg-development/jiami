//! `rust-jiami`: encrypt any file with age and store it as a PNG of noise.
//!
//! The goal is to keep private files on a public Git hosting service while
//! the repository still contains ordinary-looking images instead of opaque
//! binary blobs.
//!
//! # Pipeline
//!
//! ```text
//! file ──► container (filename, path, mtime, extensible TLV fields + content)
//!      ──► age encryption to N recipients (pq and/or classic keys)
//!      ──► envelope: masked bytes as RGB pixels ──► PNG
//! ```
//!
//! Each layer lives in its own module so it can evolve independently:
//! [`container`] (what is encrypted), [`crypto`] (age), [`envelope`] (PNG).
//!
//! # Limits
//!
//! The whole ciphertext is built in memory because the PNG dimensions depend
//! on its final length. Input is therefore capped at [`MAX_INPUT_BYTES`],
//! which matches the hard 100 MiB per-file limit of GitHub.

pub mod container;
pub mod crypto;
pub mod envelope;
pub mod error;
pub mod filename;
pub mod keys;

pub use container::Header;
pub use error::JiamiError;
pub use keys::{BoxedIdentity, BoxedRecipient};

/// Largest file content accepted, in bytes (100 MiB).
pub const MAX_INPUT_BYTES: u64 = 100 * 1024 * 1024;

/// Encrypts `content` for `recipients` and returns the bytes of a PNG file.
///
/// # Errors
/// See [`crypto::seal`] and [`envelope::wrap`]; also
/// [`JiamiError::TooLarge`] when `content` exceeds [`MAX_INPUT_BYTES`].
pub fn encrypt_to_png(
    content: &[u8],
    header: &Header,
    recipients: &[BoxedRecipient],
) -> Result<Vec<u8>, JiamiError> {
    if content.len() as u64 > MAX_INPUT_BYTES {
        return Err(JiamiError::TooLarge {
            size: content.len() as u64,
            limit: MAX_INPUT_BYTES,
        });
    }
    let age_bytes = crypto::seal(content, header, recipients)?;
    envelope::wrap(&age_bytes)
}

/// Decrypts the bytes of a PNG produced by [`encrypt_to_png`].
///
/// The returned header is untrusted data: validate the filename with
/// [`filename::sanitize_stored_filename`], and the relative path with
/// [`filename::sanitize_relative_path`], before touching the file system.
///
/// # Errors
/// See [`envelope::unwrap`] and [`crypto::open`].
pub fn decrypt_from_png(
    png_bytes: &[u8],
    identities: &[BoxedIdentity],
) -> Result<(Header, Vec<u8>), JiamiError> {
    let age_bytes = envelope::unwrap(png_bytes)?;
    crypto::open(&age_bytes, identities)
}

/// Same as [`decrypt_from_png`], but returns `None` without decrypting the
/// content when `accept` returns false for the header.
///
/// Meant for picking files by name among many images: see [`crypto::open_if`].
///
/// # Errors
/// Same as [`decrypt_from_png`].
pub fn decrypt_from_png_if(
    png_bytes: &[u8],
    identities: &[BoxedIdentity],
    accept: impl FnOnce(&Header) -> bool,
) -> Result<Option<(Header, Vec<u8>)>, JiamiError> {
    let age_bytes = envelope::unwrap(png_bytes)?;
    crypto::open_if(&age_bytes, identities, accept)
}
