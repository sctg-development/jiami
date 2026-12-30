//! age encryption of the inner container.
//!
//! This module is the only place that talks to the `age` crate for the data
//! path. The container (header + content) is streamed through age's STREAM
//! construction, so the file is authenticated chunk by chunk and any
//! tampering is detected before the corresponding bytes are returned.

use std::io::{Read, Write};

use crate::{
    container::Header,
    error::JiamiError,
    keys::{BoxedIdentity, BoxedRecipient},
    MAX_INPUT_BYTES,
};

/// Encrypts `header` + `content` to every recipient and returns the age file.
///
/// One encryption serves all recipients: age encrypts the data once and wraps
/// the file key separately for each recipient.
///
/// # Errors
/// [`JiamiError::NoRecipients`] for an empty recipient list; age errors, for
/// example when recipients of incompatible kinds are combined.
pub fn seal(
    content: &[u8],
    header: &Header,
    recipients: &[BoxedRecipient],
) -> Result<Vec<u8>, JiamiError> {
    if recipients.is_empty() {
        return Err(JiamiError::NoRecipients);
    }
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| &**r as &dyn age::Recipient))?;
    let mut age_bytes = Vec::with_capacity(content.len() + 1024);
    let mut writer = encryptor.wrap_output(&mut age_bytes)?;
    header.write_to(&mut writer)?;
    writer.write_all(content)?;
    writer.finish()?;
    Ok(age_bytes)
}

/// Decrypts an age file produced by [`seal`] and splits header and content.
///
/// # Errors
/// age errors when no identity matches, a stream authentication failure
/// (reported as an I/O error), container errors, or
/// [`JiamiError::TooLarge`] when the content exceeds [`MAX_INPUT_BYTES`].
pub fn open(
    age_bytes: &[u8],
    identities: &[BoxedIdentity],
) -> Result<(Header, Vec<u8>), JiamiError> {
    open_if(age_bytes, identities, |_| true)?
        // Cannot happen, as the condition above accepts every header.
        .ok_or(JiamiError::InvalidContainer("missing content"))
}

/// Same as [`open`], but decrypts the content only if `accept` returns true
/// for the header. Returns `None` otherwise.
///
/// Names are encrypted, so searching a file by name means opening every image.
/// Stopping after the header avoids decrypting up to 100 MiB for nothing.
/// The header given to `accept` is already authenticated by age, but the
/// content that follows is not checked when the file is declined.
///
/// # Errors
/// Same as [`open`].
pub fn open_if(
    age_bytes: &[u8],
    identities: &[BoxedIdentity],
    accept: impl FnOnce(&Header) -> bool,
) -> Result<Option<(Header, Vec<u8>)>, JiamiError> {
    let decryptor = age::Decryptor::new_buffered(age_bytes)?;
    let mut reader = decryptor.decrypt(identities.iter().map(|i| &**i as &dyn age::Identity))?;

    let header = Header::read_from(&mut reader)?;
    if !accept(&header) {
        return Ok(None);
    }

    // Read one byte more than the limit so that an oversized payload is
    // detected instead of being silently truncated.
    let mut content = Vec::new();
    (&mut reader)
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut content)?;
    if content.len() as u64 > MAX_INPUT_BYTES {
        return Err(JiamiError::TooLarge {
            size: content.len() as u64,
            limit: MAX_INPUT_BYTES,
        });
    }
    Ok(Some((header, content)))
}
