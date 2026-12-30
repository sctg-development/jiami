//! Parsing and generation of age keys.
//!
//! We support the two native key families of age 0.13:
//!
//! * **pq** (post-quantum hybrid) keys, recommended here because files on a
//!   public repository can be copied today and attacked in the future;
//! * **classic** x25519 keys (`age1...` / `AGE-SECRET-KEY-1...`), kept for
//!   compatibility with existing keys. This needs the `legacy` feature of the
//!   `age` crate, which is enabled by default in 0.13.

use std::{fs, path::Path};

use age::secrecy::ExposeSecret;

use crate::error::JiamiError;

/// A recipient (public key) usable for encryption.
pub type BoxedRecipient = Box<dyn age::Recipient + Send>;

/// An identity (private key) usable for decryption.
pub type BoxedIdentity = Box<dyn age::Identity + Send + Sync>;

/// Key family used by [`generate_identity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// Post-quantum hybrid key (recommended).
    Pq,
    /// Classic x25519 key.
    Classic,
}

/// Parses a public key string, trying the pq format first and then classic.
///
/// # Errors
/// [`JiamiError::InvalidRecipient`] if neither format accepts the string.
// Classic x25519 is deprecated upstream because it is not quantum-resistant,
// but existing keys must keep working, so we accept them on purpose.
#[allow(deprecated)]
pub fn parse_recipient(text: &str) -> Result<BoxedRecipient, JiamiError> {
    let text = text.trim();
    if let Ok(recipient) = text.parse::<age::pq::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = text.parse::<age::x25519::Recipient>() {
        return Ok(Box::new(recipient));
    }
    Err(JiamiError::InvalidRecipient(text.to_string()))
}

/// Reads a recipients file: one public key per line, `#` comments and blank
/// lines ignored (same convention as the age tools).
///
/// # Errors
/// I/O errors, or [`JiamiError::InvalidRecipient`] for the first bad line.
pub fn read_recipients_file(path: &Path) -> Result<Vec<BoxedRecipient>, JiamiError> {
    fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse_recipient)
        .collect()
}

/// Loads every identity (private key) found in an age identity file.
///
/// # Errors
/// I/O or parsing errors, or [`JiamiError::NoIdentities`] for an empty file.
pub fn load_identities(path: &Path) -> Result<Vec<BoxedIdentity>, JiamiError> {
    let file = age::IdentityFile::from_file(path.to_string_lossy().into_owned())?;
    let identities = file.into_identities()?;
    if identities.is_empty() {
        return Err(JiamiError::NoIdentities);
    }
    Ok(identities)
}

/// Parses private keys given as text, as in a command line or a CI secret.
///
/// Accepts a bare `AGE-SECRET-KEY-...` as well as the whole content of an
/// identity file, since both are commonly pasted in a secret. Text without any
/// key gives an empty list: a CI system replaces a missing secret by an empty
/// text, and the caller may have keys from elsewhere.
///
/// # Errors
/// [`JiamiError::InvalidIdentity`], which never contains the text.
pub fn parse_identities(text: &str) -> Result<Vec<BoxedIdentity>, JiamiError> {
    // Pasted keys often carry spaces around them, which the parser refuses.
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    age::IdentityFile::from_buffer(lines.join("\n").as_bytes())
        // The original error is dropped, so that it can never leak the key.
        .map_err(|_| JiamiError::InvalidIdentity)?
        .into_identities()
        .map_err(|_| JiamiError::InvalidIdentity)
}

/// Generates a key pair and returns `(identity file text, public key)`.
///
/// The text uses the standard identity-file layout (a `# public key:` comment
/// followed by the secret line) so that it also works with the age tools.
// Generating classic keys stays available (deprecated upstream) for users who
// must interoperate with tools that do not support pq keys yet.
#[allow(deprecated)]
pub fn generate_identity(kind: KeyKind) -> (String, String) {
    let (secret, public) = match kind {
        KeyKind::Pq => {
            let identity = age::pq::Identity::generate();
            (
                identity.to_string().expose_secret().to_string(),
                identity.to_public().to_string(),
            )
        }
        KeyKind::Classic => {
            let identity = age::x25519::Identity::generate();
            (
                identity.to_string().expose_secret().to_string(),
                identity.to_public().to_string(),
            )
        }
    };
    (format!("# public key: {public}\n{secret}\n"), public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_parse_back() {
        for kind in [KeyKind::Pq, KeyKind::Classic] {
            let (_, public) = generate_identity(kind);
            assert!(parse_recipient(&public).is_ok(), "{kind:?}");
        }
    }

    #[test]
    fn identities_are_parsed_from_text() {
        let (file, _) = generate_identity(KeyKind::Pq);
        let key = file.lines().last().unwrap();
        for text in [file.clone(), key.to_string(), format!("  {key} \r\n")] {
            assert_eq!(parse_identities(&text).unwrap().len(), 1);
        }
        assert!(parse_identities(" \n").unwrap().is_empty());
    }

    #[test]
    fn a_bad_private_key_is_not_repeated_in_the_error() {
        let error = parse_identities("AGE-SECRET-KEY-TYPO").err().unwrap();
        assert!(!format!("{error} {error:?}").contains("TYPO"));
    }

    #[test]
    fn garbage_is_not_a_recipient() {
        assert!(matches!(
            parse_recipient("age1notakey"),
            Err(JiamiError::InvalidRecipient(_))
        ));
    }

    #[test]
    fn identity_file_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.txt");
        let (text, _) = generate_identity(KeyKind::Pq);
        fs::write(&path, text).unwrap();
        assert_eq!(load_identities(&path).unwrap().len(), 1);
    }

    #[test]
    fn recipients_file_skips_comments_and_blank_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recipients.txt");
        let (_, a) = generate_identity(KeyKind::Classic);
        let (_, b) = generate_identity(KeyKind::Classic);
        fs::write(&path, format!("# team\n\n{a}\n  {b}  \n")).unwrap();
        assert_eq!(read_recipients_file(&path).unwrap().len(), 2);
    }
}
