//! Error type shared by every module of the crate.
//!
//! A single enum keeps the CLI simple (one `Display` message per failure) and
//! lets library users match on the failure class without depending on the
//! error types of our dependencies.

/// Every way an encrypt or decrypt operation can fail.
#[derive(Debug, thiserror::Error)]
pub enum JiamiError {
    /// A file-system or stream error, including a ciphertext that failed
    /// authentication while being read (age surfaces that as an I/O error).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The age library refused to encrypt (for example incompatible recipients).
    #[error("encryption failed: {0}")]
    Encrypt(#[from] age::EncryptError),

    /// The age library refused to decrypt (wrong key, malformed header...).
    #[error("decryption failed: {0}")]
    Decrypt(#[from] age::DecryptError),

    /// The PNG encoder failed while writing the envelope.
    #[error("PNG encoding failed: {0}")]
    PngEncode(#[from] png::EncodingError),

    /// The input is not a PNG we can read (or exceeds our decoding limits).
    #[error("PNG decoding failed: {0}")]
    PngDecode(#[from] png::DecodingError),

    /// The operating system random generator was unavailable.
    #[error("random generator failure: {0}")]
    Random(#[from] getrandom::Error),

    /// A recipient string is neither a valid pq nor a valid classic age key.
    #[error("invalid recipient `{0}`")]
    InvalidRecipient(String),

    /// Encryption was requested without any recipient.
    #[error("at least one recipient is required")]
    NoRecipients,

    /// Decryption was requested without any identity (private key).
    #[error("no identity found in the given identity files")]
    NoIdentities,

    /// The PNG decoded fine but does not hold a jiami envelope.
    #[error("not a jiami envelope: {0}")]
    InvalidEnvelope(&'static str),

    /// The decrypted payload does not follow the container layout.
    #[error("corrupted container: {0}")]
    InvalidContainer(&'static str),

    /// A file exceeds the size limit enforced by this tool.
    #[error("data too large: {size} bytes (limit {limit} bytes)")]
    TooLarge {
        /// Observed size in bytes.
        size: u64,
        /// Maximum accepted size in bytes.
        limit: u64,
    },

    /// The filename stored inside the container cannot be used safely.
    #[error("unsafe filename stored in the container: {0:?}")]
    UnsafeFilename(String),
}
