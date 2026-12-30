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
    #[error("no identity (private key) given")]
    NoIdentities,

    /// A private key given as text is malformed. The text is left out on
    /// purpose: messages end up in logs, and it may be a real key with a typo.
    #[error("the private key given directly is not a valid age identity")]
    InvalidIdentity,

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

    /// A path cannot be stored, because no computer could restore it later.
    /// Raised while encrypting: found at decryption, the original may be gone.
    #[error("this name cannot be restored safely on every system, rename the file first")]
    UnstorableName,

    /// A `--glob` or `--regex` pattern has a syntax error.
    #[error("invalid pattern: {0}")]
    InvalidPattern(String),

    /// The combination of command-line arguments makes no sense.
    #[error("{0}")]
    Usage(String),

    /// `jiami upgrade` stopped; the installed program was not changed.
    #[error("upgrade failed: {0}")]
    Upgrade(String),

    /// Two different files of one run would be restored at the same place.
    #[error("two files have the same destination: {0}")]
    DuplicatePath(String),

    /// The inputs and the patterns select no file at all. An error, because a
    /// mistyped pattern would otherwise look like a successful backup.
    #[error("no file to process: check the directory and the --glob / --regex patterns")]
    NothingSelected,

    /// Some files of a batch failed; each reason has already been printed.
    #[error("{failed} failed, {done} succeeded")]
    Batch {
        /// Number of files or directories that could not be processed.
        failed: usize,
        /// Number of files written.
        done: usize,
    },
}
