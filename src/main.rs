//! Command-line interface: `jiami keygen | encrypt | decrypt`.

use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Parser, Subcommand};
use sctg_jiami::{
    decrypt_from_png, encrypt_to_png,
    filename::sanitize_stored_filename,
    keys::{self, KeyKind},
    Header, JiamiError, MAX_INPUT_BYTES,
};
use sha2::{Digest, Sha256};

/// Encrypt files with age and hide them in PNG images.
#[derive(Parser)]
#[command(name = "jiami", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new key pair.
    Keygen(KeygenArgs),
    /// Encrypt a file into a PNG image.
    Encrypt(EncryptArgs),
    /// Decrypt a PNG image back into the original file.
    Decrypt(DecryptArgs),
}

#[derive(Args)]
struct KeygenArgs {
    /// Generate a classic x25519 key instead of a post-quantum one.
    #[arg(long)]
    classic: bool,
    /// Write the identity (private key) to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Args)]
struct EncryptArgs {
    /// File to encrypt (any type, up to 100 MiB).
    input: PathBuf,
    /// Recipient public key; repeat the option for several recipients.
    #[arg(short = 'r', long = "recipient")]
    recipients: Vec<String>,
    /// File with one recipient public key per line.
    #[arg(short = 'R', long = "recipients-file")]
    recipients_files: Vec<PathBuf>,
    /// Exact output path. By default a neutral hash-based name is used so the
    /// original name never leaks through the repository.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Directory receiving the hash-named output.
    #[arg(long, default_value = ".")]
    out_dir: PathBuf,
}

#[derive(Args)]
struct DecryptArgs {
    /// PNG file produced by `jiami encrypt`.
    input: PathBuf,
    /// Identity file (private key); repeat for several files.
    #[arg(short = 'i', long = "identity", required = true)]
    identities: Vec<PathBuf>,
    /// Exact output path, ignoring the stored file name.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Directory receiving the file under its stored name.
    #[arg(short = 'd', long, default_value = ".")]
    out_dir: PathBuf,
    /// Overwrite the output file if it already exists.
    #[arg(long)]
    force: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Keygen(args) => run_keygen(args),
        Command::Encrypt(args) => run_encrypt(args),
        Command::Decrypt(args) => run_decrypt(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("jiami: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Opens `path` for writing; refuses to replace an existing file unless
/// `overwrite` is set, so a stored name can never clobber local data.
fn open_output(path: &Path, overwrite: bool, private: bool) -> Result<File, JiamiError> {
    let mut options = OpenOptions::new();
    options.write(true);
    if overwrite {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    if private {
        // Private keys must not be readable by other local users.
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(options.open(path)?)
}

/// Generates a key pair; the public key goes to stderr so that stdout can be
/// redirected straight into an identity file.
fn run_keygen(args: KeygenArgs) -> Result<(), JiamiError> {
    let kind = if args.classic {
        KeyKind::Classic
    } else {
        KeyKind::Pq
    };
    let (identity_text, public) = keys::generate_identity(kind);
    match args.output {
        Some(path) => open_output(&path, false, true)?.write_all(identity_text.as_bytes())?,
        None => print!("{identity_text}"),
    }
    eprintln!("Public key: {public}");
    Ok(())
}

/// Encrypts one file into a PNG.
fn run_encrypt(args: EncryptArgs) -> Result<(), JiamiError> {
    let mut recipients = Vec::new();
    for text in &args.recipients {
        recipients.push(keys::parse_recipient(text)?);
    }
    for path in &args.recipients_files {
        recipients.extend(keys::read_recipients_file(path)?);
    }
    if recipients.is_empty() {
        return Err(JiamiError::NoRecipients);
    }

    // Check the size before reading so a huge file is never loaded.
    let metadata = fs::metadata(&args.input)?;
    if metadata.len() > MAX_INPUT_BYTES {
        return Err(JiamiError::TooLarge {
            size: metadata.len(),
            limit: MAX_INPUT_BYTES,
        });
    }
    let content = fs::read(&args.input)?;

    let header = Header {
        filename: args
            .input
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        mtime: metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_secs()),
        extra: Vec::new(),
    };
    let png_bytes = encrypt_to_png(&content, &header, &recipients)?;

    let target = match args.output {
        Some(path) => path,
        None => {
            // Name = hash of the output, so it reveals nothing about the input.
            let digest = Sha256::digest(&png_bytes);
            let name: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
            fs::create_dir_all(&args.out_dir)?;
            args.out_dir.join(format!("{name}.png"))
        }
    };
    open_output(&target, false, false)?.write_all(&png_bytes)?;
    eprintln!("Wrote {}", target.display());
    Ok(())
}

/// Decrypts one PNG and restores the file under its (validated) stored name.
fn run_decrypt(args: DecryptArgs) -> Result<(), JiamiError> {
    let mut identities = Vec::new();
    for path in &args.identities {
        identities.extend(keys::load_identities(path)?);
    }
    let png_bytes = fs::read(&args.input)?;
    let (header, content) = decrypt_from_png(&png_bytes, &identities)?;

    let target = match args.output {
        Some(path) => path,
        None => {
            let stored = header.filename.as_deref().unwrap_or("decrypted.bin");
            let name = sanitize_stored_filename(stored)?;
            fs::create_dir_all(&args.out_dir)?;
            args.out_dir.join(name)
        }
    };
    let mut file = open_output(&target, args.force, false)?;
    file.write_all(&content)?;
    if let Some(secs) = header.mtime {
        // Best effort: restoring the date is a convenience, never a reason to
        // fail a decryption that already succeeded.
        let _ = file.set_modified(UNIX_EPOCH + Duration::from_secs(secs).min(far_future()));
    }
    eprintln!("Wrote {}", target.display());
    Ok(())
}

/// Upper bound for restored timestamps. A forged huge value would otherwise
/// overflow `SystemTime` arithmetic on some platforms.
fn far_future() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        + Duration::from_secs(60 * 60 * 24 * 365)
}
