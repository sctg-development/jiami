//! Command-line interface: `jiami keygen | encrypt | decrypt | upgrade`.
//!
//! This file holds the argument definitions and all file reads and writes.
//! Choosing which files to process is the job of the `selection` module, and
//! the cryptography belongs to the library.
//!
//! Exit status: 0 when everything asked for was done, 1 for any failure
//! (even one file out of a thousand), 2 for a syntax error found by `clap`.

mod selection;
mod upgrade;

use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use clap::{Args, Parser, Subcommand};
use sctg_jiami::{
    decrypt_from_png_if, encrypt_to_png,
    filename::{sanitize_relative_path, sanitize_stored_filename},
    keys::{self, KeyKind},
    BoxedIdentity, BoxedRecipient, Header, JiamiError, MAX_INPUT_BYTES,
};
use selection::{Failure, PathFilter, SourceFile};
use sha2::{Digest, Sha256};

/// Name given to a file whose image stores none.
const DEFAULT_NAME: &str = "decrypted.bin";

/// Encrypt files with age and hide them in PNG images.
// Doc comments on the structures below are the text of `--help`: they are
// written for users, not for maintainers.
#[derive(Parser)]
#[command(name = "jiami", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Available commands.
#[derive(Subcommand)]
enum Command {
    /// Generate a new key pair.
    Keygen(KeygenArgs),
    /// Encrypt files or whole directories, one PNG image per file.
    Encrypt(EncryptArgs),
    /// Decrypt PNG images back into the original files and directories.
    Decrypt(DecryptArgs),
    /// Replace this program by the latest release published on GitHub.
    ///
    /// This is the only command that uses the network. It needs no other
    /// program.
    Upgrade(UpgradeArgs),
}

/// Arguments of `jiami keygen`.
#[derive(Args)]
struct KeygenArgs {
    /// Generate a classic x25519 key instead of a post-quantum one.
    #[arg(long)]
    classic: bool,
    /// Write the identity (private key) to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

/// Patterns shared by `encrypt` and `decrypt`.
#[derive(Args)]
struct FilterArgs {
    /// Only process paths matching this glob, such as '**/*.jpg'. Can be
    /// repeated; `*` stays within a directory, `**` crosses them.
    #[arg(long = "glob", value_name = "PATTERN")]
    globs: Vec<String>,
    /// Only process paths matching this regular expression, such as
    /// '^2026/.*\.jpg$'. Can be repeated and combined with --glob: matching one
    /// pattern is enough.
    #[arg(long = "regex", value_name = "PATTERN")]
    regexes: Vec<String>,
}

impl FilterArgs {
    /// Compiles the patterns; fails on a syntax error.
    fn compile(&self) -> Result<PathFilter, JiamiError> {
        PathFilter::new(&self.globs, &self.regexes)
    }
}

/// Arguments of `jiami upgrade`.
#[derive(Args)]
struct UpgradeArgs {
    /// Only tell whether a newer version exists, without installing it.
    #[arg(long)]
    check: bool,
}

/// Arguments of `jiami encrypt`.
#[derive(Args)]
struct EncryptArgs {
    /// Files or directories to encrypt (any type, up to 100 MiB per file).
    /// Paths are stored relative to the directory given here.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    #[command(flatten)]
    filter: FilterArgs,
    /// Recipient public key; repeat the option for several recipients.
    #[arg(short = 'r', long = "recipient")]
    recipients: Vec<String>,
    /// File with one recipient public key per line.
    #[arg(short = 'R', long = "recipients-file")]
    recipients_files: Vec<PathBuf>,
    /// Exact output path, for a single input file. By default a neutral hash-based name is used so the
    /// original name never leaks through the repository.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Directory receiving the hash-named output.
    #[arg(long, default_value = ".")]
    out_dir: PathBuf,
}

/// Arguments of `jiami decrypt`.
#[derive(Args)]
struct DecryptArgs {
    /// PNG files produced by `jiami encrypt`, or directories holding them.
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
    #[command(flatten)]
    filter: FilterArgs,
    /// Identity file (private key); repeat for several files.
    #[arg(
        short = 'i',
        long = "identity",
        value_name = "FILE",
        required_unless_present = "identity_keys"
    )]
    identities: Vec<PathBuf>,
    /// Private key itself (AGE-SECRET-KEY-...) instead of a file; repeat for
    /// several keys. Other users of the computer can see it in the list of
    /// processes: prefer the environment variable, notably in CI jobs.
    // The value is hidden, as `--help` would otherwise print the key.
    #[arg(
        short = 'k',
        long = "identity-key",
        value_name = "KEY",
        env = "JIAMI_IDENTITY_KEY",
        hide_env_values = true
    )]
    identity_keys: Vec<String>,
    /// Exact output path, for a single input file, ignoring the stored path.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Directory receiving the files under their stored paths.
    #[arg(short = 'd', long, default_value = ".")]
    out_dir: PathBuf,
    /// Overwrite output files that already exist.
    #[arg(long)]
    force: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Keygen(args) => run_keygen(args),
        Command::Encrypt(args) => run_encrypt(args),
        Command::Decrypt(args) => run_decrypt(args),
        Command::Upgrade(args) => upgrade::run(args.check),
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

/// Encrypts the selected files, each into its own PNG.
fn run_encrypt(args: EncryptArgs) -> Result<(), JiamiError> {
    let mut recipients = Vec::new();
    for text in &args.recipients {
        recipients.push(keys::parse_recipient(text)?);
    }
    for path in &args.recipients_files {
        recipients.extend(keys::read_recipients_file(path)?);
    }
    // Trial on empty data: unusable recipients (none, or incompatible kinds)
    // are reported once, instead of once per file of a large directory.
    encrypt_to_png(&[], &Header::default(), &recipients)?;

    let filter = args.filter.compile()?;
    match args.output {
        Some(_) => selection::require_single_file(&args.inputs)?,
        None => selection::refuse_nested_output(&args.inputs, &args.out_dir)?,
    }
    // From here on the whole list is known and free of conflicts. Files are
    // handled one by one, so memory use depends on the largest file only and
    // not on the size of the directory.
    let selected = selection::files_to_encrypt(&args.inputs, &filter)?;
    let mut report = Report::new(&args.inputs, selected.failures);
    for source in &selected.files {
        let result = encrypt_file(source, &args, &recipients).map(|()| true);
        report.add(&source.path, result);
    }
    report.finish()
}

/// Encrypts one file into a PNG.
fn encrypt_file(
    source: &SourceFile,
    args: &EncryptArgs,
    recipients: &[BoxedRecipient],
) -> Result<(), JiamiError> {
    // Check the size before reading so a huge file is never loaded.
    let metadata = fs::metadata(&source.path)?;
    if metadata.len() > MAX_INPUT_BYTES {
        return Err(JiamiError::TooLarge {
            size: metadata.len(),
            limit: MAX_INPUT_BYTES,
        });
    }
    let content = fs::read(&source.path)?;

    // Stored paths use `/` on every platform, so `Path` is not used to split
    // them: on Windows it would also cut at backslashes.
    let (directory, name) = match source.stored.rsplit_once('/') {
        Some((directory, name)) => (Some(directory), name),
        None => (None, source.stored.as_str()),
    };
    let header = Header {
        // Always the bare name, which is all that jiami 0.1 understands.
        filename: Some(name.to_string()),
        mtime: metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_secs()),
        // Without a directory, the path would only repeat the name.
        relative_path: directory.map(|_| source.stored.clone()),
        extra: Vec::new(),
    };
    let png_bytes = encrypt_to_png(&content, &header, recipients)?;

    let target = match &args.output {
        Some(path) => path.clone(),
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

/// Decrypts the selected PNGs and rebuilds their directories.
fn run_decrypt(args: DecryptArgs) -> Result<(), JiamiError> {
    let mut identities = Vec::new();
    for path in &args.identities {
        identities.extend(keys::load_identities(path)?);
    }
    for text in &args.identity_keys {
        identities.extend(keys::parse_identities(text)?);
    }
    // Typically a CI secret that is not defined. Without this check, every
    // image would be reported as encrypted for someone else.
    if identities.is_empty() {
        return Err(JiamiError::NoIdentities);
    }
    let filter = args.filter.compile()?;
    if args.output.is_some() {
        selection::require_single_file(&args.inputs)?;
    }
    let selected = selection::images_to_decrypt(&args.inputs);
    let mut report = Report::new(&args.inputs, selected.failures);
    let mut written = HashSet::new();
    for image in &selected.files {
        let result = decrypt_image(image, &args, &identities, &filter, &mut written);
        report.add(image, result);
    }
    report.finish()
}

/// Decrypts one PNG and restores the file under its (validated) stored path.
///
/// Returns false, without writing anything, when `filter` declines the stored
/// path. `written` holds the files already restored by this run.
fn decrypt_image(
    image: &Path,
    args: &DecryptArgs,
    identities: &[BoxedIdentity],
    filter: &PathFilter,
    written: &mut HashSet<PathBuf>,
) -> Result<bool, JiamiError> {
    let png_bytes = fs::read(image)?;
    // The filter sees the stored path as is. It is only compared here: it is
    // validated later, before it is used to write anything.
    let accept = |header: &Header| {
        let stored = header.relative_path.as_ref().or(header.filename.as_ref());
        filter.matches(stored.map_or(DEFAULT_NAME, String::as_str))
    };
    let Some((header, content)) = decrypt_from_png_if(&png_bytes, identities, accept)? else {
        return Ok(false);
    };

    let target = match &args.output {
        Some(path) => path.clone(),
        None => prepare_target(&args.out_dir, &header)?,
    };
    // `--force` is meant for files of an earlier run. Two images of this run
    // with the same path would otherwise silently destroy one of the files.
    // The resolved path also catches names that differ only by their case.
    if fs::canonicalize(&target).is_ok_and(|real| written.contains(&real)) {
        return Err(JiamiError::DuplicatePath(target.display().to_string()));
    }
    let mut file = open_output(&target, args.force, false)?;
    file.write_all(&content)?;
    written.insert(fs::canonicalize(&target)?);
    if let Some(secs) = header.mtime {
        // Best effort: restoring the date is a convenience, never a reason to
        // fail a decryption that already succeeded.
        let _ = file.set_modified(UNIX_EPOCH + Duration::from_secs(secs).min(far_future()));
    }
    eprintln!("Wrote {}", target.display());
    Ok(true)
}

/// Returns where to restore a file below `out_dir`, and creates the missing
/// directories.
///
/// Symbolic links already present below `out_dir` are refused: with them, a
/// harmless-looking stored path could still write somewhere else. `out_dir`
/// itself may be a link, as the user chose it.
fn prepare_target(out_dir: &Path, header: &Header) -> Result<PathBuf, JiamiError> {
    let relative = match &header.relative_path {
        Some(path) => sanitize_relative_path(path)?,
        None => {
            let name = header.filename.as_deref().unwrap_or(DEFAULT_NAME);
            PathBuf::from(sanitize_stored_filename(name)?)
        }
    };
    // Checked one level at a time, as a link can stand for any directory of the
    // path and not only for the last one.
    let mut target = out_dir.to_path_buf();
    for component in &relative {
        target.push(component);
        if fs::symlink_metadata(&target).is_ok_and(|found| found.is_symlink()) {
            return Err(JiamiError::Usage(format!(
                "refusing to write through the symbolic link {}",
                target.display()
            )));
        }
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(target)
}

/// Outcome of a run over one or several files.
struct Report {
    // `done` and `failures` do not add up to the number of images: those that
    // the patterns decline are counted nowhere.
    /// False for a single file, whose messages stay those of jiami 0.1.
    batch: bool,
    done: usize,
    failures: Vec<Failure>,
}

impl Report {
    /// Starts a report with the problems met while listing the files.
    fn new(inputs: &[PathBuf], failures: Vec<Failure>) -> Self {
        Self {
            batch: selection::is_batch(inputs),
            done: 0,
            failures,
        }
    }

    /// Records the result for one file; `Ok(false)` means "not selected".
    fn add(&mut self, path: &Path, result: Result<bool, JiamiError>) {
        match result {
            Ok(written) => self.done += usize::from(written),
            Err(error) => self.failures.push(Failure {
                path: path.to_path_buf(),
                error,
            }),
        }
    }

    /// Prints the failures together at the end, where they cannot scroll away
    /// behind thousands of successes.
    ///
    /// # Errors
    /// An error when any file failed or when none was selected, so that the
    /// exit status is 0 only if everything asked for was done.
    fn finish(mut self) -> Result<(), JiamiError> {
        if self.failures.is_empty() {
            if self.done == 0 {
                return Err(JiamiError::NothingSelected);
            }
            if self.batch {
                eprintln!("{} file(s) written", self.done);
            }
            return Ok(());
        }
        // A single file keeps the plain `jiami: <reason>` message, on which
        // scripts written for version 0.1 may rely.
        if !self.batch {
            return Err(self.failures.remove(0).error);
        }
        for Failure { path, error } in &self.failures {
            eprintln!("Failed {}: {error}", path.display());
        }
        Err(JiamiError::Batch {
            failed: self.failures.len(),
            done: self.done,
        })
    }
}

/// Upper bound for restored timestamps. A forged huge value would otherwise
/// overflow `SystemTime` arithmetic on some platforms.
fn far_future() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        + Duration::from_secs(60 * 60 * 24 * 365)
}
