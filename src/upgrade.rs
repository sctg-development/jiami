//! `jiami upgrade`: replaces the running program by the latest release.
//!
//! Steps, each of which must succeed before the next one:
//!
//! 1. find the latest version;
//! 2. download the archive of this platform and check it;
//! 3. run the new binary once, to prove that it works on this computer;
//! 4. put it in place of the current one.
//!
//! The installed program is only touched by the last step, so any earlier
//! failure leaves it as it was.
//!
//! Everything is done by this program: no `curl`, `tar` or other tool has to be
//! installed, so the command behaves the same on every platform. The list of
//! certificate authorities is embedded too. The price is a TLS library in the
//! binary, used by this command only.

use std::{
    env, fs,
    io::Read,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

use flate2::read::GzDecoder;
use sctg_jiami::JiamiError;
use semver::Version;
use sha2::{Digest, Sha256};
use ureq::{
    tls::{TlsConfig, TlsProvider},
    Agent,
};

/// Only source of new versions. Not configurable: an option to change it would
/// be a convenient way to make someone install another program.
const REPOSITORY: &str = "sctg-development/jiami";

/// Upper bound for a download and for the extracted program. Releases weigh a
/// few megabytes; the limit stops a wrong answer from filling the memory.
const MAX_BYTES: u64 = 100 * 1024 * 1024;

/// Runs `jiami upgrade`; with `check_only`, nothing is installed.
///
/// # Errors
/// [`JiamiError::Upgrade`] when a step fails. The current program is then
/// unchanged.
pub fn run(check_only: bool) -> Result<(), JiamiError> {
    let current = parse_version(env!("CARGO_PKG_VERSION"))?;
    let agent = https_agent();
    let latest = latest_version(&agent)?;
    // "Not newer" rather than "equal": a build from source can be ahead of the
    // last release and must not be downgraded.
    if latest <= current {
        eprintln!("jiami {current} is up to date (latest release: {latest})");
        return Ok(());
    }
    if check_only {
        eprintln!("jiami {latest} is available (installed: {current}); run `jiami upgrade`");
        return Ok(());
    }
    let archive_name = archive_name(&latest, env::consts::OS, env::consts::ARCH)?;

    // Resolved, so that a link in a `bin` folder keeps pointing to the program
    // instead of being replaced by it.
    let program = fs::canonicalize(env::current_exe()?)?;
    let folder = program
        .parent()
        .ok_or_else(|| failed("the program has no parent folder"))?;
    // Next to the program: a rename is only atomic within one file system. It
    // also reveals missing rights before anything is downloaded.
    let staging = tempfile::Builder::new()
        .prefix(".jiami-upgrade-")
        .tempdir_in(folder)
        .map_err(|error| {
            failed(format!(
                "cannot write to {} ({error}); run the command with the rights used to install jiami",
                folder.display()
            ))
        })?;

    eprintln!("Downloading jiami {latest}...");
    let release = format!("https://github.com/{REPOSITORY}/releases/download/v{latest}");
    let archive = download(&agent, &format!("{release}/{archive_name}"))?;
    let sums = download(&agent, &format!("{release}/SHA256SUMS"))?;
    verify_checksum(&String::from_utf8_lossy(&sums), &archive_name, &archive)?;

    let candidate = staging
        .path()
        .join(format!("jiami{}", env::consts::EXE_SUFFIX));
    fs::write(&candidate, extract_program(&archive, &archive_name)?)?;
    make_executable(&candidate)?;
    check_candidate(&candidate, &latest)?;
    install(&candidate, &program)?;
    eprintln!("Upgraded {} from {current} to {latest}", program.display());
    Ok(())
}

/// Shortens the creation of the only error kind of this module.
fn failed(reason: impl Into<String>) -> JiamiError {
    JiamiError::Upgrade(reason.into())
}

/// Parses `1.2.3`. Strict on purpose: the version becomes part of a URL and of
/// file names, and this leaves no room for `/` or `..`.
fn parse_version(text: &str) -> Result<Version, JiamiError> {
    Version::parse(text).map_err(|error| failed(format!("invalid version {text:?}: {error}")))
}

/// Prepares the HTTPS client.
///
/// The usual proxy variables (`HTTPS_PROXY`, `NO_PROXY`...) are followed.
fn https_agent() -> Agent {
    // Deprecated by rustls only for its lack of post-quantum key exchange, which
    // protects secrets recorded today. Releases are public: what matters here
    // is that the server is authentic, and `ring` checks that as well.
    #[allow(deprecated)]
    let crypto = Arc::new(rustls::crypto::ring::default_provider());
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        // Given explicitly, because `ureq` would otherwise expect `aws-lc-rs`.
        .unversioned_rustls_crypto_provider(crypto)
        .build();
    Agent::config_builder()
        // Also applies to redirections: never fall back to plain HTTP.
        .https_only(true)
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        // Long enough for a slow connection, but never blocked for ever.
        .timeout_recv_body(Some(Duration::from_secs(600)))
        .build()
        .into()
}

/// Asks GitHub for the latest release, pre-releases excluded.
///
/// The page `/releases/latest` redirects to the page of the tag, which is all
/// we need. Unlike the API, it has no hourly quota shared by all the users of
/// one network, and there is no JSON to parse.
fn latest_version(agent: &Agent) -> Result<Version, JiamiError> {
    let url = format!("https://github.com/{REPOSITORY}/releases/latest");
    let response = agent
        .head(&url)
        .config()
        // The redirection is the answer, so it must not be followed.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .build()
        .call()
        .map_err(|error| failed(format!("cannot reach {url}: {error}")))?;
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    version_from_redirect(location)
}

/// Extracts the version from the address of a release page.
fn version_from_redirect(url: &str) -> Result<Version, JiamiError> {
    let prefix = format!("https://github.com/{REPOSITORY}/releases/tag/v");
    let version = url
        .trim()
        .strip_prefix(&prefix)
        .ok_or_else(|| failed(format!("unexpected answer from GitHub: {url:?}")))?;
    parse_version(version)
}

/// Returns the name of the release archive for a platform, given the values of
/// `std::env::consts`. Must match the targets of `release.yml`.
fn archive_name(version: &Version, os: &str, arch: &str) -> Result<String, JiamiError> {
    let system = match os {
        "macos" => "apple-darwin",
        "windows" => "pc-windows-msvc",
        // Static, so it also replaces a build made for glibc.
        "linux" => "unknown-linux-musl",
        _ => return Err(failed(format!("no release for {os}; build from source"))),
    };
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(failed(format!(
            "no release for {arch} processors; build from source"
        )));
    }
    // Windows has a `.zip` too, meant for people. Reading a single format
    // everywhere means less code, tested on every platform.
    Ok(format!("jiami-{version}-{arch}-{system}.tar.gz"))
}

/// Downloads a file into memory.
fn download(agent: &Agent, url: &str) -> Result<Vec<u8>, JiamiError> {
    agent
        .get(url)
        .call()
        .and_then(|mut response| {
            response
                .body_mut()
                .with_config()
                .limit(MAX_BYTES)
                .read_to_vec()
        })
        .map_err(|error| failed(format!("cannot download {url}: {error}")))
}

/// Checks `content` against the line of `name` in a `SHA256SUMS` file.
///
/// This detects a damaged download. It says nothing about the origin of the
/// file, as the sums come from the same place: only HTTPS vouches for it.
fn verify_checksum(sums: &str, name: &str, content: &[u8]) -> Result<(), JiamiError> {
    let expected = sums
        .lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        // `sha256sum` writes `*` before the names of files read as binary.
        .find(|(_, file)| file.trim_start().trim_start_matches('*') == name)
        .map(|(sum, _)| sum)
        .ok_or_else(|| failed(format!("no checksum published for {name}")))?;
    let actual: String = Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(failed(format!("the checksum of {name} does not match")));
    }
    Ok(())
}

/// Returns the content of the program held by the archive.
///
/// Only the expected file is read, and nothing is unpacked on disk, so the
/// archive has no say in what is written, or where.
fn extract_program(archive: &[u8], archive_name: &str) -> Result<Vec<u8>, JiamiError> {
    // Layout made by `release.yml`: one folder named after the archive.
    let expected = Path::new(archive_name.trim_end_matches(".tar.gz"))
        .join(format!("jiami{}", env::consts::EXE_SUFFIX));
    let mut archive = tar::Archive::new(GzDecoder::new(archive));
    for entry in archive.entries()? {
        let entry = entry?;
        if entry.header().entry_type().is_file() && entry.path()? == expected {
            let mut content = Vec::new();
            // One byte more than the limit, to detect a file that exceeds it.
            entry.take(MAX_BYTES + 1).read_to_end(&mut content)?;
            if content.len() as u64 > MAX_BYTES {
                return Err(failed("the program in the archive is too large"));
            }
            return Ok(content);
        }
    }
    Err(failed(format!(
        "{} is missing from the archive",
        expected.display()
    )))
}

/// Allows the new program to be started. Windows decides by the extension.
fn make_executable(program: &Path) -> Result<(), JiamiError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(program, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = program;
    Ok(())
}

/// Runs the new program once and compares the version that it announces.
///
/// A program that cannot start here (wrong processor, system too old) would
/// otherwise replace a working one, and could not even upgrade itself later.
fn check_candidate(candidate: &Path, version: &Version) -> Result<(), JiamiError> {
    let output = Command::new(candidate)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| failed(format!("the new program does not start: {error}")))?;
    let announced = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || announced.trim() != format!("jiami {version}") {
        return Err(failed(format!(
            "the downloaded program announces {:?} instead of version {version}",
            announced.trim()
        )));
    }
    Ok(())
}

/// Puts `candidate` in place of `program`, the running executable.
#[cfg(unix)]
fn install(candidate: &Path, program: &Path) -> Result<(), JiamiError> {
    // Keeps the rights chosen at installation, for example no access for
    // other users.
    fs::set_permissions(candidate, fs::metadata(program)?.permissions())?;
    // Atomic: at any time the path holds either the old or the new program.
    // The running process keeps using the old file until it ends.
    fs::rename(candidate, program)?;
    Ok(())
}

/// Puts `candidate` in place of the running executable.
#[cfg(windows)]
fn install(candidate: &Path, _program: &Path) -> Result<(), JiamiError> {
    // The running file can be renamed but not deleted. The crate moves it
    // aside and has it removed once this process has ended.
    self_replace::self_replace(candidate)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anything unexpected in the answer must stop the upgrade, as it ends up
    /// in the address of the download.
    #[test]
    fn only_a_release_page_of_the_repository_gives_a_version() {
        let page = "https://github.com/sctg-development/jiami/releases/tag/";
        let version = version_from_redirect(&format!("{page}v1.2.3\n")).unwrap();
        assert_eq!(version, Version::new(1, 2, 3));
        for bad in [
            String::new(),
            format!("{page}latest"),
            format!("{page}v1.2"),
            format!("{page}v1.2.3/../../x"),
            "https://example.com/sctg-development/jiami/releases/tag/v1.2.3".into(),
        ] {
            assert!(version_from_redirect(&bad).is_err(), "{bad:?}");
        }
    }

    /// A change in `release.yml`
    /// would make `upgrade` fail for programs already installed.
    #[test]
    fn archive_names_match_the_published_ones() {
        let version = Version::new(0, 1, 0);
        for (os, arch, expected) in [
            (
                "macos",
                "aarch64",
                "jiami-0.1.0-aarch64-apple-darwin.tar.gz",
            ),
            (
                "windows",
                "x86_64",
                "jiami-0.1.0-x86_64-pc-windows-msvc.tar.gz",
            ),
            (
                "linux",
                "x86_64",
                "jiami-0.1.0-x86_64-unknown-linux-musl.tar.gz",
            ),
        ] {
            assert_eq!(archive_name(&version, os, arch).unwrap(), expected);
        }
        assert!(archive_name(&version, "freebsd", "x86_64").is_err());
        assert!(archive_name(&version, "linux", "riscv64").is_err());
    }

    #[test]
    fn a_checksum_must_be_listed_and_match() {
        // SHA-256 of `abc`, from the test vectors of the standard.
        let sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let sums = format!("{}  other\n{sum}  file\n", "0".repeat(64));
        assert!(verify_checksum(&sums, "file", b"abc").is_ok());
        assert!(verify_checksum(&sums, "file", b"abd").is_err());
        assert!(verify_checksum(&sums, "other", b"abc").is_err());
        assert!(verify_checksum(&sums, "missing", b"abc").is_err());
    }

    /// Builds an archive like those of `release.yml`, with one more file
    /// before the program.
    fn sample_archive(root: &str) -> Vec<u8> {
        let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(gzip);
        for (name, content) in [
            ("README.md".to_string(), "text"),
            (format!("jiami{}", env::consts::EXE_SUFFIX), "new program"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            builder
                .append_data(&mut header, format!("{root}/{name}"), content.as_bytes())
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn only_the_expected_program_is_extracted() {
        let archive = sample_archive("jiami-1.0.0-test");
        let content = extract_program(&archive, "jiami-1.0.0-test.tar.gz").unwrap();
        assert_eq!(content, b"new program");
        // The folder is part of the check: an archive of another version or
        // platform must not be accepted.
        assert!(extract_program(&archive, "jiami-2.0.0-test.tar.gz").is_err());
        assert!(extract_program(b"not an archive", "jiami-1.0.0-test.tar.gz").is_err());
    }
}
