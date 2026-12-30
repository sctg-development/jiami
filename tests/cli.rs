//! Tests of the real `jiami` binary on files and directories.
//!
//! The library works on bytes only, so directories, patterns and the safety of
//! the output paths can only be checked through the command line.
//!
//! Each test works in its own temporary folder, so they can run in parallel.
//! `Workspace` prepares that folder: a key pair in `key.txt` and four files in
//! `src/`. Tests that need a dishonest sender use `Workspace::forge`, as the
//! binary itself refuses to write such images.
//!
//! Messages are only compared on a few words: their exact text may change, but
//! the user must always learn which kind of problem happened.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::UNIX_EPOCH,
};

use sctg_jiami::{
    encrypt_to_png,
    keys::{self, KeyKind},
    Header,
};
use tempfile::TempDir;

/// Temporary folder with a key pair and a small tree to encrypt.
struct Workspace {
    // Kept here because the folder is deleted when this value is dropped.
    folder: TempDir,
    public: String,
}

impl Workspace {
    /// Creates the keys and the files. Everything is deleted on drop.
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let (identity, public) = keys::generate_identity(KeyKind::Pq);
        fs::write(folder.path().join("key.txt"), &*identity).unwrap();
        let workspace = Self {
            folder,
            public: public.to_string(),
        };
        // The same name in two directories: a flat restoration would lose one.
        workspace.write("src/a.txt", "top");
        workspace.write("src/2025/a.txt", "old");
        workspace.write("src/2026/été/photo.jpg", "summer");
        workspace.write("src/2026/.hidden", "hidden");
        workspace
    }

    /// Absolute path of a file of the workspace.
    fn path(&self, relative: &str) -> PathBuf {
        self.folder.path().join(relative)
    }

    /// Creates a file and its missing parent directories.
    fn write(&self, relative: &str, content: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Runs `jiami` from the workspace, so arguments can be relative paths.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_jiami"))
            .current_dir(self.folder.path())
            // A key defined on the computer of the developer must not help.
            .env_remove("JIAMI_IDENTITY_KEY")
            .args(args)
            .output()
            .unwrap()
    }

    /// Encrypts for the key of the workspace.
    fn encrypt(&self, args: &[&str]) -> Output {
        self.run(&[&["encrypt", "-r", &self.public], args].concat())
    }

    /// Decrypts with the key of the workspace.
    fn decrypt(&self, args: &[&str]) -> Output {
        self.run(&[&["decrypt", "-i", "key.txt"], args].concat())
    }

    /// Writes an image with a header chosen by the test, as a hostile or a
    /// different sender could do.
    fn forge(&self, image: &str, relative_path: &str, content: &[u8]) {
        let header = Header {
            filename: Some("name.txt".into()),
            relative_path: Some(relative_path.into()),
            ..Header::default()
        };
        let recipient = keys::parse_recipient(&self.public).unwrap();
        let png = encrypt_to_png(content, &header, &[recipient]).unwrap();
        let path = self.path(image);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, png).unwrap();
    }
}

/// Lists the files below `root` as sorted relative paths with `/` separators.
fn files_below(root: &Path) -> Vec<String> {
    fn visit(folder: &Path, prefix: &str, files: &mut Vec<String>) {
        for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.path().is_dir() {
                visit(&entry.path(), &format!("{name}/"), files);
            } else {
                files.push(name);
            }
        }
    }
    let mut files = Vec::new();
    visit(root, "", &mut files);
    files.sort();
    files
}

/// Checks a success, showing the messages of the tool otherwise.
#[track_caller]
fn assert_ok(output: Output) {
    assert!(output.status.success(), "{output:?}");
}

/// Checks a failure and returns its messages.
#[track_caller]
fn failure(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    String::from_utf8(output.stderr).unwrap()
}

/// Main use case. The images must be flat, because a directory name visible in
/// the repository would reveal what the encryption hides.
#[test]
fn a_tree_becomes_flat_images_and_comes_back() {
    let work = Workspace::new();
    assert_ok(work.encrypt(&["src", "--out-dir", "images"]));

    // One image per file, hidden files and accents included.
    let images = files_below(&work.path("images"));
    assert_eq!(images.len(), 4);
    assert!(images.iter().all(|name| !name.contains('/')), "{images:?}");

    assert_ok(work.decrypt(&["images", "-d", "out"]));
    let files = files_below(&work.path("src"));
    assert_eq!(files_below(&work.path("out")), files);
    for file in files {
        let read = |root: &str| fs::read(work.path(root).join(&file)).unwrap();
        assert_eq!(read("src"), read("out"), "{file}");
    }
}

/// Patterns apply to the original paths. While decrypting, these are only known
/// once an image is opened, so both directions need their own check.
#[test]
fn patterns_select_files_on_both_sides() {
    let work = Workspace::new();
    assert_ok(work.encrypt(&["src", "--glob", "**/*.jpg", "--out-dir", "photos"]));
    assert_eq!(files_below(&work.path("photos")).len(), 1);
    // A regular expression is not anchored, unlike a glob: `^` is needed.
    assert_ok(work.encrypt(&["src", "--regex", "^202[56]/a", "--out-dir", "old"]));
    assert_eq!(files_below(&work.path("old")).len(), 1);

    assert_ok(work.encrypt(&["src", "--out-dir", "images"]));
    // `*` does not cross directories: `2025/a.txt` must not be restored.
    assert_ok(work.decrypt(&["images", "-d", "globbed", "--glob", "*.txt"]));
    assert_eq!(files_below(&work.path("globbed")), ["a.txt"]);
    assert_ok(work.decrypt(&["images", "-d", "matched", "--regex", "(^|/)a\\.txt$"]));
    assert_eq!(files_below(&work.path("matched")), ["2025/a.txt", "a.txt"]);
}

/// A mistyped pattern must not look like a successful backup, after which the
/// user could delete the originals.
#[test]
fn selecting_nothing_is_an_error() {
    let work = Workspace::new();
    let args = ["src", "--glob", "*.typo", "--out-dir", "images"];
    assert!(failure(work.encrypt(&args)).contains("no file to process"));
}

/// The promise made to users who already have images.
///
/// The image comes from the real 0.1.0 binary (see `fixtures/README.md`). One
/// written by the current code would only prove that it agrees with itself.
#[test]
fn images_of_version_0_1_0_stay_readable() {
    let work = Workspace::new();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let key = fixtures.join("v0.1.0-test-key.txt");
    let image = fixtures.join("v0.1.0.png");
    assert_ok(work.run(&[
        "decrypt",
        "-i",
        key.to_str().unwrap(),
        image.to_str().unwrap(),
        "-d",
        "out",
    ]));
    let restored = work.path("out/legacy.txt");
    assert_eq!(fs::read(&restored).unwrap(), b"written by jiami 0.1.0\n");
    // The date is part of the promise too: it is stored in the same header.
    let modified = fs::metadata(&restored).unwrap().modified().unwrap();
    let seconds = modified.duration_since(UNIX_EPOCH).unwrap().as_secs();
    assert_eq!(seconds, 1_767_319_445);
}

/// Anyone who knows the public key can choose the stored path, so it must
/// never lead outside the output directory. One bad image must not prevent
/// the user from recovering the others either.
#[test]
fn hostile_paths_are_refused_and_the_rest_is_restored() {
    let work = Workspace::new();
    work.forge("images/1.png", "../escaped.txt", b"bad");
    work.forge("images/2.png", "good/file.txt", b"good");
    let messages = failure(work.decrypt(&["images", "-d", "out"]));
    assert!(messages.contains("unsafe filename"), "{messages}");
    assert!(messages.contains("1 failed, 1 succeeded"), "{messages}");
    assert!(!work.path("escaped.txt").exists());
    assert_eq!(files_below(&work.path("out")), ["good/file.txt"]);
}

/// `--force` replaces older files, never one that was just restored.
#[test]
fn force_does_not_lose_a_file_of_the_same_run() {
    let work = Workspace::new();
    work.write("out/dir/a.txt", "from an earlier run");
    work.forge("images/1.png", "dir/a.txt", b"first");
    work.forge("images/2.png", "dir/a.txt", b"second");
    // Images are read in the order of their names, so the first one wins.
    let messages = failure(work.decrypt(&["images", "-d", "out", "--force"]));
    assert!(messages.contains("same destination"), "{messages}");
    assert_eq!(fs::read(work.path("out/dir/a.txt")).unwrap(), b"first");
}

/// Files given directly are stored under their bare name, so two of them can
/// collide. Checked before the first write: a half-written batch would leave
/// images that cannot be told apart, as their names are hashes.
#[test]
fn conflicting_names_are_refused_before_writing() {
    let work = Workspace::new();
    // Encrypting `src` instead would work, as the paths then differ.
    let args = ["src/a.txt", "src/2025/a.txt", "--out-dir", "images"];
    assert!(failure(work.encrypt(&args)).contains("same destination"));
    // Not even the output directory may be created.
    assert!(!work.path("images").exists());
}

/// Overlapping inputs are common with shell patterns. The same file seen twice
/// is not a conflict, unlike two files with the same name.
#[test]
fn a_file_given_twice_is_encrypted_once() {
    let work = Workspace::new();
    assert_ok(work.encrypt(&["src", "src/a.txt", "--out-dir", "images"]));
    assert_eq!(files_below(&work.path("images")).len(), 4);
}

/// Otherwise a second run would encrypt the images of the first one.
#[test]
fn the_output_cannot_be_inside_the_input() {
    let work = Workspace::new();
    // The second directory does not exist yet: the check must work from its
    // closest existing parent.
    for out_dir in ["src", "src/images/new"] {
        let messages = failure(work.encrypt(&["src", "--out-dir", out_dir]));
        assert!(messages.contains("inside the input"), "{messages}");
    }
    assert_eq!(files_below(&work.path("src")).len(), 4);
}

/// With several files, each one would replace the previous one at that path.
/// The single-file usage of version 0.1 must keep working.
#[test]
fn an_exact_output_needs_a_single_file() {
    let work = Workspace::new();
    assert!(failure(work.encrypt(&["src", "-o", "x.png"])).contains("exactly one"));
    assert_ok(work.encrypt(&["src/a.txt", "-o", "x.png"]));
    assert_ok(work.decrypt(&["x.png", "-o", "y.txt"]));
    assert_eq!(fs::read(work.path("y.txt")).unwrap(), b"top");
}

/// The rest of a long batch is still worth doing, but the exit status and the
/// messages must tell that something is missing.
#[test]
fn a_missing_input_does_not_stop_the_others() {
    let work = Workspace::new();
    // The missing input comes first, to prove that the run goes on after it.
    let messages = failure(work.encrypt(&["missing", "src", "--out-dir", "images"]));
    assert!(messages.contains("Failed missing"), "{messages}");
    assert_eq!(files_below(&work.path("images")).len(), 4);
}

/// CI jobs have secrets as text, not as files.
#[test]
fn the_private_key_can_be_given_without_a_file() {
    let work = Workspace::new();
    let file = fs::read_to_string(work.path("key.txt")).unwrap();
    let key = file.lines().last().unwrap();
    assert_ok(work.encrypt(&["src", "--out-dir", "images"]));

    assert_ok(work.run(&["decrypt", "-k", key, "images", "-d", "argument"]));
    assert_eq!(files_below(&work.path("argument")).len(), 4);

    let with_variable = |value: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_jiami"))
            .current_dir(work.folder.path())
            .env("JIAMI_IDENTITY_KEY", value)
            .args(args)
            .output()
            .unwrap()
    };
    // The whole key file pasted as a secret must work too.
    assert_ok(with_variable(
        &file,
        &["decrypt", "images", "-d", "variable"],
    ));
    assert_eq!(files_below(&work.path("variable")).len(), 4);

    // An undefined secret is an empty text for most CI systems.
    let messages = failure(with_variable("", &["decrypt", "images", "-d", "none"]));
    assert!(messages.contains("no identity"), "{messages}");

    // Neither the help nor an error may copy the key into a log.
    let help = with_variable(key, &["decrypt", "--help"]);
    assert!(!String::from_utf8(help.stdout).unwrap().contains(key));
    let typo = format!("{key}X");
    let messages = failure(with_variable(&typo, &["decrypt", "images", "-d", "none"]));
    assert!(!messages.contains(key), "{messages}");
}

/// Links need special rights on Windows, hence the restriction.
#[cfg(unix)]
#[test]
fn symbolic_links_are_never_followed() {
    use std::os::unix::fs::symlink;
    let work = Workspace::new();
    work.write("elsewhere/secret.txt", "secret");
    // Encryption: the target of the link must not be published by surprise.
    symlink(work.path("elsewhere"), work.path("src/link")).unwrap();
    assert_ok(work.encrypt(&["src", "--out-dir", "images"]));
    assert_eq!(files_below(&work.path("images")).len(), 4);

    // Decryption: the stored path looks harmless, but an existing link would
    // send the file elsewhere.
    fs::create_dir(work.path("out")).unwrap();
    symlink(work.path("elsewhere"), work.path("out/dir")).unwrap();
    work.forge("bad.png", "dir/new.txt", b"bad");
    let messages = failure(work.decrypt(&["bad.png", "-d", "out"]));
    assert!(messages.contains("symbolic link"), "{messages}");
    assert!(!work.path("elsewhere/new.txt").exists());
}

/// Such a name could be encrypted but never restored: better said right away.
#[cfg(unix)]
#[test]
fn names_that_could_not_be_restored_are_reported() {
    let work = Workspace::new();
    // Allowed by Unix, forbidden by Windows: `decrypt` refuses it everywhere.
    work.write("src/what?.txt", "x");
    let messages = failure(work.encrypt(&["src", "--out-dir", "images"]));
    assert!(messages.contains("rename the file"), "{messages}");
    assert_eq!(files_below(&work.path("images")).len(), 4);
}
