//! Turns the paths and patterns of the command line into a list of files.
//!
//! Private to the binary: the library never touches the file system.
//!
//! Everything is listed and checked before the first output is written, so a
//! conflict between two files is reported while nothing has changed on disk.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::RegexSet;
use sctg_jiami::{filename::sanitize_relative_path, JiamiError};
use walkdir::WalkDir;

/// Patterns given with `--glob` and `--regex`.
pub struct PathFilter {
    globs: GlobSet,
    regexes: RegexSet,
}

impl PathFilter {
    /// Compiles the patterns. Without any pattern, every path matches.
    ///
    /// # Errors
    /// [`JiamiError::InvalidPattern`] when a pattern has a syntax error.
    pub fn new(globs: &[String], regexes: &[String]) -> Result<Self, JiamiError> {
        let mut builder = GlobSetBuilder::new();
        for glob in globs {
            // `*` must stop at `/`, as in a shell or in `.gitignore`;
            // `**` is the way to cross directories.
            let glob = GlobBuilder::new(glob)
                .literal_separator(true)
                .build()
                .map_err(|error| JiamiError::InvalidPattern(error.to_string()))?;
            builder.add(glob);
        }
        Ok(Self {
            globs: builder
                .build()
                .map_err(|error| JiamiError::InvalidPattern(error.to_string()))?,
            regexes: RegexSet::new(regexes)
                .map_err(|error| JiamiError::InvalidPattern(error.to_string()))?,
        })
    }

    /// Tells whether `path` matches at least one pattern, of either kind.
    ///
    /// `path` is the stored path, with `/` separators on every platform, so
    /// one pattern gives the same result everywhere.
    pub fn matches(&self, path: &str) -> bool {
        (self.globs.is_empty() && self.regexes.is_empty())
            || self.globs.is_match(path)
            || self.regexes.is_match(path)
    }
}

/// One file to encrypt.
#[derive(Debug)]
pub struct SourceFile {
    /// Where to read the file.
    pub path: PathBuf,
    /// Path to store: relative to the directory given by the user, or only the
    /// file name for a file given directly.
    pub stored: String,
}

/// An input that could not be processed. The rest of the batch goes on.
#[derive(Debug)]
pub struct Failure {
    /// File or directory concerned.
    pub path: PathBuf,
    /// Reason, shown to the user.
    pub error: JiamiError,
}

/// Files found, and what could not be read while looking for them.
#[derive(Debug)]
pub struct Selection<T> {
    /// Files to process, in a stable order.
    pub files: Vec<T>,
    /// Unreadable directories, missing inputs and names that cannot be stored.
    pub failures: Vec<Failure>,
}

/// Tells whether the inputs are handled as a batch, with a final summary,
/// rather than as the single file of the original command line.
pub fn is_batch(inputs: &[PathBuf]) -> bool {
    inputs.len() != 1 || inputs[0].is_dir()
}

/// Refuses `--output` when several files could be written to that one path.
///
/// # Errors
/// [`JiamiError::Usage`] when the inputs are a batch.
pub fn require_single_file(inputs: &[PathBuf]) -> Result<(), JiamiError> {
    if is_batch(inputs) {
        return Err(JiamiError::Usage(
            "--output needs exactly one input file; use --out-dir for several files".into(),
        ));
    }
    Ok(())
}

/// Refuses an output directory located in a directory to encrypt.
///
/// The next run would encrypt the images of this one again. Skipping the
/// output directory instead would silently leave out the originals it may hold.
///
/// # Errors
/// [`JiamiError::Usage`] for such a layout, or an I/O error when a path cannot
/// be resolved.
pub fn refuse_nested_output(inputs: &[PathBuf], out_dir: &Path) -> Result<(), JiamiError> {
    // The output directory may not exist yet: its closest existing parent then
    // tells where it will be created.
    let absolute = std::path::absolute(out_dir)?;
    let existing = absolute
        .ancestors()
        .find(|path| path.exists())
        .unwrap_or(&absolute);
    // Resolved paths, because links or `..` can hide that both are related.
    let existing = fs::canonicalize(existing)?;
    for input in inputs.iter().filter(|input| input.is_dir()) {
        if existing.starts_with(fs::canonicalize(input)?) {
            return Err(JiamiError::Usage(format!(
                "the output directory {} is inside the input directory {}; \
                 choose another one with --out-dir",
                out_dir.display(),
                input.display()
            )));
        }
    }
    Ok(())
}

/// Lists the files to encrypt.
///
/// Directories are walked recursively, hidden files included. Symbolic links
/// found inside are not followed: they could lead outside the directory, and
/// so publish something the user did not mean to. A link given directly is
/// followed, as this is an explicit choice.
///
/// # Errors
/// [`JiamiError::DuplicatePath`] when two different files have the same stored
/// path: one of them could not be restored.
pub fn files_to_encrypt(
    inputs: &[PathBuf],
    filter: &PathFilter,
) -> Result<Selection<SourceFile>, JiamiError> {
    let mut found = Selection {
        files: Vec::new(),
        failures: Vec::new(),
    };
    for input in inputs {
        if input.is_dir() {
            walk_sources(input, filter, &mut found);
            continue;
        }
        // Not validated, unlike the names found in a directory: this file can
        // still be restored under another name with `decrypt --output`.
        let stored = input
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if filter.matches(&stored) {
            found.files.push(SourceFile {
                path: input.clone(),
                stored,
            });
        }
    }
    found.files = without_duplicates(found.files)?;
    Ok(found)
}

/// Adds the files below `root` to `found`.
fn walk_sources(root: &Path, filter: &PathFilter, found: &mut Selection<SourceFile>) {
    // Sorted, so that messages come in the same order on every system.
    for entry in WalkDir::new(root).min_depth(1).sort_by_file_name() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                found.failures.push(walk_failure(root, error));
                continue;
            }
        };
        if entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path().to_path_buf();
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let parts: Option<Vec<&str>> = relative.iter().map(|part| part.to_str()).collect();
        let Some(stored) = parts.map(|parts| parts.join("/")) else {
            // The format stores UTF-8. Replacing the unknown bytes could give
            // two files the same name.
            found.failures.push(Failure {
                path,
                error: JiamiError::UnstorableName,
            });
            continue;
        };
        if !filter.matches(&stored) {
            continue;
        }
        if !entry.file_type().is_file() {
            // Said aloud: the user may believe that the target is saved too.
            eprintln!("Skipped {} (not a regular file)", path.display());
        } else if sanitize_relative_path(&stored).is_err() {
            found.failures.push(Failure {
                path,
                error: JiamiError::UnstorableName,
            });
        } else {
            found.files.push(SourceFile { path, stored });
        }
    }
}

/// Removes files listed twice, and refuses different files that would be
/// restored at the same place.
fn without_duplicates(files: Vec<SourceFile>) -> Result<Vec<SourceFile>, JiamiError> {
    let mut seen: HashMap<String, PathBuf> = HashMap::new();
    let mut unique = Vec::new();
    for file in files {
        // A missing file keeps its own path; reading it reports the problem.
        let real = fs::canonicalize(&file.path).unwrap_or_else(|_| file.path.clone());
        match seen.get(&file.stored) {
            // Same file reached twice, for example through a directory and
            // directly.
            Some(other) if *other == real => {}
            Some(other) => {
                return Err(JiamiError::DuplicatePath(format!(
                    "{} ({} and {})",
                    file.stored,
                    other.display(),
                    real.display()
                )));
            }
            None => {
                seen.insert(file.stored.clone(), real);
                unique.push(file);
            }
        }
    }
    Ok(unique)
}

/// Lists the images to decrypt.
///
/// In a directory, only `.png` files are taken, at any depth. A file given
/// directly is accepted whatever its extension.
pub fn images_to_decrypt(inputs: &[PathBuf]) -> Selection<PathBuf> {
    let mut found = Selection {
        files: Vec::new(),
        failures: Vec::new(),
    };
    for input in inputs {
        if !input.is_dir() {
            found.files.push(input.clone());
            continue;
        }
        for entry in WalkDir::new(input).sort_by_file_name() {
            match entry {
                Ok(entry) => {
                    let is_png = entry
                        .path()
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("png"));
                    if is_png && entry.file_type().is_file() {
                        found.files.push(entry.into_path());
                    }
                }
                Err(error) => found.failures.push(walk_failure(input, error)),
            }
        }
    }
    // An image listed twice would fail the second time, as its file exists.
    let mut seen = HashSet::new();
    found
        .files
        .retain(|path| seen.insert(fs::canonicalize(path).unwrap_or_else(|_| path.clone())));
    found
}

/// Converts an error of the directory walk, keeping the path concerned.
fn walk_failure(root: &Path, error: walkdir::Error) -> Failure {
    Failure {
        path: error.path().unwrap_or(root).to_path_buf(),
        error: JiamiError::Io(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(globs: &[&str], regexes: &[&str]) -> PathFilter {
        let owned = |list: &[&str]| list.iter().map(|text| text.to_string()).collect::<Vec<_>>();
        PathFilter::new(&owned(globs), &owned(regexes)).unwrap()
    }

    #[test]
    fn no_pattern_matches_everything() {
        assert!(filter(&[], &[]).matches("a/b.jpg"));
    }

    /// The difference between `*` and `**` is documented for users.
    #[test]
    fn a_single_star_stays_in_its_directory() {
        assert!(filter(&["*.jpg"], &[]).matches("b.jpg"));
        assert!(!filter(&["*.jpg"], &[]).matches("a/b.jpg"));
        assert!(filter(&["**/*.jpg"], &[]).matches("b.jpg"));
        assert!(filter(&["**/*.jpg"], &[]).matches("a/c/b.jpg"));
    }

    #[test]
    fn one_matching_pattern_of_any_kind_is_enough() {
        let filter = filter(&["*.jpg"], &["^2026/"]);
        assert!(filter.matches("b.jpg"));
        assert!(filter.matches("2026/b.txt"));
        assert!(!filter.matches("2025/b.txt"));
    }

    #[test]
    fn bad_patterns_are_reported() {
        for (glob, regex) in [(vec!["[".to_string()], vec![]), (vec![], vec!["(".into()])] {
            assert!(matches!(
                PathFilter::new(&glob, &regex),
                Err(JiamiError::InvalidPattern(_))
            ));
        }
    }
}
