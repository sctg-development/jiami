# jiami

Encrypt any file with [age](https://age-encryption.org) and store it as a PNG
image that looks like noise.

`jiami` lets you keep private files, typically photos, in a **public** Git
repository. The repository then contains ordinary-looking images instead of
opaque binary blobs, while the content stays protected by modern encryption.

> **Status:** early release, not independently audited. The cryptography is
> delegated to the `age` library, but the container and PNG layers are new
> code. Read [Security](#security) before relying on it.

## Features

- **Any file type**, up to 100 MiB (the hard per-file limit of GitHub).
- **age keys**: post-quantum hybrid keys (default) and classic x25519 keys.
- **Several recipients**: encrypt once, and any listed recipient can decrypt.
- **Whole directories**: one image per file in a flat folder, and the original
  tree is rebuilt on decryption. Glob and regex patterns select files.
- **Original file name, path and modification time are stored encrypted** inside
  the file. The output file gets a neutral hash-based name.
- **Extensible container format**: new metadata fields can be added without
  breaking older readers.
- **Cross-platform**: Linux, macOS and Windows.
- **Tampering and truncation are detected** (every chunk is authenticated).

## How it works

```text
file ─► container (name, date, extensible fields + content)
     ─► age encryption to N recipients
     ─► PNG whose pixels are the (masked) encrypted bytes
```

The result is a valid 8-bit RGB PNG of pseudo-random noise, only a fraction of
a percent larger than the original file. Noise cannot be compressed, so no
compression is applied.

Details are in the [design manual](docs/README.md).

## Installation

### Pre-built binaries

Each [release](../../releases) provides static binaries, a `SHA256SUMS` file
and a signed build provenance attestation:

| Platform | Archive |
|---|---|
| macOS, Intel | `jiami-<version>-x86_64-apple-darwin.tar.gz` |
| macOS, Apple silicon | `jiami-<version>-aarch64-apple-darwin.tar.gz` |
| Windows, x86-64 | `jiami-<version>-x86_64-pc-windows-msvc.zip` |
| Windows, ARM64 | `jiami-<version>-aarch64-pc-windows-msvc.zip` |
| Linux, x86-64 (musl, static) | `jiami-<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM64 (musl, static) | `jiami-<version>-aarch64-unknown-linux-musl.tar.gz` |

Verify a download before using it:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify <archive> --repo <owner>/<repository>
```

### From source

You need Rust 1.89 or newer.

```sh
git clone <repository-url>
cd <repository-directory>
cargo install --path .
```

This installs the `jiami` binary.

## Usage

### 1. Create a key pair

```sh
jiami keygen -o key.txt
# Public key: age1pq1...   (printed on stderr)
```

`key.txt` is your **private** identity. Keep it safe and never commit it.
Add `--classic` to create a classic x25519 key instead of a post-quantum one.

### 2. Encrypt

```sh
# One recipient
jiami encrypt -r age1pq1... holiday.jpg --out-dir encrypted/

# Several recipients: repeat -r and/or use a file with one key per line
jiami encrypt -r age1pq1...alice -R team-keys.txt holiday.jpg --out-dir encrypted/
```

The output is named after a hash, for example `encrypted/f7b16aea....png`, so
the original name does not appear in your repository. Use `-o path.png` to
choose the exact output path.

#### Directories

```sh
# Every file below photos/, hidden ones included, one image each
jiami encrypt -R team-keys.txt photos/ --out-dir encrypted/

# Only some of them
jiami encrypt -R team-keys.txt photos/ --out-dir encrypted/ --glob '**/*.jpg'
jiami encrypt -R team-keys.txt photos/ --out-dir encrypted/ --regex '^2026/.*\.(jpg|png)$'
```

- Paths are stored relative to the directory you give: `photos/2026/a.jpg` is
  stored as `2026/a.jpg`. Give `photos/` rather than `photos/*`, which would
  make each sub-directory a separate root.
- Patterns apply to that stored path, with `/` on every system. Quote them, so
  that your shell does not expand them. `*` stays within a directory and `**`
  crosses them: use `**/*.jpg` for all levels. Both options can be repeated; a
  file is kept when any pattern matches.
- Symbolic links are skipped and empty directories are not kept.
- The output directory cannot be inside the input directory.
- Encrypting a directory again writes a complete new set of images.
- When a file fails, the others are still processed; the failures are listed at
  the end and the exit status is 1.

### 3. Decrypt

```sh
jiami decrypt -i key.txt encrypted/f7b16aea....png -d restored/
```

The file comes back with its original name and modification time. Give a
directory to restore everything it holds, with the original tree:

```sh
jiami decrypt -i key.txt encrypted/ -d restored/
jiami decrypt -i key.txt encrypted/ -d restored/ --glob '2026/**'
```

#### In CI/CD

The private key can be given as text instead of a file:

```yaml
# GitHub Actions
- run: jiami decrypt encrypted/ -d restored/
  env:
    JIAMI_IDENTITY_KEY: ${{ secrets.JIAMI_IDENTITY_KEY }}
```

The secret holds either the `AGE-SECRET-KEY-...` line or the whole key file.
`-k AGE-SECRET-KEY-...` does the same as an option, but a command line is visible
in the list of processes, in the shell history and sometimes in logs: prefer the
variable. For encryption, `-r age1pq1...` already takes the public key directly.

The [CI/CD guide](skills/jiami/references/ci.md) shows how to install `jiami` in a
GitHub workflow, encrypt and decrypt, with a complete example.

Names are encrypted, so a pattern has to open every image to find its files.
Images written by jiami 0.1 are still readable.

`decrypt` never overwrites an existing file unless you pass `--force`. For a
single image, use `-o path` to ignore the stored name.

### 4. Upgrade

```sh
jiami upgrade --check   # only tell whether a newer version exists
jiami upgrade           # install it in place of the current program
```

This downloads the latest release for your platform, checks its SHA-256 sum,
runs the new program once, and only then replaces the old one. It works the same
on Linux, macOS and Windows and needs no other program. `jiami` never uses the
network outside this command. Version 0.2.0 and older do not have it.

## Use with AI agents

[`skills/jiami`](skills/jiami) is an agent skill that teaches an AI agent to use
`jiami` safely (never reading private keys, verifying every round trip, avoiding
leaks when publishing to Git). Each release also attaches it as `jiami.skill`.
For Claude Code, copy the folder to `~/.claude/skills/jiami`.

## Security

What `jiami` protects: the file content, its name, its directories, its date and any metadata
inside it (such as photo EXIF data).

What it does **not** hide:

- the approximate file size, the number of files and the commit dates;
- the fact that the data is encrypted (a PNG of pure noise is recognisable);
- the approximate number of recipients.

Things to know before publishing:

- **A public repository is permanent.** Deleting a file does not remove it
  from the Git history. If a recipient's private key leaks, everything
  encrypted for that recipient is exposed for good.
- **Post-quantum keys are the default** because files in a public repository
  can be copied today and attacked later. Post-quantum and classic recipients
  cannot be mixed in one file (an `age` restriction).
- **The PNG mask is obfuscation, not security.** It only removes the readable
  `age-encryption.org` signature from the file. All confidentiality comes from
  `age`.
- Decrypted data is not wiped from memory, and there is no passphrase mode.

See [docs/security.md](docs/security.md) for the full threat model. To report a
vulnerability, please contact the maintainers privately rather than opening a
public issue.

## Development

```sh
cargo build --release
cargo test
```

Before changing a module, read the matching page of the
[design manual](docs/README.md), and update it in the same commit as your
change.

## Acknowledgements

Built on the [`age`](https://crates.io/crates/age) crate from the
[rage](https://github.com/str4d/rage) project, an implementation of the
[age](https://age-encryption.org) file encryption format.

## License

Released under the [MIT License](LICENSE).
