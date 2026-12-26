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
- **Original file name and modification time are stored encrypted** inside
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

### 3. Decrypt

```sh
jiami decrypt -i key.txt encrypted/f7b16aea....png -d restored/
```

The file comes back with its original name and modification time. `decrypt`
never overwrites an existing file unless you pass `--force`. Use
`-o path` to ignore the stored name.

## Use with AI agents

[`skills/jiami`](skills/jiami) is an agent skill that teaches an AI agent to use
`jiami` safely (never reading private keys, verifying every round trip, avoiding
leaks when publishing to Git). Each release also attaches it as `jiami.skill`.
For Claude Code, copy the folder to `~/.claude/skills/jiami`.

## Security

What `jiami` protects: the file content, its name, its date and any metadata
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
