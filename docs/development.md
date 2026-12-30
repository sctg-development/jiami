# Development

## Toolchain

* Rust 1.89 or newer (`rust-version` in `Cargo.toml`). The floor comes from the
  post-quantum dependencies of `age 0.13` (`ml-kem`, `keccak`), not from our own
  code. When a dependency raises it, update `Cargo.toml`, the README and this page.
* Run `cargo fmt` and `cargo clippy --all-targets -- -D warnings` before
  committing; CI enforces both. See [release.md](release.md) for CI and releases.

## Commands

```text
cargo build --release     # binary: target/release/jiami
cargo test                # unit tests + tests/*.rs
```

## Tests

| Where | What it covers |
|---|---|
| `container.rs` | field round trips, unknown critical / non-critical fields, version and size checks, truncation |
| `envelope.rs` | mask involution, round trips for many sizes, non-PNG and wrong-format input |
| `filename.rs` | traversal, reserved names, look-alike names that must stay valid |
| `keys.rs` | generated keys parse back, recipients and identity files |
| `upgrade.rs` | version found, archive names, checksums, extraction. The download and the replacement need a published release: check them by hand with a build whose version is lowered. |
| `selection.rs` | patterns: `*` and `**`, combination of globs and regexes, syntax errors |
| `tests/cli.rs` | the real binary: trees, patterns, conflicts, hostile paths, links, private key as text, image written by 0.1.0 |
| `tests/roundtrip.rs` | both key families, multi-recipient, stranger refused, empty and 3 MiB files, no `age-encryption.org` signature in the PNG, tampering, truncation |

## The `age` dependency

`age` is pinned with `=0.13.0`. In this release the classic x25519 and SSH
APIs sit behind the `legacy` / `legacy-decrypt` features, enabled by default
and expected to become opt-in later. We rely on the default features. When
upgrading: read the upstream changelog, check the feature flags on docs.rs,
rerun every test, and update this page and `architecture.md`.

## C code in the dependencies

`ring`, the cryptography of the TLS used by `upgrade`, contains C and assembly.
Building needs a C compiler, which Rust already requires on most systems;
Windows on ARM64 needs `clang`. Everything else is pure Rust.

`ring` was chosen over `aws-lc-rs` (needs more build tools) and over pure Rust
providers (still pre-releases). It has no part in encrypting files.

## Changing a format

1. Read `container-format.md` or `envelope-format.md`.
2. Decide: new optional tag, new critical tag, or version bump.
3. Change the code, add tests (including a test that an *old* reader's
   behaviour is what the rules promise), and update the manual in the same
   commit.

## Conventions

* Code, comments, docstrings, commit messages and PR descriptions are in
  English, written for a junior maintainer who has not seen the project.
* Comments explain *why* (intent, constraints, trade-offs), not *what*.
* Every public function, type and module has a docstring covering purpose,
  parameters, return value and edge cases.
