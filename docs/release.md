# Continuous integration and releases

Workflows live in `.github/workflows/`. Both use only first-party `actions/*`
actions plus `Swatinem/rust-cache`, each pinned to a full commit SHA (the
version is in a trailing comment). Dependabot (`.github/dependabot.yml`) opens
weekly pull requests to refresh the pins and the Rust dependencies.

## CI (`ci.yml`)

Runs on pushes to `main` and on pull requests.

| Job | What it checks |
|---|---|
| `lint` | `cargo fmt --check` and `cargo clippy -- -D warnings` |
| `test` | `cargo test --locked` on Linux x64/arm64, macOS Apple silicon/Intel and Windows x64/arm64 |
| `msrv` | `cargo check` with the `rust-version` read from `Cargo.toml` |

The Windows ARM64 job installs `rustup` first if the image does not provide it.

## Release (`release.yml`)

Triggered by a tag matching `v<major>.<minor>.<patch>[-suffix]`. Running it
manually (`workflow_dispatch`) builds and uploads the artifacts but publishes
nothing, which is the safe way to test the packaging.

### Targets

| Target | Runner | Archive |
|---|---|---|
| `x86_64-apple-darwin` | `macos-15-intel` | `.tar.gz` |
| `aarch64-apple-darwin` | `macos-latest` | `.tar.gz` |
| `x86_64-pc-windows-msvc` | `windows-latest` | `.zip`, `.tar.gz` |
| `aarch64-pc-windows-msvc` | `windows-11-arm` | `.zip`, `.tar.gz` |
| `x86_64-unknown-linux-musl` | `ubuntu-24.04` | `.tar.gz` |
| `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | `.tar.gz` |

Every target is built **natively** on a runner of the same architecture. That
avoids cross compilers and lets the tests and the smoke test
(`scripts/smoke-test.sh`) run on the real platform.

* **musl** binaries are fully static and run on any Linux distribution.
* **Windows** binaries use the static C runtime (`+crt-static`), so users do not
  need the Visual C++ redistributable.
* **Windows has two archives** with the same content: `.zip` for people, and
  `.tar.gz` for `jiami upgrade`, which reads this format only.
* **No Homebrew or MacPorts is needed**: the only C code is in `ring`, which
  the compiler of each runner can build. If a
  future dependency needs a C library on `macos-15-intel`, install it with
  MacPorts, because Homebrew no longer ships binary packages for Intel Macs.
* macOS binaries are **not signed or notarised**. Users may have to allow them
  in Gatekeeper, or download them with `curl`, which does not add the
  quarantine flag.

### What a release contains

* the archives of each target (binary, `README.md`, `LICENSE`);
* `jiami.skill`, the agent skill from `skills/jiami`;
* `SHA256SUMS` covering all of the above;
* a signed build provenance attestation for every file.

Verify a download with `gh attestation verify <file> --repo <owner>/<repo>`.
A tag with a suffix (`v1.0.0-rc.1`) is published as a pre-release.

`jiami upgrade` relies on the archive names, on their inner folder, on
`SHA256SUMS` and on the workflow file name. Changing any of them breaks the
upgrade of the programs already installed.

## How to cut a release

1. Set the new `version` in `Cargo.toml` and refresh the lock file
   (`cargo update -p sctg-jiami`, or `cargo build`).
   Also update `VERSION` in `skills/jiami/references/ci.md` (two places).
2. Commit, and make sure CI is green on `main`.
3. Tag and push: `git tag v1.2.3 && git push origin v1.2.3`.

The workflow refuses to build if the tag and the `Cargo.toml` version differ.

## Changing the workflows

* Keep every third-party action pinned by SHA. Update the pin and the comment
  together, preferably through Dependabot.
* Keep job permissions minimal. Only `publish` may write, and only it gets the
  attestation permissions.
* Never interpolate `${{ ... }}` values straight into a shell script. Pass them
  through `env:` first, as the existing steps do.
* Update this page in the same commit as any workflow change.
