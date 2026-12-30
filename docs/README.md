# rust-jiami design manual

`jiami` encrypts any file with [age](https://age-encryption.org) and stores the
result as a valid PNG image that looks like noise, so private files can live in
a public Git repository without being opaque binary blobs.

This manual is written in English. Read the relevant section before changing a
non-trivial module, and update it in the same commit as the change.

| Section | Read it when you change... |
|---|---|
| [architecture.md](architecture.md) | module boundaries, the overall pipeline, limits |
| [container-format.md](container-format.md) | `src/container.rs`, stored metadata, format versions |
| [envelope-format.md](envelope-format.md) | `src/envelope.rs`, the PNG layout and the mask |
| [security.md](security.md) | anything touching keys, filenames, limits or error handling |
| [development.md](development.md) | build, tests, dependencies, how to change a format |
| [CI/CD guide](../skills/jiami/references/ci.md) | options or messages used in workflows. It lives in the skill, so that agents get it too, and is the only copy |
| [release.md](release.md) | CI, the release workflow, supported platforms, how to cut a release |
