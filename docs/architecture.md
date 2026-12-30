# Architecture

## Goal and non-goals

* **Goal**: keep private files (typically photos) in a public repository. The
  stored files must be real images, not unreadable binary data.
* **Non-goal**: hiding the *existence* of encryption. A PNG of pure noise is
  recognisable as such. Hiding it would be steganography, which is a different
  and much more fragile problem.

## Pipeline

```text
file
 └─► container   (filename, path, mtime, extensible TLV fields, then the raw content)
      └─► age    (encrypted once, key wrapped for each of N recipients)
           └─► envelope  (masked bytes used as RGB samples of a PNG)
                └─► <hash>.png
```

Decryption runs the same steps in reverse. Each layer has one module and no
knowledge of the others' internals, so each can evolve on its own.

## Modules

| Module | Responsibility |
|---|---|
| `container` | Layout of the plaintext that age encrypts (header TLV + content). |
| `crypto` | The only code that drives the `age` data path (`seal` / `open`). |
| `keys` | Parsing recipients, loading identities, generating key pairs. |
| `envelope` | Wrapping age bytes into a PNG and back (`wrap` / `unwrap`). |
| `filename` | Validation of the untrusted filename and relative path stored in the container. |
| `error` | The single error enum shared by all modules. |
| `main.rs` | CLI (`clap`): `keygen`, `encrypt`, `decrypt`, and all file reads and writes. |
| `upgrade.rs` | Private to the binary: `jiami upgrade`. |
| `selection.rs` | Private to the binary: `--glob` / `--regex`, directory walk, conflict checks. |

The library (`lib.rs`) exposes two high-level functions, `encrypt_to_png` and
`decrypt_from_png`, which work on byte slices only. File-system access lives
in the CLI so the library stays easy to test.

## Upgrade

`upgrade.rs`, private to the binary, is the only code that uses the network, and
only when the user runs `jiami upgrade`. There is no automatic check: a tool
that handles private files should not contact a server unasked.

It needs no external program: HTTPS (`ureq`, `rustls` with `ring`), the
certificate authorities (`webpki-roots`) and the archive reader are embedded.
A private authority installed on the computer, as some company proxies use, is
therefore not recognised. The latest version comes from the redirection of the
`/releases/latest` page, which has no quota, unlike the API. See
[security.md](security.md) for what is verified.

## Several files

One file always gives one image. A directory is therefore a flat list of
images, and its structure is stored inside them (`RELATIVE_PATH`). There is no
index: any subset of the images can be moved, deleted or decrypted alone.

Consequences:

* Selecting by name while decrypting means opening every image. `open_if` stops
  after the header, so the content of the other files is not decrypted.
* age is randomised, so encrypting a directory again writes new images with new
  names next to the old ones. There is no incremental update.
* Empty directories are not kept, as no image would carry them.

Files are processed one after the other to bound memory. All the inputs are
listed and checked before the first write. After that, a failure concerns one
file only: the others go on, and the exit status is 1.

## Key families

* **pq** (post-quantum hybrid): the default for new keys. Files in a public
  repository can be copied today and attacked later, so quantum resistance
  matters here.
* **classic** (x25519, `age1...`): accepted for existing keys. Deprecated
  upstream, hence the `#[allow(deprecated)]` in `keys.rs`.

`age` refuses to mix pq and classic recipients in one file, because a classic
stanza would cancel the post-quantum guarantee. We surface that as
`JiamiError::Encrypt`; a test (`mixing_pq_and_classic_recipients_is_reported`)
locks the behaviour.

## Limits and their reasons

| Limit | Value | Reason |
|---|---|---|
| Input size | 100 MiB (`MAX_INPUT_BYTES`) | GitHub rejects files above 100 MiB. |
| Container header | 1 MiB | Bounds allocation before authentication. |
| PNG decode buffer | input limit + 4 MiB | Bounds memory on hostile images. |

The whole ciphertext is built in memory because the PNG dimensions depend on
its final length. age still processes the data in streaming chunks internally.

## Dependency policy

`age` is pinned to an exact version (`=0.13.0`): its API changed in several
minor releases and its feature flags are in flux (see `development.md`). Bump it
deliberately, read the changelog, and rerun the whole test suite.
