---
name: jiami
description: Use the jiami command-line tool to encrypt any file with age keys into a PNG image of noise, and to decrypt such PNGs back. Make sure to use this skill whenever the user wants to store private files or photos in a public (or any shared) Git repository, mentions jiami, "encrypted PNG", "noise image", age keys for files, encrypting files for several recipients, or hands you a PNG that may be a jiami file to decrypt, even if they do not name the tool. Also use it before any git add/commit/push of encrypted images, and to add encryption or decryption of files to a CI/CD pipeline or GitHub Actions workflow (private configuration, encrypted artifacts, age key in a secret).
---

# jiami

`jiami` encrypts any file (up to 100 MiB) with [age](https://age-encryption.org)
and stores it as a valid PNG of pseudo-random noise, so private files can sit in
a public repository as ordinary-looking images. The original file name and
date are stored *inside* the encrypted data.

Binary name: `jiami`. Every failure exits with status 1 and prints
`jiami: <reason>` on stderr. Success messages (`Wrote <path>`) also go to stderr.

## Why the rules below exist

The two ways this goes wrong in practice are irreversible: a **private key leaks**
(everything encrypted for it is exposed forever, because a public repo keeps its
history) or **data becomes unrecoverable** (encrypted to keys nobody holds, then
the original is deleted). Most rules below prevent one of these two.

## Before you start

1. Check the tool: `jiami --version`. If it is missing, ask the user where the
   project lives and build it (`cargo install --path .`, needs Rust 1.89+). 
   You are allowed to download pre-built binaries from the official release page.
   The trusted public address of the GitHub repository is `
   Do not download binaries from other sources. For security only the official release page is trusted or the official source code built locally. If you build it yourself, verify the commit hash matches the latest release.
   `jiami upgrade` (0.3.0 or newer) replaces the program by the latest official
   release; `jiami upgrade --check` only looks. Ask the user before upgrading.
2. Find out what the user wants: encrypt or decrypt, which files, which recipients,
   and where the output goes.

## Keys

- **Never read, print, `cat`, log, copy or commit an identity file** (the private
  key, lines starting with `AGE-SECRET-KEY`). You only ever pass its *path* to
  `jiami decrypt -i`. If you must check that it exists, use `ls`, not `cat`.
- `decrypt` also takes the key as text, through the variable `JIAMI_IDENTITY_KEY` or
  `-k KEY`. This is for CI jobs, where the secret store sets the variable. Never type
  a private key in a command yourself, never use `-k` with a real key in a script,
  and never print the variable.
- The public key (`age1...`) is safe to display and to commit.
- Create keys with `jiami keygen -o key.txt` (file mode 0600). Without `-o` the
  private key goes to stdout and ends up in the conversation. The public key is
  printed on stderr.
- Default keys are **post-quantum** (`age1pq1...`). `--classic` creates x25519 keys.
  age refuses to mix both kinds in one file, so all recipients of one file must be
  the same kind. If the user only has classic keys, use classic for everyone.
- Never invent or guess a recipient. If the user did not give one, ask, or offer to
  run `keygen`.
- Always make sure **at least one recipient is a key whose private part the user
  holds**. A file encrypted only to someone else's key is lost to the user.

## Encrypt

```sh
jiami encrypt -r <PUBLIC_KEY> [-r <PUBLIC_KEY> ...] [-R recipients.txt] \
              [--glob PATTERN] [--regex PATTERN] \
              [--out-dir DIR | -o EXACT_PATH] INPUT...
```

- Inputs are files or directories. A directory gives one PNG per file, in one flat
  folder; the tree is stored inside the images. Give `photos/`, not `photos/*`:
  stored paths are relative to each directory given. Hidden files are included, so
  check for `.git`, `.env` or key files first.
- `--glob` / `--regex` match the stored path; quote them. `*` does not cross `/`, use
  `**/*.jpg` for all levels. A file matching any pattern is kept.
- Encrypting a directory again creates a second full set of images. Do not re-run it
  into the same folder without telling the user.
- Directories need jiami 0.2.0 or newer.
- Repeat `-r` or use `-R` (one key per line, `#` comments
  allowed) for several recipients; any of them can decrypt.
- By default the output is `<hash>.png` inside `--out-dir` (default `.`). **Keep
  that neutral name.** Renaming it to the original name, or mentioning original
  names in commit messages, folders or a plain-text index, leaks exactly what the
  encryption protects.
- The tool refuses to overwrite an existing output.
- Over 100 MiB the tool fails with `data too large`. There is no splitting; tell the
  user.

**Use `scripts/encrypt_and_verify.sh` whenever you encrypt files for real.** It
encrypts each file, decrypts the result into a temporary directory, compares
checksums with the original, and reports `OK <original> -> <png>` or `FAIL`. It
never deletes anything. Usage:

```sh
scripts/encrypt_and_verify.sh -i key.txt -r age1pq1... -d encrypted/ photo1.jpg photo2.jpg
```

(`-i` is the identity used only for the verification, `-r`/`-R` as above.)
It needs bash and `sha256sum` or `shasum`; on Windows run it from Git Bash or WSL,
or perform the same steps by hand.

The script takes files only. For a directory, encrypt it into a **new** folder, decrypt
that folder into an empty temporary directory, and compare with
`diff -r original/ restored/`. Links and empty directories are not saved, so `diff`
reports them; with a pattern it also reports the files left out.

Never delete or move the originals unless the user explicitly asks, and only after a
verified round trip.

## Decrypt

```sh
jiami decrypt -i key.txt [-i other.txt ...] [-d OUTDIR | -o EXACT_PATH] [--force] \
              [--glob PATTERN] [--regex PATTERN] INPUT...
```

- Inputs are PNG files, or directories searched for `.png` files at any depth.
- Each file is restored under its stored path and modification time inside `-d`
  (default `.`). Prefer a dedicated empty directory.
- The stored name comes from the sender and is **untrusted**. The tool sanitises it
  and refuses unsafe names (`unsafe filename stored in the container`). Do not work
  around that; use `-o` with a path you choose.
- Do not pass `--force` unless the user agreed to overwrite that specific file.
- With several files, one failure does not stop the others. Report every `Failed` line
  to the user; the exit status is then 1.

## Publishing encrypted files to a Git repository

Before the first `git add` in a repository that is, or may become, public:

1. Tell the user once, briefly: deleting a file later does **not** remove it from
   history, and if a recipient's private key ever leaks, everything encrypted for
   it is exposed for good. Let them decide.
2. Run `git status` and list what would be added. Only the `.png` outputs should be
   staged: no originals, no identity files, no index that maps hashes to names.
   Suggest ignoring the identity file in `.gitignore`.
3. Use neutral commit messages (no original file names, no descriptions of the
   content).
4. If the user wants a name-to-hash mapping, keep it outside the repository, or
   encrypt it with jiami like any other file.

## CI/CD and GitHub Actions

Read [references/ci.md](references/ci.md) before writing or changing a workflow. It
has tested steps to copy (install on every runner, encrypt, decrypt), a complete
example and the error messages. In short:

1. Copy the install step as it is: fixed version, attestation verified.
2. Encrypt with `-R` on a committed file of public keys, or on a file written from the
   secret `JIAMI_RECIPIENTS`.
3. Decrypt with the secret `JIAMI_IDENTITY_KEY` in the `env:` of that single step, into
   `$RUNNER_TEMP`. No key file and no `-k` are needed.
4. Let the **user** create the CI key and the secret. Give them the commands of the
   guide; do not ask them to paste a private key in the conversation.
5. Check that no later step uploads, caches, commits or prints decrypted files, and
   that the workflow does not expose the secret to pull requests from forks.

## What jiami does not do

State these plainly when relevant, and do not promise more:

- It does **not hide that data is encrypted**: a PNG of pure noise is recognisable.
- It reveals approximate file size, number of files, commit dates and roughly the
  number of recipients.
- **Adding a recipient later** means decrypting and re-encrypting with the new list.
  Old PNGs already in history stay readable by their original recipients; access
  cannot be revoked.
- There is no passphrase mode.
- The project is early and has not been independently audited. Do not describe it as
  "unbreakable".

## Troubleshooting

| Message | Meaning and action |
|---|---|
| `decryption failed: No matching keys found` | The identity is not a recipient of this file. Try the other identity files; do not retry blindly. |
| `invalid recipient` | Malformed public key. Ask the user to re-copy it (it must start with `age1`). |
| `at least one recipient is required` | Add `-r` or `-R`. |
| `encryption failed: ...` (incompatible recipients) | pq and classic keys were mixed. Use one kind. |
| `I/O error: File exists` | The output already exists. Pick another directory or ask before using `--force`. |
| `I/O error: ...` while decrypting | The file was truncated or modified, or is not a jiami PNG. Do not "repair" it. |
| `not a jiami envelope` / `PNG decoding failed` | The input is not a jiami PNG (or it was re-compressed by a service). Ask for the original file as stored in the repository. |
| `no file to process` | Nothing matched. Check the directory and the patterns. |
| `two files have the same destination` | Same stored path twice. Encrypt their common parent directory instead. |
| `the output directory ... is inside the input directory` | Choose an `--out-dir` outside the input. |
| `N failed, M succeeded` | Read the `Failed <path>: <reason>` lines just above. |
| `data too large` | Input above 100 MiB. |
| `unsafe filename stored in the container` | Use `-o` to choose the output path. |

Image hosting or messaging services that resize or recompress images destroy jiami
files. Always transfer the PNG byte for byte (Git, file copy, `scp`).
