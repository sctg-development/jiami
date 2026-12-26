# Security notes

## Threat model

The adversary can read, copy and keep forever everything in the public
repository, including its full history, and can run offline attacks.

Protected: the content, the original file name, the modification time, the
EXIF data and any other metadata inside the file (all are inside the age
payload).

## What still leaks

| Leak | Why |
|---|---|
| Approximate file size | The PNG size follows the file size. |
| Number of files and commit dates | Git metadata. |
| Approximate number of recipients | The age header grows with each recipient. Their identities are not revealed. |
| The fact that data is encrypted | A PNG of noise is recognisable as such. |

Use neutral commit messages. The CLI already names outputs after a hash of
the PNG so the original name never reaches the repository.

## Permanence

Deleting a file does not remove it from Git history. If a recipient's private
key ever leaks, every file encrypted to that recipient is exposed for good.
Treat identity files as long-term secrets; `keygen -o` creates them with mode
`0600` on Unix.

## Untrusted input on decryption

* **Filename**: chosen by whoever encrypted the file. `filename.rs` keeps the
  last path component, then rejects empty names, `.`/`..`, control characters,
  `<>:"|?*`, trailing dots or spaces, names above 255 bytes and Windows device
  names. The check runs on every OS so an archive stays safe to copy elsewhere.
* **No silent overwrite**: `decrypt` refuses to replace an existing file
  unless `--force` is given.
* **Resource bounds**: container header (1 MiB), decoded image size and
  decrypted content (100 MiB) are all capped.
* **Integrity**: age authenticates every chunk. Tampering or truncation is
  reported as an error (see the tamper and truncation tests).
* **Timestamp**: the restored mtime is capped a year in the future so a forged
  value cannot overflow time arithmetic. Restoring it is best effort.

## Known limitations

* No passphrase mode (age would use scrypt, not Argon2id).
* Decrypted content is not zeroised from memory.
* The mask is public obfuscation (see `envelope-format.md`).
* Everything is processed in memory.
