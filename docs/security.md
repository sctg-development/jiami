# Security notes

## Threat model

The adversary can read, copy and keep forever everything in the public
repository, including its full history, and can run offline attacks.

Protected: the content, the original file name and directories, the modification time, the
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

## Private keys given as text

`decrypt` takes a private key from a file (`-i`), an option (`-k`) or the variable
`JIAMI_IDENTITY_KEY`. The option is the weakest: other users of the computer can
read command lines, and shells record them. The variable is only readable by the
same user and by child processes (`jiami decrypt` starts none).

A key never appears in messages: errors do not repeat it and `--help` hides the
value of the variable. A malformed key is reported without any detail.

## Untrusted input on decryption

* **Filename**: chosen by whoever encrypted the file. `filename.rs` keeps the
  last path component, then rejects empty names, `.`/`..`, control characters,
  `<>:"|?*`, trailing dots or spaces, names above 255 bytes and Windows device
  names. The check runs on every OS so an archive stays safe to copy elsewhere.
* **Relative path**: also chosen by the sender. Every component follows the
  rules above, and absolute paths, backslashes and paths above 4096 bytes are
  refused. Nothing is repaired: the image is reported as failed.
* **Symbolic links**: `decrypt` refuses to write through a link that exists
  below the output directory. `encrypt` does not follow the links found in a
  directory, and says so. This does not protect against another local program
  that replaces a directory by a link during the run.
* **No silent overwrite**: `decrypt` refuses to replace an existing file
  unless `--force` is given. Even then, two images of the same run cannot
  replace each other.
* **Resource bounds**: container header (1 MiB), decoded image size and
  decrypted content (100 MiB) are all capped.
* **Integrity**: age authenticates every chunk. Tampering or truncation is
  reported as an error (see the tamper and truncation tests).
* **Timestamp**: the restored mtime is capped a year in the future so a forged
  value cannot overflow time arithmetic. Restoring it is best effort.

## Upgrades

`jiami upgrade` runs a downloaded program, so it checks in this order:

| Check | Protects against |
|---|---|
| HTTPS only, embedded certificate authorities | a modified download on the network |
| SHA-256 sum | a damaged download. Not a proof of origin: the sums come from the same release. |
| Test run of the new program | a program that cannot start on this computer |

None of them proves who built the program: someone able to modify the releases of
the repository could serve another one. `upgrade` does not verify the build
provenance attestation. To do so, download the archive by hand and run
`gh attestation verify` as shown in the README.

## Known limitations

* No passphrase mode (age would use scrypt, not Argon2id).
* Decrypted content is not zeroised from memory.
* The mask is public obfuscation (see `envelope-format.md`).
* Everything is processed in memory.
