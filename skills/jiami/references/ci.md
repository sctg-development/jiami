# jiami in CI/CD

How to install `jiami` in a GitHub Actions workflow, encrypt for public keys and
decrypt with a private key kept in a secret. Needs jiami 0.3.0 or newer. Other CI
systems are covered at the end.

## Set up once

1. Create a key pair **for CI only**, on your own computer. A dedicated key can be
   abandoned without touching the personal keys if the CI is compromised.

   ```sh
   jiami keygen -o ci-key.txt      # prints the public key; never commit this file
   ```

2. Store what each job needs, and nothing more:

   | What | Where | Needed to |
   |---|---|---|
   | Public keys | a committed file such as `.github/jiami-recipients.txt`, or a secret `JIAMI_RECIPIENTS` | encrypt |
   | Private key | the secret `JIAMI_IDENTITY_KEY`, never a file or a plain variable | decrypt |

   This sends the private key to GitHub without displaying it:

   ```sh
   grep '^AGE-SECRET-KEY-' ci-key.txt | gh secret set JIAMI_IDENTITY_KEY
   ```

3. Keep a copy of `ci-key.txt` in a password manager: GitHub never shows a secret
   again. When encrypting in CI, also add a recipient whose private key a person
   holds.

Public keys are not confidential, so a committed file is the simplest choice and
makes changes reviewable. Use a secret only to avoid showing who the recipients are.

## Install

This step works on the Linux, macOS and Windows runners, x64 and ARM64.

```yaml
- name: Install jiami
  shell: bash
  env:
    VERSION: 0.3.0
    GH_TOKEN: ${{ github.token }}
  run: |
    case "$RUNNER_OS-$RUNNER_ARCH" in
      Linux-X64) target=x86_64-unknown-linux-musl ;;
      Linux-ARM64) target=aarch64-unknown-linux-musl ;;
      macOS-X64) target=x86_64-apple-darwin ;;
      macOS-ARM64) target=aarch64-apple-darwin ;;
      Windows-X64) target=x86_64-pc-windows-msvc ;;
      Windows-ARM64) target=aarch64-pc-windows-msvc ;;
      *) echo "No jiami release for $RUNNER_OS-$RUNNER_ARCH" >&2; exit 1 ;;
    esac
    name="jiami-$VERSION-$target"
    cd "$RUNNER_TEMP"
    gh release download "v$VERSION" --repo sctg-development/jiami --pattern "$name.tar.gz"
    # Proves that the file was built by the project, from this very tag.
    gh attestation verify "$name.tar.gz" --repo sctg-development/jiami \
      --source-ref "refs/tags/v$VERSION"
    tar -xzf "$name.tar.gz"
    echo "$RUNNER_TEMP/$name" >> "$GITHUB_PATH"
```

Keep the version fixed, and do not run `jiami upgrade` in CI: this program handles
your secrets, so a new version should arrive through a reviewed change.

## Encrypt

With public keys in a committed file (one per line, `#` comments allowed):

```yaml
- name: Encrypt the reports
  run: jiami encrypt reports/ -R .github/jiami-recipients.txt --out-dir encrypted/
```

With public keys in a secret, one per line:

```yaml
- name: Encrypt the reports
  shell: bash
  env:
    JIAMI_RECIPIENTS: ${{ secrets.JIAMI_RECIPIENTS }}
  run: |
    printf '%s\n' "$JIAMI_RECIPIENTS" > "$RUNNER_TEMP/recipients.txt"
    jiami encrypt reports/ -R "$RUNNER_TEMP/recipients.txt" --out-dir encrypted/
```

For a single key, `-r "$JIAMI_RECIPIENT"` is enough.

Encrypting the same file twice gives two different images. A job that commits its
results must therefore encrypt changed files only, or replace the old images.

## Decrypt

```yaml
- name: Decrypt the configuration
  shell: bash
  env:
    JIAMI_IDENTITY_KEY: ${{ secrets.JIAMI_IDENTITY_KEY }}
  run: jiami decrypt encrypted/ -d "$RUNNER_TEMP/private"
```

`jiami` reads the variable by itself. Several keys, or the whole key file, also work
in one secret, but a single line is masked more reliably in the logs.

`jiami` prints the restored paths. If the names are confidential, add `2> jiami.log`
and do not publish that file.

## Complete example

`encrypt` publishes a report that only the recipients can read, as the artifacts of a
public repository can be downloaded by others. `deploy` uses encrypted files of the
repository. Copy the install step above in both places marked below.

```yaml
name: Private files
on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  encrypt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # Install jiami: step above
      - run: ./make-reports.sh reports/
      - run: jiami encrypt reports/ -R .github/jiami-recipients.txt --out-dir encrypted/
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: reports
          path: encrypted/
          if-no-files-found: error

  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # Install jiami: step above
      - name: Decrypt the configuration
        env:
          JIAMI_IDENTITY_KEY: ${{ secrets.JIAMI_IDENTITY_KEY }}
        run: jiami decrypt config-encrypted/ -d "$RUNNER_TEMP/private"
      - run: ./deploy.sh "$RUNNER_TEMP/private"
```

## Rules

- Give the secret to the decryption step only, through `env:`. Not to the whole job,
  and never as `-k ${{ secrets... }}`, which puts the key in a command line.
- Decrypt into `$RUNNER_TEMP`, outside the checkout, so that a later step cannot
  commit, cache or upload the files by accident.
- Never print the key or the decrypted content. Masking hides exact copies of a
  secret only, not transformed ones, and not the content of your files.
- Workflows started by a pull request from a fork get no secret. Do not work around
  this with `pull_request_target` plus a checkout of the proposed code: anyone could
  then steal the key.
- After a leak, create a new key and encrypt again. Images already published stay
  readable with the old key, so also change the passwords or tokens they contain.

## When it fails

| Message | Cause |
|---|---|
| `no identity (private key) given` | The secret is undefined, misspelled, or unavailable (fork). |
| `the private key given directly is not a valid age identity` | Truncated key, or the public key was stored instead. |
| `No matching keys found` | The files were not encrypted for this key. Encrypt them again with the CI public key among the recipients. |
| `at least one recipient is required` | The recipients file or secret is empty. |
| `no file to process` | Wrong directory or pattern, or a previous step produced nothing. |

`jiami` exits with status 1 if any file fails, which fails the step.

## Other CI systems

Download `https://github.com/sctg-development/jiami/releases/download/v<VERSION>/jiami-<VERSION>-<TARGET>.tar.gz`
and check it. On Linux x64:

```sh
VERSION=0.3.0
name="jiami-$VERSION-x86_64-unknown-linux-musl"
base="https://github.com/sctg-development/jiami/releases/download/v$VERSION"
curl -fsSLO "$base/$name.tar.gz"
curl -fsSLO "$base/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "$name.tar.gz"
"./$name/jiami" --version
```

This detects a damaged file but does not prove its origin. For more, check the
attestation once with `gh`, and write the expected SHA-256 sum in your pipeline.
Then define `JIAMI_IDENTITY_KEY` as a masked, protected variable of the CI system.
