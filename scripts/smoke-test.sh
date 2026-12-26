#!/usr/bin/env bash
# End-to-end check of a built `jiami` binary: for each key family, create a
# key, encrypt a random file, decrypt it and compare bytes.
#
# Why it exists: unit tests exercise the library, but a release binary can
# still be broken by linking or packaging (missing C runtime, wrong target).
# Running the real executable on its native runner catches that.
#
# Usage: scripts/smoke-test.sh <path-to-jiami-binary>
set -euo pipefail

bin_arg="${1:?usage: smoke-test.sh <path-to-jiami-binary>}"
# Absolute path, because the test changes directory.
bin="$(cd "$(dirname "$bin_arg")" && pwd)/$(basename "$bin_arg")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

"$bin" --version

for kind in pq classic; do
  flag=""
  [ "$kind" = classic ] && flag="--classic"

  # shellcheck disable=SC2086 # $flag is intentionally empty or one option
  "$bin" keygen $flag -o "$kind.key" 2>"$kind.pub"
  pub="$(sed 's/^Public key: //' "$kind.pub")"

  head -c 200000 /dev/urandom >"sample-$kind.bin"
  "$bin" encrypt -r "$pub" --out-dir "enc-$kind" "sample-$kind.bin"
  png="$(ls "enc-$kind"/*.png)"
  "$bin" decrypt -i "$kind.key" -d "dec-$kind" "$png"
  cmp "sample-$kind.bin" "dec-$kind/sample-$kind.bin"
  echo "round trip OK ($kind)"
done
echo "smoke test passed"
