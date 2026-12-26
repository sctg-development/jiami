#!/usr/bin/env bash
# Encrypt files with jiami and prove each result decrypts back to the original.
#
# Why this exists: the original file is the only copy of the data until a round
# trip has succeeded. Verifying right after encryption catches wrong recipients
# or a corrupted output before anyone deletes the source or pushes to a public
# repository. The script never deletes or modifies the originals, and it never
# reads the identity file itself; it only hands the path to `jiami decrypt`.
#
# Usage:
#   encrypt_and_verify.sh -i IDENTITY (-r PUBKEY | -R FILE)... [-d OUTDIR] FILE...
#
# Output, one line per file (tab separated):
#   OK    <original>  <png>
#   FAIL  <original>  <reason>
# Exit status is 0 only if every file was encrypted and verified.

set -euo pipefail

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

identity=""
outdir="."
recipient_args=()

while getopts "i:r:R:d:h" opt; do
  case "$opt" in
    i) identity="$OPTARG" ;;
    r) recipient_args+=(-r "$OPTARG") ;;
    R) recipient_args+=(-R "$OPTARG") ;;
    d) outdir="$OPTARG" ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))

[ -n "$identity" ] && [ "${#recipient_args[@]}" -gt 0 ] && [ "$#" -gt 0 ] || usage
command -v jiami >/dev/null || { echo "jiami is not installed or not in PATH" >&2; exit 2; }

# Portable SHA-256: Linux ships sha256sum, macOS ships shasum.
if command -v sha256sum >/dev/null; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
failed=0

for original in "$@"; do
  if [ ! -f "$original" ]; then
    printf 'FAIL\t%s\tnot a regular file\n' "$original"; failed=1; continue
  fi

  # jiami reports the generated hash-based name as "Wrote <path>" on stderr.
  if ! log="$(jiami encrypt "${recipient_args[@]}" --out-dir "$outdir" "$original" 2>&1)"; then
    printf 'FAIL\t%s\t%s\n' "$original" "$log"; failed=1; continue
  fi
  png="$(printf '%s\n' "$log" | sed -n 's/^Wrote //p' | tail -n 1)"
  if [ -z "$png" ] || [ ! -f "$png" ]; then
    printf 'FAIL\t%s\tcould not locate the output file\n' "$original"; failed=1; continue
  fi

  # Decrypt to an explicit path so the stored name cannot influence where the
  # check file is written.
  restored="$tmp/restored"
  rm -f "$restored"
  if ! jiami decrypt -i "$identity" -o "$restored" "$png" >/dev/null 2>"$tmp/err"; then
    printf 'FAIL\t%s\tverification: %s\n' "$original" "$(cat "$tmp/err")"; failed=1; continue
  fi
  if [ "$(sha "$original")" = "$(sha "$restored")" ]; then
    printf 'OK\t%s\t%s\n' "$original" "$png"
  else
    printf 'FAIL\t%s\tchecksum mismatch after round trip\n' "$original"; failed=1
  fi
done

exit "$failed"
