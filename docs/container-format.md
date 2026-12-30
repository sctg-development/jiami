# Container format (inner plaintext)

The container is what age encrypts. It is therefore confidential and
authenticated by age; it needs no checksum or MAC of its own.

## Layout

All integers are little-endian.

```text
offset  size   field
0       2      format version (u16), currently 1
2       4      header length in bytes (u32), at most 1 MiB
6       n      header fields, a sequence of TLV entries
6+n     ...    file content, up to the end of the age stream
```

Each TLV entry:

```text
2 bytes  tag    (u16)
4 bytes  length (u32)
length   value
```

The content has no length prefix: it simply ends with the age stream. This
keeps large files streamable and avoids a redundant length that could
disagree with reality.

## Known tags

| Tag | Name | Value |
|---|---|---|
| `0x0001` | `FILENAME` | UTF-8 original file name. **Untrusted on read.** |
| `0x0002` | `MTIME` | `u64` seconds since the Unix epoch. |
| `0x0003` | `RELATIVE_PATH` | UTF-8 path below the encrypted directory, `/` separators, file name included. Absent from 0.1. **Untrusted on read.** |

`RELATIVE_PATH` is written only when the file was in a sub-directory. `FILENAME`
is still written next to it, with the bare name. The tag is not critical, so
compatibility works both ways:

* images written by 0.1 have no path and are restored under their name;
* 0.1 can read newer images, but restores all the files into one directory.

Tags are never reused or renumbered once released.

## Rules for readers

1. A format version greater than the supported one is refused.
2. A header length above 1 MiB is refused *before* allocating.
3. An unknown tag **without** the critical bit (`0x8000`) is skipped and kept
   in `Header::extra`, so rewriting a container does not lose it.
4. An unknown tag **with** the critical bit is an error: the reader cannot
   safely decode the file.
5. A truncated field, a non-UTF-8 filename or path, or a malformed `MTIME` is an error.

## How to evolve the format

| Change | What to do |
|---|---|
| New optional metadata | Allocate a new tag below `0x8000`. No version bump. |
| New information a reader must understand | Allocate a tag with bit `0x8000`. Old tools will refuse the file instead of misreading it. |
| Incompatible layout change | Bump `FORMAT_VERSION`. Keep reading older versions. |

When adding a field, update `Header`, `write_to`, `read_from`, the tests in
`container.rs`, and this page, in the same commit.
