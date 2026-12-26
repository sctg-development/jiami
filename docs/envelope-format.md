# Envelope format (outer PNG)

The envelope turns an age ciphertext into a PNG that any image viewer opens.

## PNG parameters

* 8-bit RGB, non-interlaced.
* **No compression** and **no row filter**. The data is pseudo-random and
  cannot be compressed; deflate would only waste CPU and could enlarge the
  file. Overhead is a few hundred bytes plus one filter byte per row.
* Dimensions: `width = ceil(sqrt(pixels))`, `height = ceil(pixels / width)`,
  where `pixels = ceil(payload_bytes / 3)`. The image is nearly square so it
  looks like an ordinary picture and respects viewer size limits.

## Pixel buffer layout (before masking)

```text
offset  size        field
0       1           envelope version (u8), currently 1
1       8           length of the age file (u64, little-endian)
9       length      age file
9+len   remainder   random padding up to width * height * 3 bytes
```

The padding is random rather than zero so that, once masked, the unused tail
is indistinguishable from ciphertext.

## The mask

An age file starts with the clear text `age-encryption.org/v1` followed by
base64 recipient stanzas. Stored uncompressed in a PNG, those bytes would
appear literally in the file and a plain `grep` would identify every jiami
file.

The whole buffer is XORed with a keystream made of SHA-256 blocks:

```text
block[i] = SHA-256("rust-jiami/envelope-mask/v1" || i as u64 little-endian)
```

each block covering 32 bytes. XOR is its own inverse, so one function masks
and unmasks.

**The mask is obfuscation, not encryption.** The label is public and so is
this document. It only removes trivially searchable signatures. All
confidentiality comes from age.

## Reading rules

1. The PNG must be 8-bit RGB; anything else is `InvalidEnvelope`.
2. The decoded size is capped (`MAX_ENVELOPE_BYTES`) through the decoder's
   limits and an explicit check.
3. After unmasking, the version byte must match and the declared length must
   fit in the image.
4. A wrong key is *not* detected here. It is detected later by age.

## Evolving the envelope

Any incompatible change bumps `ENVELOPE_VERSION` (and, if the mask changes,
its label version). The version byte is masked too, so a reader must unmask
first and then check the version.
