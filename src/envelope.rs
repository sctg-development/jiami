//! Outer envelope: hides an age ciphertext inside a valid PNG image.
//!
//! The ciphertext bytes become the RGB samples of an 8-bit PNG. Any image
//! viewer opens the file and shows television-like noise, and the repository
//! host sees an ordinary image.
//!
//! Byte layout of the (masked) pixel buffer:
//!
//! ```text
//! [envelope version: u8][age length: u64 LE][age bytes...][random padding...]
//! ```
//!
//! # Why the mask
//!
//! An age file starts with the clear-text line `age-encryption.org/v1` and
//! base64 recipient stanzas. Stored in a PNG without compression those bytes
//! would sit literally in the file, so a plain `grep` would identify every
//! jiami file. We XOR the whole buffer with a keystream derived from a
//! *public constant*. This is obfuscation, not security: anyone who reads this
//! source can undo it. Its only goal is to remove trivially searchable
//! signatures. Confidentiality comes entirely from age.
//!
//! # Why no PNG compression
//!
//! The data is pseudo-random and cannot be compressed. Deflate would only burn
//! CPU and could slightly enlarge the file, so we store it uncompressed.

use std::io::Cursor;

use sha2::{Digest, Sha256};

use crate::error::JiamiError;

/// Version of the envelope layout. Bump on any incompatible change.
const ENVELOPE_VERSION: u8 = 1;

/// Size of the version byte plus the length field.
const PREFIX_LEN: usize = 1 + 8;

/// Domain-separation label of the public mask keystream.
const MASK_LABEL: &[u8] = b"rust-jiami/envelope-mask/v1";

/// Largest pixel buffer we agree to decode. It bounds memory use on hostile
/// input; it is the input limit plus room for the container and age overhead.
const MAX_ENVELOPE_BYTES: usize = crate::MAX_INPUT_BYTES as usize + 4 * 1024 * 1024;

/// XORs `buf` with the public keystream (SHA-256 in counter mode).
///
/// The operation is its own inverse, so it is used for masking and unmasking.
fn apply_mask(buf: &mut [u8]) {
    for (counter, block) in buf.chunks_mut(32).enumerate() {
        let mut hasher = Sha256::new();
        hasher.update(MASK_LABEL);
        hasher.update((counter as u64).to_le_bytes());
        let keystream = hasher.finalize();
        for (byte, key) in block.iter_mut().zip(keystream.iter()) {
            *byte ^= key;
        }
    }
}

/// Wraps an age ciphertext into PNG bytes.
///
/// The image is made as close to square as possible so that it looks like a
/// normal picture and stays within the dimension limits of common viewers.
///
/// # Errors
/// Fails if the system random generator or the PNG encoder fails, or if the
/// ciphertext would need an image larger than `u32::MAX` pixels per side.
pub fn wrap(age_bytes: &[u8]) -> Result<Vec<u8>, JiamiError> {
    let payload_len = PREFIX_LEN + age_bytes.len();
    let pixels = payload_len.div_ceil(3);
    let width = (pixels as f64).sqrt().ceil() as usize;
    let height = pixels.div_ceil(width);
    let (png_width, png_height) = match (u32::try_from(width), u32::try_from(height)) {
        (Ok(w), Ok(h)) => (w, h),
        _ => {
            return Err(JiamiError::TooLarge {
                size: age_bytes.len() as u64,
                limit: u64::from(u32::MAX),
            })
        }
    };

    let mut buf = vec![0u8; width * height * 3];
    buf[0] = ENVELOPE_VERSION;
    buf[1..PREFIX_LEN].copy_from_slice(&(age_bytes.len() as u64).to_le_bytes());
    buf[PREFIX_LEN..payload_len].copy_from_slice(age_bytes);
    // Random (not zero) padding so that the unused tail is indistinguishable
    // from ciphertext once masked.
    getrandom::fill(&mut buf[payload_len..])?;
    apply_mask(&mut buf);

    let mut png_bytes = Vec::with_capacity(buf.len() + 1024);
    let mut encoder = png::Encoder::new(&mut png_bytes, png_width, png_height);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::NoCompression);
    encoder.set_filter(png::Filter::NoFilter);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&buf)?;
    writer.finish()?;
    Ok(png_bytes)
}

/// Extracts the age ciphertext from PNG bytes produced by [`wrap`].
///
/// # Errors
/// [`JiamiError::InvalidEnvelope`] when the image has the wrong pixel format,
/// an unknown version or an inconsistent length; PNG decoding errors
/// otherwise. A wrong *key* is not detected here, only later by age.
pub fn unwrap(png_bytes: &[u8]) -> Result<Vec<u8>, JiamiError> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_limits(png::Limits {
        bytes: MAX_ENVELOPE_BYTES,
    });
    let mut reader = decoder.read_info()?;
    {
        let info = reader.info();
        if info.color_type != png::ColorType::Rgb || info.bit_depth != png::BitDepth::Eight {
            return Err(JiamiError::InvalidEnvelope("image is not 8-bit RGB"));
        }
    }
    let size = reader
        .output_buffer_size()
        .filter(|size| *size <= MAX_ENVELOPE_BYTES)
        .ok_or(JiamiError::InvalidEnvelope("image is too large"))?;
    let mut buf = vec![0u8; size];
    let frame = reader.next_frame(&mut buf)?;
    buf.truncate(frame.buffer_size());

    apply_mask(&mut buf);
    if buf.len() < PREFIX_LEN || buf[0] != ENVELOPE_VERSION {
        return Err(JiamiError::InvalidEnvelope("unknown envelope version"));
    }
    let declared = u64::from_le_bytes(buf[1..PREFIX_LEN].try_into().expect("8 bytes"));
    let available = (buf.len() - PREFIX_LEN) as u64;
    if declared > available {
        return Err(JiamiError::InvalidEnvelope("declared length exceeds image"));
    }
    Ok(buf[PREFIX_LEN..PREFIX_LEN + declared as usize].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_is_an_involution() {
        let original: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut data = original.clone();
        apply_mask(&mut data);
        assert_ne!(data, original);
        apply_mask(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn roundtrip_various_sizes() {
        for len in [0usize, 1, 2, 3, 8, 9, 10, 100, 4097] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
            let png_bytes = wrap(&data).unwrap();
            assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
            assert_eq!(unwrap(&png_bytes).unwrap(), data, "length {len}");
        }
    }

    #[test]
    fn rejects_non_png_input() {
        assert!(unwrap(b"definitely not a png").is_err());
    }

    #[test]
    fn rejects_png_with_other_pixel_format() {
        let mut out = Vec::new();
        let mut enc = png::Encoder::new(&mut out, 2, 2);
        enc.set_color(png::ColorType::Grayscale);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header()
            .unwrap()
            .write_image_data(&[0; 4])
            .unwrap();
        assert!(matches!(unwrap(&out), Err(JiamiError::InvalidEnvelope(_))));
    }
}
