//! End-to-end tests of the encrypt/decrypt pipeline through the public API.

use sctg_jiami::{
    crypto, decrypt_from_png, encrypt_to_png,
    keys::{generate_identity, load_identities, parse_recipient, KeyKind},
    BoxedIdentity, BoxedRecipient, Header, JiamiError,
};

/// Creates a key pair and returns (recipient, identity).
fn key_pair(kind: KeyKind) -> (BoxedRecipient, Vec<BoxedIdentity>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id.txt");
    let (text, public) = generate_identity(kind);
    std::fs::write(&path, text).unwrap();
    (
        parse_recipient(&public).unwrap(),
        load_identities(&path).unwrap(),
    )
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31) % 251) as u8).collect()
}

fn header() -> Header {
    Header {
        filename: Some("photo.jpg".into()),
        mtime: Some(1_700_000_000),
        relative_path: Some("2026/photo.jpg".into()),
        extra: vec![],
    }
}

#[test]
fn roundtrip_with_each_key_family() {
    for kind in [KeyKind::Pq, KeyKind::Classic] {
        let (recipient, identities) = key_pair(kind);
        let content = sample(50_000);
        let png = encrypt_to_png(&content, &header(), &[recipient]).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let (got_header, got_content) = decrypt_from_png(&png, &identities).unwrap();
        assert_eq!(got_header, header(), "{kind:?}");
        assert_eq!(got_content, content, "{kind:?}");
    }
}

#[test]
fn empty_and_large_files_roundtrip() {
    let (recipient, identities) = key_pair(KeyKind::Pq);
    for len in [0usize, 1, 3 * 1024 * 1024] {
        let content = sample(len);
        let png = encrypt_to_png(&content, &header(), std::slice::from_ref(&recipient)).unwrap();
        let (_, got) = decrypt_from_png(&png, &identities).unwrap();
        assert_eq!(got, content, "length {len}");
    }
}

#[test]
fn every_recipient_can_decrypt_and_strangers_cannot() {
    let (r1, i1) = key_pair(KeyKind::Pq);
    let (r2, i2) = key_pair(KeyKind::Pq);
    let (_, stranger) = key_pair(KeyKind::Pq);
    let content = sample(2_000);
    let png = encrypt_to_png(&content, &header(), &[r1, r2]).unwrap();
    assert_eq!(decrypt_from_png(&png, &i1).unwrap().1, content);
    assert_eq!(decrypt_from_png(&png, &i2).unwrap().1, content);
    assert!(decrypt_from_png(&png, &stranger).is_err());
}

#[test]
fn multiple_classic_recipients_work_too() {
    let (r1, i1) = key_pair(KeyKind::Classic);
    let (r2, i2) = key_pair(KeyKind::Classic);
    let png = encrypt_to_png(b"hello", &header(), &[r1, r2]).unwrap();
    assert_eq!(decrypt_from_png(&png, &i1).unwrap().1, b"hello");
    assert_eq!(decrypt_from_png(&png, &i2).unwrap().1, b"hello");
}

#[test]
fn mixing_pq_and_classic_recipients_is_reported() {
    // age forbids combining post-quantum and classic recipients in one file
    // (a classic stanza would void the post-quantum guarantee).
    let (pq, _) = key_pair(KeyKind::Pq);
    let (classic, _) = key_pair(KeyKind::Classic);
    let result = encrypt_to_png(b"x", &header(), &[pq, classic]);
    assert!(matches!(result, Err(JiamiError::Encrypt(_))), "{result:?}");
}

#[test]
fn no_recipient_is_an_error() {
    assert!(matches!(
        encrypt_to_png(b"x", &header(), &[]),
        Err(JiamiError::NoRecipients)
    ));
}

#[test]
fn png_does_not_contain_the_age_signature() {
    let (recipient, _) = key_pair(KeyKind::Classic);
    let png = encrypt_to_png(&sample(1_000), &header(), &[recipient]).unwrap();
    let needle = b"age-encryption.org";
    assert!(!png.windows(needle.len()).any(|w| w == needle));
}

#[test]
fn tampering_with_the_ciphertext_is_detected() {
    let (recipient, identities) = key_pair(KeyKind::Pq);
    let mut age_bytes = crypto::seal(&sample(5_000), &header(), &[recipient]).unwrap();
    let middle = age_bytes.len() - 100;
    age_bytes[middle] ^= 0x01;
    assert!(crypto::open(&age_bytes, &identities).is_err());
}

#[test]
fn truncated_ciphertext_is_detected() {
    let (recipient, identities) = key_pair(KeyKind::Pq);
    let mut age_bytes = crypto::seal(&sample(5_000), &header(), &[recipient]).unwrap();
    age_bytes.truncate(age_bytes.len() - 20);
    assert!(crypto::open(&age_bytes, &identities).is_err());
}
