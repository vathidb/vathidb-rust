//! Official test vectors: RFC 4231 for HMAC-SHA256, RFC 5869 for HKDF-SHA256.

use super::*;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn check_hmac(key: &[u8], data: &str, tag: &str) {
    let t = hmac_sha256(key, &h(data));
    assert_eq!(hex::encode(&t[..tag.len() / 2]), tag);
}

/// RFC 4231 cases 6 and 7: 131 bytes of 0xaa, longer than a block.
const AA_131: [u8; 131] = [0xaa; 131];

#[test]
fn rfc4231_case_1() {
    check_hmac(
        &h("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
        "4869205468657265",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    );
}

#[test]
fn rfc4231_case_2() {
    check_hmac(
        &h("4a656665"),
        "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
}

#[test]
fn rfc4231_case_3() {
    check_hmac(
        &h("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
    );
}

#[test]
fn rfc4231_case_4() {
    check_hmac(
        &h("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
    );
}

#[test]
fn rfc4231_case_5_truncated() {
    check_hmac(
        &h("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c"),
        "546573742057697468205472756e636174696f6e",
        "a3b6167473100ee06e0c796c2955552b",
    );
}

#[test]
fn rfc4231_case_6_long_key() {
    check_hmac(
        &AA_131,
        "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    );
}

#[test]
fn rfc4231_case_7_long_key_and_data() {
    check_hmac(
        &AA_131,
        "5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e",
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );
}

fn check_hkdf(ikm: &str, salt: &str, info: &str, prk: &str, okm: &str) {
    let p = hkdf_extract(Some(&h(salt)), &h(ikm));
    assert_eq!(hex::encode(*p), prk);
    let mut out = vec![0u8; okm.len() / 2];
    hkdf_expand(&*p, &h(info), &mut out).unwrap();
    assert_eq!(hex::encode(out), okm);
}

#[test]
fn rfc5869_case_1() {
    check_hkdf(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
}

#[test]
fn rfc5869_case_2_long_inputs() {
    check_hkdf(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
    );
}

#[test]
fn rfc5869_case_3_empty_salt_and_info() {
    check_hkdf(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "",
        "",
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
}

#[test]
fn missing_salt_equals_zero_salt() {
    let ikm = b"Pooja Gosika";
    assert_eq!(*hkdf_extract(None, ikm), *hkdf_extract(Some(&[0; 32]), ikm));
}

#[test]
fn expand_allows_255_blocks_and_rejects_more() {
    let prk = [7u8; HASH_LEN];
    assert!(hkdf_expand(&prk, b"Pooja", &mut vec![0; MAX_OKM]).is_ok());
    assert!(hkdf_expand(&prk, b"Pooja", &mut vec![0; MAX_OKM + 1]).is_err());
}

#[test]
fn constant_time_equality() {
    assert!(ct_eq(b"Pooja", b"Pooja"));
    assert!(!ct_eq(b"Pooja", b"Poojb"));
    assert!(!ct_eq(b"Pooja", b"Pooja Gosika"));
    assert!(ct_eq(b"", b""));
}

#[test]
fn pbkdf2_matches_known_answers() {
    let hex = |rounds| hex::encode(*super::pbkdf2_sha256(b"password", b"salt", rounds));
    assert_eq!(
        hex(1),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    assert_eq!(
        hex(2),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );
    assert_eq!(
        hex(4096),
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );
}
