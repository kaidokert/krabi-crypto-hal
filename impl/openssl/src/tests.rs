use crate::OpenSsl;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::AeadInPlace;
use ed25519_dalek::Signer as _;
use krabi_crypto_hal::alg::{
    AeadAlg, Aes128, Aes128Gcm, ByteArray, ChaCha20Poly1305, EcdsaP256, EcdsaP384, Ed25519,
    HashAlg, RsaPss2048Sha256, RsaPss3072Sha256, RsaPss4096Sha256, Sha3_256, Sha3_384, Sha3_512,
    Sha256, Sha384, Sha512, SigAlg,
};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, BlockCipherEnc, BlockImportKey, Error, ErrorKind, Hash,
    HashSnapshot, Hkdf, Sign, SignParams, SigningKey, Verify,
};
use openssl::pkey::{PKey, Private};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use sha2::Digest;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

fn kind<T, E: Error>(result: Result<T, E>) -> ErrorKind {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.kind(),
    }
}

fn check_hash<H, D>()
where
    H: HashAlg,
    OpenSsl: HashSnapshot<H>,
    D: Digest,
{
    let mut m = OpenSsl::new();
    let data = pattern(400);
    for len in [0, 1, 63, 64, 65, 71, 72, 104, 135, 136, 137, 400] {
        let split = len / 3;
        let mut state = m.init().unwrap();
        m.update(&mut state, &data[..split]).unwrap();
        let mut mid = H::Digest::zeroed();
        m.snapshot(&state, &mut mid).unwrap();
        assert_eq!(mid.as_ref(), &D::digest(&data[..split])[..]);
        m.update(&mut state, &data[split..len]).unwrap();
        let mut out = H::Digest::zeroed();
        m.finalize(state, &mut out).unwrap();
        assert_eq!(out.as_ref(), &D::digest(&data[..len])[..], "len {len}");
    }
}

#[test]
fn sha2_and_sha3_match_software() {
    check_hash::<Sha256, sha2::Sha256>();
    check_hash::<Sha384, sha2::Sha384>();
    check_hash::<Sha512, sha2::Sha512>();
    check_hash::<Sha3_256, sha3::Sha3_256>();
    check_hash::<Sha3_384, sha3::Sha3_384>();
    check_hash::<Sha3_512, sha3::Sha3_512>();
}

// RFC 5869 appendix A.1 and A.3 (empty salt and info).
#[test]
fn hkdf_sha256_rfc5869() {
    let mut m = OpenSsl::new();
    let cases = [
        (
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "",
            "",
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ];
    for (ikm, salt, info, prk_hex, okm_hex) in cases {
        let mut prk = [0u8; 32];
        Hkdf::<Sha256>::extract(&mut m, &unhex(salt), &unhex(ikm), &mut prk).unwrap();
        assert_eq!(prk[..], unhex(prk_hex)[..]);
        let mut okm = vec![0u8; 42];
        Hkdf::<Sha256>::expand(&mut m, &prk, &unhex(info), &mut okm).unwrap();
        assert_eq!(okm, unhex(okm_hex));
    }
}

#[test]
fn hkdf_expand_accepts_long_info() {
    let mut m = OpenSsl::new();
    let prk = [0x42u8; 32];
    let info = pattern(5000);
    let mut okm = [0u8; 100];
    Hkdf::<Sha256>::expand(&mut m, &prk, &info, &mut okm).unwrap();
    let soft = hkdf::Hkdf::<sha2::Sha256>::from_prk(&prk).unwrap();
    let mut expected = [0u8; 100];
    soft.expand(&info, &mut expected).unwrap();
    assert_eq!(okm, expected);
}

#[test]
fn hkdf_sha384_matches_software_and_refuses_long_output() {
    let mut m = OpenSsl::new();
    let mut prk = [0u8; 48];
    Hkdf::<Sha384>::extract(&mut m, b"salt", b"", &mut prk).unwrap();
    let (expected_prk, soft) = hkdf::Hkdf::<sha2::Sha384>::extract(Some(b"salt"), b"");
    assert_eq!(prk[..], expected_prk[..]);
    let mut okm = vec![0u8; 255 * 48];
    Hkdf::<Sha384>::expand(&mut m, &prk, b"info", &mut okm).unwrap();
    let mut expected = vec![0u8; 255 * 48];
    soft.expand(b"info", &mut expected).unwrap();
    assert_eq!(okm, expected);
    Hkdf::<Sha384>::expand(&mut m, &prk, b"info", &mut []).unwrap();

    let mut too_long = vec![0u8; 255 * 32 + 1];
    let prk = [7u8; 32];
    assert_eq!(
        kind(Hkdf::<Sha256>::expand(&mut m, &prk, b"", &mut too_long)),
        ErrorKind::Length
    );
}

// NIST SP 800-38D / GCM Test Case 4.
#[test]
fn aes128_gcm_vector_and_software() {
    let mut m = OpenSsl::new();
    let k: [u8; 16] = unhex("feffe9928665731c6d6a8f9467308308")
        .try_into()
        .unwrap();
    let iv: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
    let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let plain = unhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    );
    let expected_ct = unhex(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
         21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
    );
    let expected_tag = unhex("5bc94fbc3221a5db94fae95ae7121a47");

    let key = m.import_key(&k).unwrap();
    let mut buf = plain.clone();
    let mut tag = [0xaa; 16];
    Aead::<Aes128Gcm>::seal(&mut m, &key, &iv, &aad, &mut buf, &mut tag).unwrap();
    assert_eq!(buf, expected_ct);
    assert_eq!(tag[..], expected_tag[..]);
    m.open(&key, &iv, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, plain);
    m.destroy_key(key).unwrap();

    let raw = [0x42u8; 16];
    let key = m.import_key(&raw).unwrap();
    let soft = aes_gcm::Aes128Gcm::new(&raw.into());
    let nonce = [9u8; 12];
    for (aad_len, len) in [(0, 0), (13, 0), (0, 1), (16, 16), (13, 100), (5, 1000)] {
        let aad = pattern(aad_len);
        let plain = pattern(len);
        let mut buf = plain.clone();
        let mut tag = [0xaa; 16];
        Aead::<Aes128Gcm>::seal(&mut m, &key, &nonce, &aad, &mut buf, &mut tag).unwrap();
        let mut expected = plain.clone();
        let expected_tag = soft
            .encrypt_in_place_detached(&nonce.into(), &aad, &mut expected)
            .unwrap();
        assert_eq!(buf, expected);
        assert_eq!(tag[..], expected_tag[..]);
        m.open(&key, &nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain);
    }
    m.destroy_key(key).unwrap();
}

// RFC 8439 section 2.8.2.
#[test]
fn chacha20_poly1305_vector_and_software() {
    let mut m = OpenSsl::new();
    let k: [u8; 32] = unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .try_into()
        .unwrap();
    let iv: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
    let aad = unhex("50515253c0c1c2c3c4c5c6c7");
    let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct = unhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let expected_tag = unhex("1ae10b594f09e26a7e902ecbd0600691");

    let key = m.import_key(&k).unwrap();
    let mut buf = plain.to_vec();
    let mut tag = [0xaa; 16];
    Aead::<ChaCha20Poly1305>::seal(&mut m, &key, &iv, &aad, &mut buf, &mut tag).unwrap();
    assert_eq!(buf, expected_ct);
    assert_eq!(tag[..], expected_tag[..]);
    m.open(&key, &iv, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, plain);
    m.destroy_key(key).unwrap();

    let raw = [0x17u8; 32];
    let key = m.import_key(&raw).unwrap();
    let soft = chacha20poly1305::ChaCha20Poly1305::new(&raw.into());
    let nonce = [3u8; 12];
    for (aad_len, len) in [(0, 0), (13, 0), (0, 1), (16, 64), (21, 300), (5, 1000)] {
        let aad = pattern(aad_len);
        let plain = pattern(len);
        let mut buf = plain.clone();
        let mut tag = [0xaa; 16];
        Aead::<ChaCha20Poly1305>::seal(&mut m, &key, &nonce, &aad, &mut buf, &mut tag).unwrap();
        let mut expected = plain.clone();
        let expected_tag = soft
            .encrypt_in_place_detached(&nonce.into(), &aad, &mut expected)
            .unwrap();
        assert_eq!(buf, expected);
        assert_eq!(tag[..], expected_tag[..]);
        m.open(&key, &nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain);
    }
    m.destroy_key(key).unwrap();
}

fn check_open_rejects_and_wipes<A>(key_bytes: A::KeyBytes, other_key_bytes: A::KeyBytes)
where
    A: AeadAlg<Nonce = [u8; 12], Tag = [u8; 16]>,
    OpenSsl: AeadImportKey<A>,
{
    let mut m = OpenSsl::new();
    let key = m.import_key(&key_bytes).unwrap();
    let other_key = m.import_key(&other_key_bytes).unwrap();
    let mut buf = pattern(40);
    let mut tag = [0u8; 16];
    m.seal(&key, &[1; 12], b"aad", &mut buf, &mut tag).unwrap();
    let sealed = buf.clone();

    for flip in [0, 15] {
        let mut bad = tag;
        bad[flip] ^= 1;
        buf.copy_from_slice(&sealed);
        assert_eq!(
            m.open(&key, &[1; 12], b"aad", &mut buf, &bad),
            Err(AeadError)
        );
        assert!(buf.iter().all(|&b| b == 0));
    }

    buf.copy_from_slice(&sealed);
    assert_eq!(
        m.open(&key, &[1; 12], b"other", &mut buf, &tag),
        Err(AeadError)
    );
    assert!(buf.iter().all(|&b| b == 0));

    buf.copy_from_slice(&sealed);
    assert_eq!(
        m.open(&key, &[2; 12], b"aad", &mut buf, &tag),
        Err(AeadError)
    );
    assert!(buf.iter().all(|&b| b == 0));

    buf.copy_from_slice(&sealed);
    buf[17] ^= 1;
    assert_eq!(
        m.open(&key, &[1; 12], b"aad", &mut buf, &tag),
        Err(AeadError)
    );
    assert!(buf.iter().all(|&b| b == 0));

    buf.copy_from_slice(&sealed);
    assert_eq!(
        m.open(&other_key, &[1; 12], b"aad", &mut buf, &tag),
        Err(AeadError)
    );
    assert!(buf.iter().all(|&b| b == 0));

    // Skipping cipher_update_inplace on an empty buffer must still verify the tag.
    let mut empty_tag = [0u8; 16];
    m.seal(&key, &[1; 12], b"aad", &mut [], &mut empty_tag)
        .unwrap();
    assert_eq!(
        m.open(&key, &[1; 12], b"", &mut [], &empty_tag),
        Err(AeadError)
    );
    empty_tag[0] ^= 1;
    assert_eq!(
        m.open(&key, &[1; 12], b"aad", &mut [], &empty_tag),
        Err(AeadError)
    );

    // Skipping both AAD and payload updates must still verify the tag.
    let mut bare_tag = [0u8; 16];
    m.seal(&key, &[1; 12], b"", &mut [], &mut bare_tag).unwrap();
    assert_eq!(
        m.open(&key, &[1; 12], b"aad", &mut [], &bare_tag),
        Err(AeadError)
    );
    assert_eq!(
        m.open(&key, &[2; 12], b"", &mut [], &bare_tag),
        Err(AeadError)
    );
    assert_eq!(
        m.open(&other_key, &[1; 12], b"", &mut [], &bare_tag),
        Err(AeadError)
    );
    bare_tag[15] ^= 1;
    assert_eq!(
        m.open(&key, &[1; 12], b"", &mut [], &bare_tag),
        Err(AeadError)
    );

    assert!(openssl::error::ErrorStack::get().errors().is_empty());

    m.destroy_key(other_key).unwrap();
    m.destroy_key(key).unwrap();
}

#[test]
fn aead_open_rejects_and_wipes() {
    check_open_rejects_and_wipes::<Aes128Gcm>([5; 16], [6; 16]);
    check_open_rejects_and_wipes::<ChaCha20Poly1305>([5; 32], [6; 32]);
}

// FIPS 197 appendix C.1.
#[test]
fn aes128_blocks() {
    let mut m = OpenSsl::new();
    let raw: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .unwrap();
    let key = m.import_block_key(&raw).unwrap();
    let mut block: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
        .try_into()
        .unwrap();
    BlockCipherEnc::<Aes128>::encrypt_block(&mut m, &key, &mut block).unwrap();
    assert_eq!(block[..], unhex("69c4e0d86a7b0430d8cdb78070b4c55a")[..]);

    let soft = aes::Aes128::new(&raw.into());
    let mut blocks: Vec<[u8; 16]> = (0..70u8).map(|i| [i; 16]).collect();
    let mut expected = blocks.clone();
    m.encrypt_blocks(&key, &mut blocks).unwrap();
    for b in &mut expected {
        soft.encrypt_block(b.into());
    }
    assert_eq!(blocks, expected);
    m.encrypt_blocks(&key, &mut []).unwrap();
    m.destroy_block_key(key).unwrap();
}

#[test]
fn ecdsa_p256_sign_and_verify() {
    let mut m = OpenSsl::new();
    let scalar = [0x11u8; 32];
    let key = m.import_ecdsa_p256_key(&scalar).unwrap();
    let mut public = [0u8; 64];
    m.public_key(&key, &mut public).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(b"message").into();
    let mut sig = [0u8; 64];
    m.sign(&key, &digest, &[0; 32], &mut sig).unwrap();

    let soft = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    let vk = soft.verifying_key();
    assert_eq!(public[..], vk.to_encoded_point(false).as_bytes()[1..]);
    vk.verify_prehash(&digest, &p256::ecdsa::Signature::from_slice(&sig).unwrap())
        .unwrap();
    assert!(Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &sig).unwrap());

    let mut bad = sig;
    bad[10] ^= 1;
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &bad).unwrap());
    let mut zero_r = sig;
    zero_r[..32].fill(0);
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &zero_r).unwrap());
    let mut zero_s = sig;
    zero_s[32..].fill(0);
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &zero_s).unwrap());
    let order = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let mut r_at_n = sig;
    r_at_n[..32].copy_from_slice(&order);
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &r_at_n).unwrap());
    let mut s_at_n = sig;
    s_at_n[32..].copy_from_slice(&order);
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &s_at_n).unwrap());

    let mut off_curve = public;
    off_curve[0] ^= 1;
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &off_curve, &sig).unwrap());
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &[0; 64], &sig).unwrap());
    let prime = unhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    let mut unreduced_x = public;
    unreduced_x[..32].copy_from_slice(&prime);
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &digest, &unreduced_x, &sig).unwrap());

    // `u1*G + u2*Q = O` when Q = G, z = 1, r = n - 1, s = 1.
    let mut g_scalar = [0u8; 32];
    g_scalar[31] = 1;
    let g_key = m.import_ecdsa_p256_key(&g_scalar).unwrap();
    let mut g_pub = [0u8; 64];
    m.public_key(&g_key, &mut g_pub).unwrap();
    let mut inf_sig = [0u8; 64];
    inf_sig[..32].copy_from_slice(&order);
    inf_sig[31] -= 1;
    inf_sig[63] = 1;
    assert!(!Verify::<EcdsaP256>::verify(&mut m, &g_scalar, &g_pub, &inf_sig).unwrap());

    // Cross-verify a signature produced by the software `p256` crate.
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;
    let soft_sig: p256::ecdsa::Signature = soft.sign_prehash(&digest).unwrap();
    let soft_sig_bytes: [u8; 64] = soft_sig.to_bytes().into();
    assert!(Verify::<EcdsaP256>::verify(&mut m, &digest, &public, &soft_sig_bytes).unwrap());

    assert_eq!(
        kind(m.import_ecdsa_p256_key(&[0; 32])),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(m.import_ecdsa_p256_key(&order.as_slice().try_into().unwrap())),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        kind(m.import_ecdsa_p256_key(&[0xff; 32])),
        ErrorKind::InvalidInput
    );
    m.destroy_signing_key(g_key).unwrap();
    m.destroy_signing_key(key).unwrap();
}

#[test]
fn ecdsa_p384_sign_and_verify() {
    let mut m = OpenSsl::new();
    let scalar = [0x11u8; 48];
    let key = m.import_ecdsa_p384_key(&scalar).unwrap();
    let mut public = [0u8; 96];
    m.public_key(&key, &mut public).unwrap();
    let digest: [u8; 48] = sha2::Sha384::digest(b"message").into();
    let mut sig = [0u8; 96];
    m.sign(&key, &digest, &[0; 48], &mut sig).unwrap();

    let soft = p384::ecdsa::SigningKey::from_slice(&scalar).unwrap();
    let vk = soft.verifying_key();
    assert_eq!(public[..], vk.to_encoded_point(false).as_bytes()[1..]);
    vk.verify_prehash(&digest, &p384::ecdsa::Signature::from_slice(&sig).unwrap())
        .unwrap();
    assert!(Verify::<EcdsaP384>::verify(&mut m, &digest, &public, &sig).unwrap());
    let mut bad = sig;
    bad[60] ^= 1;
    assert!(!Verify::<EcdsaP384>::verify(&mut m, &digest, &public, &bad).unwrap());
    let mut zero_s = sig;
    zero_s[48..].fill(0);
    assert!(!Verify::<EcdsaP384>::verify(&mut m, &digest, &public, &zero_s).unwrap());
    let mut off_curve = public;
    off_curve[0] ^= 1;
    assert!(!Verify::<EcdsaP384>::verify(&mut m, &digest, &off_curve, &sig).unwrap());

    // `u1*G + u2*Q = O` on P-384 when Q = G, z = 1, r = n - 1, s = 1.
    let order = unhex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    );
    let mut g_scalar = [0u8; 48];
    g_scalar[47] = 1;
    let g_key = m.import_ecdsa_p384_key(&g_scalar).unwrap();
    let mut g_pub = [0u8; 96];
    m.public_key(&g_key, &mut g_pub).unwrap();
    let mut inf_sig = [0u8; 96];
    inf_sig[..48].copy_from_slice(&order);
    inf_sig[47] -= 1;
    inf_sig[95] = 1;
    assert!(!Verify::<EcdsaP384>::verify(&mut m, &g_scalar, &g_pub, &inf_sig).unwrap());

    use p384::ecdsa::signature::hazmat::PrehashSigner as _;
    let soft_sig: p384::ecdsa::Signature = soft.sign_prehash(&digest).unwrap();
    let soft_sig_bytes: [u8; 96] = soft_sig.to_bytes()[..].try_into().unwrap();
    assert!(Verify::<EcdsaP384>::verify(&mut m, &digest, &public, &soft_sig_bytes).unwrap());

    assert_eq!(
        kind(m.import_ecdsa_p384_key(&[0; 48])),
        ErrorKind::InvalidInput
    );
    m.destroy_signing_key(g_key).unwrap();
    m.destroy_signing_key(key).unwrap();
}

// RFC 8032 section 7.1, test 1 (empty message) and test 2.
#[test]
fn ed25519_rfc8032() {
    let mut m = OpenSsl::new();
    let empty_seed: [u8; 32] =
        unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .try_into()
            .unwrap();
    let empty_key = m.import_ed25519_key(&empty_seed).unwrap();
    let mut empty_pub = [0u8; 32];
    m.public_key(&empty_key, &mut empty_pub).unwrap();
    assert_eq!(
        empty_pub[..],
        unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")[..]
    );
    let mut empty_sig = [0u8; 64];
    m.sign(&empty_key, b"", &[0; 32], &mut empty_sig).unwrap();
    assert_eq!(
        empty_sig[..],
        unhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )[..]
    );
    assert!(Verify::<Ed25519>::verify(&mut m, b"", &empty_pub, &empty_sig).unwrap());
    m.destroy_signing_key(empty_key).unwrap();

    let seed: [u8; 32] = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        .try_into()
        .unwrap();
    let key = m.import_ed25519_key(&seed).unwrap();
    let mut public = [0u8; 32];
    m.public_key(&key, &mut public).unwrap();
    assert_eq!(
        public[..],
        unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")[..]
    );
    let mut sig = [0u8; 64];
    m.sign(&key, &[0x72], &[0; 32], &mut sig).unwrap();
    assert_eq!(
        sig[..],
        unhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )[..]
    );
    assert!(Verify::<Ed25519>::verify(&mut m, &[0x72], &public, &sig).unwrap());
    assert!(!Verify::<Ed25519>::verify(&mut m, &[0x73], &public, &sig).unwrap());
    assert!(!Verify::<Ed25519>::verify(&mut m, &[0x72], &[0xff; 32], &sig).unwrap());
    let mut bad_r = sig;
    bad_r[..32].fill(0xff);
    assert!(!Verify::<Ed25519>::verify(&mut m, &[0x72], &public, &bad_r).unwrap());

    let dalek = ed25519_dalek::SigningKey::from_bytes(&seed);
    assert_eq!(dalek.sign(b"\x72").to_bytes(), sig);
    m.destroy_signing_key(key).unwrap();
}

#[test]
fn ed25519_rejects_s_not_below_the_order() {
    let mut m = OpenSsl::new();
    let key = m.import_ed25519_key(&[7; 32]).unwrap();
    let mut public = [0u8; 32];
    m.public_key(&key, &mut public).unwrap();
    let mut sig = [0u8; 64];
    m.sign(&key, b"msg", &[0; 32], &mut sig).unwrap();
    // Adding the group order `L` encodes a non-canonical `S`.
    let order = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for (s, l) in sig[32..].iter_mut().zip(order) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum as u8;
        carry = sum >> 8;
    }
    assert!(!Verify::<Ed25519>::verify(&mut m, b"msg", &public, &sig).unwrap());
}

fn generate_rsa_key(bits: u32) -> rsa::RsaPrivateKey {
    let pem = openssl::rsa::Rsa::generate(bits)
        .unwrap()
        .private_key_to_pem()
        .unwrap();
    rsa::RsaPrivateKey::from_pkcs1_pem(std::str::from_utf8(&pem).unwrap()).unwrap()
}

fn rsa_secret(key: &rsa::RsaPrivateKey, len: usize) -> Vec<u8> {
    let mut key = key.clone();
    key.precompute().unwrap();
    let be = |v: &rsa::BigUint, width: usize| {
        let bytes = v.to_bytes_be();
        let mut out = vec![0u8; width - bytes.len()];
        out.extend_from_slice(&bytes);
        out
    };
    let half = len / 2;
    let mut out = be(key.n(), len);
    out.extend(be(key.e(), 8));
    out.extend(be(&key.primes()[0], half));
    out.extend(be(&key.primes()[1], half));
    out.extend(be(key.dp().unwrap(), half));
    out.extend(be(key.dq().unwrap(), half));
    out.extend(be(&key.crt_coefficient().unwrap(), half));
    out
}

type RsaImport<S, const N: usize> =
    fn(&mut OpenSsl, &[u8; N]) -> Result<SigningKey<S, PKey<Private>>, crate::OpenSslError>;

fn check_rsa_pss<S, const N: usize>(soft: rsa::RsaPrivateKey, import: RsaImport<S, N>)
where
    S: SigAlg<Input = [u8; 32], Entropy = [u8; 32]>,
    OpenSsl: Sign<S> + SignParams<S, SigningKey = PKey<Private>>,
{
    let mut m = OpenSsl::new();
    let len = S::Signature::LEN;
    let raw = rsa_secret(&soft, len);
    let key = import(&mut m, &raw.as_slice().try_into().unwrap()).unwrap();
    let mut public = S::PublicKey::zeroed();
    m.public_key(&key, &mut public).unwrap();
    assert_eq!(public.as_ref()[..len], soft.n().to_bytes_be()[..]);
    assert_eq!(public.as_ref()[len..], [0, 0, 0, 0, 0, 1, 0, 1]);

    let digest: [u8; 32] = sha2::Sha256::digest(b"rsa message").into();
    let mut sig = S::Signature::zeroed();
    m.sign(&key, &digest, &[0; 32], &mut sig).unwrap();
    soft.to_public_key()
        .verify(
            rsa::Pss::new_with_salt::<sha2::Sha256>(32),
            &digest,
            sig.as_ref(),
        )
        .unwrap();
    let mut bad_sig = sig.as_ref().to_vec();
    bad_sig[0] ^= 1;
    assert!(
        soft.to_public_key()
            .verify(
                rsa::Pss::new_with_salt::<sha2::Sha256>(32),
                &digest,
                &bad_sig
            )
            .is_err()
    );

    let half = len / 2;
    let mut refuses = |change: &dyn Fn(&mut Vec<u8>)| {
        let mut broken = raw.clone();
        change(&mut broken);
        assert_eq!(
            kind(import(&mut m, &broken.as_slice().try_into().unwrap())),
            ErrorKind::InvalidInput
        );
    };
    refuses(&|k| k[len + 8 + 5] ^= 1);
    refuses(&|k| k[0] &= 0x7f);
    refuses(&|k| k[len - 1] ^= 2); // n != p * q while keeping top bit set
    refuses(&|k| k[len..len + 8].fill(0));
    refuses(&|k| k[len..len + 8].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]));
    refuses(&|k| k[len..len + 8].copy_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0]));
    refuses(&|k| k[len + 8..len + 8 + half].fill(0)); // p = 0
    refuses(&|k| {
        k[len + 8..len + 8 + half].fill(0);
        k[len + 8 + half - 1] = 1; // p = 1
    });
    refuses(&|k| k[len + 8 + half..len + 8 + 2 * half].fill(0)); // q = 0
    refuses(&|k| k[len + 8 + 2 * half + 1] ^= 1); // corrupted dp
    refuses(&|k| k[len + 8 + 3 * half + 1] ^= 1); // corrupted dq
    refuses(&|k| k[len + 8 + 4 * half + 1] ^= 1); // corrupted qinv
    m.destroy_signing_key(key).unwrap();
}

#[test]
fn rsa_pss_2048() {
    check_rsa_pss::<RsaPss2048Sha256, 904>(
        generate_rsa_key(2048),
        OpenSsl::import_rsa_pss_2048_key,
    );
}

#[test]
fn rsa_pss_3072() {
    check_rsa_pss::<RsaPss3072Sha256, 1352>(
        generate_rsa_key(3072),
        OpenSsl::import_rsa_pss_3072_key,
    );
}

#[test]
fn rsa_pss_4096() {
    check_rsa_pss::<RsaPss4096Sha256, 1800>(
        generate_rsa_key(4096),
        OpenSsl::import_rsa_pss_4096_key,
    );
}
