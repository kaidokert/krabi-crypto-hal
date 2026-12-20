use crate::{Armv8Aes, Armv8Sha3, Armv8Sha256, Armv8Sha512, MAX_BYTES};
use aes::cipher::{BlockEncrypt, KeyInit};
use krabi_crypto_hal::alg::{ByteArray, HashAlg, Sha3_256, Sha3_384, Sha3_512, Sha384, Sha512};
use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey, ErrorKind, Hash, HashSnapshot, Hkdf};
use sha2::Digest;

fn sha() -> Option<Armv8Sha256> {
    let cpu = Armv8Sha256::detect();
    if cpu.is_none() {
        eprintln!("skipped: no SHA-256 instructions");
    }
    cpu
}

fn aes() -> Option<Armv8Aes> {
    let cpu = Armv8Aes::detect();
    if cpu.is_none() {
        eprintln!("skipped: no AES instructions");
    }
    cpu
}

#[test]
fn sha256_matches_software_across_splits() {
    let Some(mut cpu) = sha() else { return };
    let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
    for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 128, 300] {
        for split in [0, len / 3, len] {
            let mut state = cpu.init().unwrap();
            cpu.update(&mut state, &data[..split]).unwrap();
            cpu.update(&mut state, &data[split..len]).unwrap();
            let mut out = [0u8; 32];
            cpu.finalize(state, &mut out).unwrap();
            assert_eq!(
                out[..],
                sha2::Sha256::digest(&data[..len])[..],
                "len {len} split {split}"
            );
        }
    }
}

#[test]
fn sha256_input_past_the_length_field_is_refused() {
    let Some(mut cpu) = sha() else { return };
    let mut state = cpu.init().unwrap();
    state.as_inner_mut().total = MAX_BYTES - 1;
    assert_eq!(cpu.update(&mut state, &[0; 2]), Err(ErrorKind::Length));
    assert_eq!(cpu.update(&mut state, &[0; 1]), Ok(()));
    assert_eq!(cpu.update(&mut state, &[0; 1]), Err(ErrorKind::Length));
    let mut snap = [0u8; 32];
    let mut out = [0u8; 32];
    cpu.snapshot(&state, &mut snap).unwrap();
    cpu.finalize(state, &mut out).unwrap();
    assert_eq!(snap, out);
}

#[test]
fn two_transcripts_and_a_snapshot() {
    let Some(mut cpu) = sha() else { return };
    let mut a = cpu.init().unwrap();
    let mut b = cpu.init().unwrap();
    cpu.update(&mut a, b"client hello").unwrap();
    cpu.update(&mut b, b"unrelated").unwrap();
    let mut mid = [0u8; 32];
    cpu.snapshot(&a, &mut mid).unwrap();
    assert_eq!(mid[..], sha2::Sha256::digest(b"client hello")[..]);
    cpu.update(&mut a, b" server hello").unwrap();
    let mut end = [0u8; 32];
    cpu.finalize(a, &mut end).unwrap();
    assert_eq!(
        end[..],
        sha2::Sha256::digest(b"client hello server hello")[..]
    );
    cpu.finalize(b, &mut end).unwrap();
    assert_eq!(end[..], sha2::Sha256::digest(b"unrelated")[..]);
}

#[test]
fn one_shot_digest() {
    let Some(mut cpu) = sha() else { return };
    let mut out = [0u8; 32];
    cpu.digest(b"abc", &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest(b"abc")[..]);
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// RFC 5869 appendix A.1.
#[test]
fn hkdf_matches_rfc_5869() {
    let Some(mut cpu) = sha() else { return };
    let mut prk = [0u8; 32];
    cpu.extract(&unhex("000102030405060708090a0b0c"), &[0x0b; 22], &mut prk)
        .unwrap();
    assert_eq!(
        prk[..],
        unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    cpu.expand(&prk, &unhex("f0f1f2f3f4f5f6f7f8f9"), &mut okm)
        .unwrap();
    assert_eq!(
        okm[..],
        unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
}

#[test]
fn hkdf_matches_software_across_lengths() {
    let Some(mut cpu) = sha() else { return };
    let bytes: Vec<u8> = (0..200u32).map(|i| (i * 11 + 5) as u8).collect();
    // Exercise salt lengths across the 64-byte HMAC key-hashing boundary
    // (0, <64, 64, >64) paired with empty, single-block, and multi-block IKM.
    for (salt_len, ikm_len) in [(0, 40), (32, 0), (64, 40), (65, 150), (200, 64)] {
        let (salt, ikm) = (&bytes[..salt_len], &bytes[..ikm_len]);
        let (want_prk, oracle) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), ikm);
        let mut prk = [0u8; 32];
        cpu.extract(salt, ikm, &mut prk).unwrap();
        assert_eq!(prk[..], want_prk[..], "salt {salt_len} ikm {ikm_len}");

        for (out_len, info_len) in [(0, 0), (1, 3), (32, 0), (33, 70), (64, 200), (255 * 32, 9)] {
            let info = &bytes[..info_len];
            let mut want = vec![0u8; out_len];
            oracle.expand(info, &mut want).unwrap();
            let mut got = vec![0u8; out_len];
            cpu.expand(&prk, info, &mut got).unwrap();
            assert_eq!(got, want, "salt {salt_len} out {out_len} info {info_len}");
        }
    }
}

#[test]
fn hkdf_refuses_more_than_255_blocks() {
    let Some(mut cpu) = sha() else { return };
    let mut out = vec![0u8; 255 * 32 + 1];
    assert_eq!(cpu.expand(&[7; 32], b"", &mut out), Err(ErrorKind::Length));
}

#[test]
fn aes128_matches_software() {
    let Some(mut cpu) = aes() else { return };
    let raw = *b"\x2b\x7e\x15\x16\x28\xae\xd2\xa6\xab\xf7\x15\x88\x09\xcf\x4f\x3c";
    let key = cpu.import_block_key(&raw).unwrap();
    let mut blocks = [[0u8; 16]; 5];
    for (i, block) in blocks.iter_mut().enumerate() {
        block.fill(i as u8 * 17);
    }
    let mut expect = blocks;
    let soft = aes::Aes128::new(&raw.into());
    for block in &mut expect {
        soft.encrypt_block(block.into());
    }
    cpu.encrypt_blocks(&key, &mut blocks).unwrap();
    assert_eq!(blocks, expect);

    cpu.encrypt_blocks(&key, &mut []).unwrap();
    let mut one = [0x33u8; 16];
    let mut many = [[0x33u8; 16]];
    cpu.encrypt_block(&key, &mut one).unwrap();
    cpu.encrypt_blocks(&key, &mut many).unwrap();
    assert_eq!(one, many[0]);
    cpu.destroy_block_key(key).unwrap();
}

#[test]
#[ignore = "timing; run with --release -- --ignored --nocapture"]
fn throughput() {
    let (Some(mut sha), Some(mut cpu)) = (sha(), aes()) else {
        return;
    };
    let data = vec![0xa5u8; 64 << 20];
    let mib_per_s = |d: std::time::Duration| 64.0 / d.as_secs_f64();
    let t = std::time::Instant::now();
    let mut out = [0u8; 32];
    sha.digest(&data, &mut out).unwrap();
    eprintln!("sha256 64 MiB: {:.0} MiB/s", mib_per_s(t.elapsed()));
    let key = cpu.import_block_key(&[7; 16]).unwrap();
    let mut blocks = vec![[0u8; 16]; 4 << 20];
    let t = std::time::Instant::now();
    cpu.encrypt_blocks(&key, &mut blocks).unwrap();
    eprintln!("aes128 ecb 64 MiB: {:.0} MiB/s", mib_per_s(t.elapsed()));
}

fn matches_reference<H, M, R>(mut cpu: M, block: usize)
where
    H: HashAlg,
    M: HashSnapshot<H>,
    R: Digest,
{
    let data: Vec<u8> = (0..3 * block as u32 + 7)
        .map(|i| (i * 13 + 5) as u8)
        .collect();
    let lens = [
        0,
        1,
        block - 17,
        block - 16,
        block - 1,
        block,
        block + 1,
        2 * block + 3,
        data.len(),
    ];
    for len in lens {
        for split in [0, len / 3, len] {
            let mut state = cpu.init().unwrap();
            cpu.update(&mut state, &data[..split]).unwrap();
            let mut mid = H::Digest::zeroed();
            cpu.snapshot(&state, &mut mid).unwrap();
            assert_eq!(
                mid.as_ref(),
                &R::digest(&data[..split])[..],
                "snapshot {split}"
            );
            cpu.update(&mut state, &data[split..len]).unwrap();
            let mut out = H::Digest::zeroed();
            cpu.finalize(state, &mut out).unwrap();
            assert_eq!(
                out.as_ref(),
                &R::digest(&data[..len])[..],
                "len {len} split {split}"
            );
        }
    }
}

fn sha512() -> Option<Armv8Sha512> {
    let cpu = Armv8Sha512::detect();
    if cpu.is_none() {
        eprintln!("skipped: no SHA-512 instructions");
    }
    cpu
}

fn sha3() -> Option<Armv8Sha3> {
    let cpu = Armv8Sha3::detect();
    if cpu.is_none() {
        eprintln!("skipped: no SHA-3 instructions");
    }
    cpu
}

#[test]
fn sha512_and_sha384_match_software() {
    let Some(cpu) = sha512() else { return };
    matches_reference::<Sha512, _, sha2::Sha512>(cpu, 128);
    matches_reference::<Sha384, _, sha2::Sha384>(cpu, 128);
}

#[test]
fn sha3_matches_software_at_each_rate() {
    let Some(cpu) = sha3() else { return };
    matches_reference::<Sha3_256, _, sha3::Sha3_256>(cpu, 136);
    matches_reference::<Sha3_384, _, sha3::Sha3_384>(cpu, 104);
    matches_reference::<Sha3_512, _, sha3::Sha3_512>(cpu, 72);
}

#[test]
fn sha3_256_of_the_empty_message() {
    let Some(mut cpu) = sha3() else { return };
    let mut out = [0u8; 32];
    Hash::<Sha3_256>::digest(&mut cpu, b"", &mut out).unwrap();
    assert_eq!(
        out,
        unhex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")[..],
        "FIPS 202 SHA3-256 of the empty string"
    );
}

fn digest_and_interleave<H, M, R>(mut cpu: M)
where
    H: HashAlg,
    M: Hash<H>,
    R: Digest,
{
    let data: Vec<u8> = (0..300u32).map(|i| (i * 31 + 3) as u8).collect();
    let mut out = H::Digest::zeroed();
    cpu.digest(&data, &mut out).unwrap();
    assert_eq!(out.as_ref(), &R::digest(&data)[..]);

    let mut a = cpu.init().unwrap();
    let mut b = cpu.init().unwrap();
    for chunk in data.chunks(97) {
        cpu.update(&mut a, chunk).unwrap();
        cpu.update(&mut b, &chunk[..chunk.len() / 2]).unwrap();
    }
    cpu.finalize(a, &mut out).unwrap();
    assert_eq!(out.as_ref(), &R::digest(&data)[..]);
    let halves: Vec<u8> = data
        .chunks(97)
        .flat_map(|c| c[..c.len() / 2].to_vec())
        .collect();
    cpu.finalize(b, &mut out).unwrap();
    assert_eq!(out.as_ref(), &R::digest(&halves)[..]);

    let abandoned = cpu.init().unwrap();
    cpu.discard_state(abandoned).unwrap();
}

#[test]
fn sha512_family_digest_and_interleaved_states() {
    let Some(cpu) = sha512() else { return };
    digest_and_interleave::<Sha512, _, sha2::Sha512>(cpu);
    digest_and_interleave::<Sha384, _, sha2::Sha384>(cpu);
}

#[test]
fn sha3_family_digest_and_interleaved_states() {
    let Some(cpu) = sha3() else { return };
    digest_and_interleave::<Sha3_256, _, sha3::Sha3_256>(cpu);
    digest_and_interleave::<Sha3_384, _, sha3::Sha3_384>(cpu);
    digest_and_interleave::<Sha3_512, _, sha3::Sha3_512>(cpu);
}
