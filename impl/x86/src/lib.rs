//! x86-64 instruction-set backends: AES-NI for `krabi-crypto-hal` AES-128
//! encryption, and RDRAND for `rand_core`.
//!
//! Each is a `Copy` zero-sized token whose only constructor checks CPU
//! feature support via `is_x86_feature_detected!`.

#![warn(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

use core::arch::x86_64::*;
use krabi_crypto_hal::alg::Aes128;
use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey, BlockParams, ErrorKind, ErrorType, Key};
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

/// Capability token for x86-64 AES-NI (`aes` and `sse2`).
#[derive(Clone, Copy)]
pub struct AesNi(());

impl AesNi {
    /// Detect AES-NI and SSE2 support at runtime.
    pub fn detect() -> Option<Self> {
        (std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2"))
            .then_some(Self(()))
    }
}

#[target_feature(enable = "sse2")]
fn load(bytes: &[u8; 16]) -> __m128i {
    let ([lo, hi], _) = bytes.as_chunks::<8>() else {
        unreachable!("16 octets are two chunks of eight")
    };
    _mm_set_epi64x(i64::from_le_bytes(*hi), i64::from_le_bytes(*lo))
}

#[target_feature(enable = "sse2")]
fn store(bytes: &mut [u8; 16], v: __m128i) {
    let lo = _mm_cvtsi128_si64(v).to_le_bytes();
    let hi = _mm_cvtsi128_si64(_mm_srli_si128::<8>(v)).to_le_bytes();
    bytes[..8].copy_from_slice(&lo);
    bytes[8..].copy_from_slice(&hi);
}

#[target_feature(enable = "sse2")]
fn next_round_key(key: __m128i, assist: __m128i) -> __m128i {
    let assist = _mm_shuffle_epi32::<0xff>(assist);
    let mut key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
    key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
    key = _mm_xor_si128(key, _mm_slli_si128::<4>(key));
    _mm_xor_si128(key, assist)
}

/// Expanded AES-128 round keys, zeroized on drop.
pub struct Aes128Schedule([[u8; 16]; 11]);

impl Drop for Aes128Schedule {
    fn drop(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

#[target_feature(enable = "aes,sse2")]
fn expand(raw: &[u8; 16]) -> Aes128Schedule {
    let mut rk = [[0u8; 16]; 11];
    let mut k = load(raw);
    rk[0] = *raw;
    // `_mm_aeskeygenassist_si128` takes the round constant as a compile-time
    // immediate, so the ten rounds are unrolled.
    macro_rules! round {
        ($i:literal, $rcon:literal) => {
            k = next_round_key(k, _mm_aeskeygenassist_si128::<$rcon>(k));
            store(&mut rk[$i], k);
        };
    }
    round!(1, 0x01);
    round!(2, 0x02);
    round!(3, 0x04);
    round!(4, 0x08);
    round!(5, 0x10);
    round!(6, 0x20);
    round!(7, 0x40);
    round!(8, 0x80);
    round!(9, 0x1b);
    round!(10, 0x36);
    Aes128Schedule(rk)
}

#[target_feature(enable = "aes,sse2")]
fn encrypt(rk: &[[u8; 16]; 11], blocks: &mut [[u8; 16]]) {
    let k = rk.each_ref().map(|round| load(round));
    for block in blocks {
        let mut b = _mm_xor_si128(load(block), k[0]);
        for round in &k[1..10] {
            b = _mm_aesenc_si128(b, *round);
        }
        store(block, _mm_aesenclast_si128(b, k[10]));
    }
}

impl ErrorType for AesNi {
    type Error = ErrorKind;
}

impl BlockParams<Aes128> for AesNi {
    type Key = Aes128Schedule;
}

impl BlockCipherEnc<Aes128> for AesNi {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Aes128Schedule>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        // SAFETY: `AesNi` can only be built by `detect`.
        unsafe { encrypt(&key.as_inner().0, blocks) };
        Ok(())
    }
}

impl BlockImportKey<Aes128> for AesNi {
    fn import_block_key(
        &mut self,
        raw: &[u8; 16],
    ) -> Result<Key<Aes128, Aes128Schedule>, ErrorKind> {
        // SAFETY: as above.
        Ok(Key::new(unsafe { expand(raw) }))
    }
}

/// Capability token for the x86-64 `RDRAND` instruction.
#[derive(Clone, Copy)]
pub struct RdRand(());

impl RdRand {
    /// Detect `RDRAND` support at runtime.
    pub fn detect() -> Option<Self> {
        std::arch::is_x86_feature_detected!("rdrand").then_some(Self(()))
    }
}

#[target_feature(enable = "rdrand")]
fn rdrand64() -> Option<u64> {
    let mut value = 0u64;
    // Intel's DRNG guide recommends up to 10 retries for transient entropy
    // underflow before reporting a backend error.
    for _ in 0..10 {
        // `#[allow(unused_unsafe)]`: `_rdrand64_step` requires `unsafe`
        // inside `#[target_feature]` on some supported rustc versions (MSRV
        // 1.88) and not others.
        // SAFETY: the `rdrand` target feature is enabled by this function's
        // `#[target_feature]` attribute.
        #[allow(unused_unsafe)]
        let ok = unsafe { _rdrand64_step(&mut value) } == 1;
        // Some processors and hypervisors have reported success while
        // returning a stuck all-zeros or all-ones word. `0` and `u64::MAX`
        // occur with combined probability 2^-63 per draw, so rejecting both
        // has negligible false-failure impact.
        if ok && value != 0 && value != u64::MAX {
            return Some(value);
        }
    }
    None
}

impl TryRng for RdRand {
    type Error = ErrorKind;

    fn try_next_u32(&mut self) -> Result<u32, ErrorKind> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, ErrorKind> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), ErrorKind> {
        for chunk in out.chunks_mut(8) {
            // SAFETY: `RdRand` can only be built by `detect`.
            let Some(value) = (unsafe { rdrand64() }) else {
                out.zeroize();
                return Err(ErrorKind::Backend);
            };
            chunk.copy_from_slice(&value.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

// Assumes a non-faulty CPU or hypervisor RDRAND implementation backed by a
// hardware DRBG.
impl TryCryptoRng for RdRand {}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncrypt, KeyInit};

    #[test]
    fn aes128_matches_software() {
        let Some(mut cpu) = AesNi::detect() else {
            eprintln!("skipped: no AES-NI / SSE2 instructions");
            return;
        };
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
    fn rdrand_fills_odd_lengths() {
        let Some(mut rng) = RdRand::detect() else {
            eprintln!("skipped: no RDRAND instructions");
            return;
        };
        rng.try_fill_bytes(&mut []).unwrap();
        let mut a = [0u8; 37];
        let mut b = [0u8; 37];
        rng.try_fill_bytes(&mut a).unwrap();
        rng.try_fill_bytes(&mut b).unwrap();
        assert_ne!(a, b);
        let _ = rng.try_next_u32().unwrap();
        let _ = rng.try_next_u64().unwrap();
    }
}
