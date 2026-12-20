//! ARMv8 Cryptography Extension instructions as `krabi-crypto-hal` machines.
//!
//! Each supported extension group is a `Copy` zero-sized token whose only
//! constructor checks runtime CPU support via `is_aarch64_feature_detected!`.
//! Splitting tokens by extension lets cores that implement only a subset
//! (for example, `FEAT_AES` or `FEAT_SHA256` without the ARMv8.2
//! SHA-512/SHA-3 extensions) use the instructions they support. Rust exposes
//! `FEAT_SHA512` and `FEAT_SHA3` together under the `"sha3"` target feature.

#![warn(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(not(target_endian = "little"))]
compile_error!("krabi-crypto-hal-armv8 requires a little-endian aarch64 target");

mod sha3;
mod sha512;

pub use sha3::{Armv8Sha3, Sha3State};
pub use sha512::{Armv8Sha512, Sha512State};

use core::arch::aarch64::*;
use krabi_crypto_hal::alg::{Aes128, Sha256};
use krabi_crypto_hal::{
    BlockCipherEnc, BlockImportKey, BlockParams, ErrorKind, ErrorType, Hash, HashParams,
    HashSnapshot, Hkdf, Key, State,
};
use zeroize::Zeroize;

/// Capability token for ARMv8 AES (`FEAT_AES`).
#[derive(Clone, Copy)]
pub struct Armv8Aes(());

impl Armv8Aes {
    /// Detect `FEAT_AES` support at runtime.
    pub fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("aes").then_some(Self(()))
    }
}

/// Capability token for ARMv8 SHA-256 (`FEAT_SHA256`).
#[derive(Clone, Copy)]
pub struct Armv8Sha256(());

impl Armv8Sha256 {
    /// Detect `FEAT_SHA256` support at runtime.
    pub fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("sha2").then_some(Self(()))
    }
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[target_feature(enable = "neon")]
pub(crate) fn load_u8x16(bytes: &[u8; 16]) -> uint8x16_t {
    let ([lo, hi], _) = bytes.as_chunks::<8>() else {
        unreachable!("16 octets are two chunks of eight")
    };
    vreinterpretq_u8_u64(vcombine_u64(
        vcreate_u64(u64::from_le_bytes(*lo)),
        vcreate_u64(u64::from_le_bytes(*hi)),
    ))
}

#[target_feature(enable = "neon")]
fn store_u8x16(bytes: &mut [u8; 16], v: uint8x16_t) {
    let v = vreinterpretq_u64_u8(v);
    bytes[..8].copy_from_slice(&vgetq_lane_u64::<0>(v).to_le_bytes());
    bytes[8..].copy_from_slice(&vgetq_lane_u64::<1>(v).to_le_bytes());
}

#[target_feature(enable = "neon")]
fn load_u32x4(words: &[u32; 4]) -> uint32x4_t {
    let lo = u64::from(words[0]) | (u64::from(words[1]) << 32);
    let hi = u64::from(words[2]) | (u64::from(words[3]) << 32);
    vreinterpretq_u32_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)))
}

#[target_feature(enable = "neon")]
fn store_u32x4(words: &mut [u32; 4], v: uint32x4_t) {
    words[0] = vgetq_lane_u32::<0>(v);
    words[1] = vgetq_lane_u32::<1>(v);
    words[2] = vgetq_lane_u32::<2>(v);
    words[3] = vgetq_lane_u32::<3>(v);
}

#[target_feature(enable = "sha2")]
fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let ([lo, hi], _) = h.as_chunks_mut::<4>() else {
        unreachable!("eight words are two chunks of four")
    };
    let mut abcd = load_u32x4(lo);
    let mut efgh = load_u32x4(hi);
    let (abcd0, efgh0) = (abcd, efgh);
    let ([b0, b1, b2, b3], _) = block.as_chunks::<16>() else {
        unreachable!("a 64-octet block is four chunks of sixteen")
    };
    let mut m = [b0, b1, b2, b3].map(|b| vreinterpretq_u32_u8(vrev32q_u8(load_u8x16(b))));
    for (i, k) in K.as_chunks::<4>().0.iter().enumerate() {
        let wk = vaddq_u32(m[0], load_u32x4(k));
        let prev = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, prev, wk);
        if i < 12 {
            m[0] = vsha256su1q_u32(vsha256su0q_u32(m[0], m[1]), m[2], m[3]);
        }
        m.rotate_left(1);
    }
    store_u32x4(lo, vaddq_u32(abcd, abcd0));
    store_u32x4(hi, vaddq_u32(efgh, efgh0));
}

/// In-memory SHA-256 state, zeroized on drop. Multiple states can coexist
/// independently of the `Armv8Sha256` token.
#[derive(Clone)]
pub struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buffered: usize,
    total: u64,
}

// The buffer and chaining value hold key material when the hash is used for
// HMAC or HKDF.
impl Drop for Sha256State {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.h.zeroize();
    }
}

/// Maximum message length in bytes for SHA-256 (64-bit bit-length field).
const MAX_BYTES: u64 = u64::MAX / 8;

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buffered: 0,
            total: 0,
        }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        if self.buffered > 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 64 {
                return;
            }
            // SAFETY: module-private; only reachable through `Armv8Sha256`
            // methods after `Armv8Sha256::detect` confirmed the `sha2` feature.
            unsafe { compress(&mut self.h, &self.buf) };
            self.buffered = 0;
        }
        let (blocks, rest) = data.as_chunks::<64>();
        for block in blocks {
            // SAFETY: as above.
            unsafe { compress(&mut self.h, block) };
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    fn digest(&mut self, out: &mut [u8; 32]) {
        let bits = self.total * 8;
        let pad = if self.buffered < 56 {
            56 - self.buffered
        } else {
            120 - self.buffered
        };
        let mut tail = [0u8; 72];
        tail[0] = 0x80;
        tail[pad..pad + 8].copy_from_slice(&bits.to_be_bytes());
        self.absorb(&tail[..pad + 8]);
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.h) {
            *chunk = word.to_be_bytes();
        }
    }
}

impl ErrorType for Armv8Sha256 {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for Armv8Sha256 {
    type State = Sha256State;
}

impl Hash<Sha256> for Armv8Sha256 {
    fn init(&mut self) -> Result<State<Sha256, Sha256State>, ErrorKind> {
        Ok(State::new(Sha256State::new()))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Sha256State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        let state = state.as_inner_mut();
        if data.len() as u64 > MAX_BYTES - state.total {
            return Err(ErrorKind::Length);
        }
        state.absorb(data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let mut state = state.into_inner();
        state.digest(out);
        Ok(())
    }
}

impl HashSnapshot<Sha256> for Armv8Sha256 {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        state.as_inner().clone().digest(out);
        Ok(())
    }
}

/// Maximum `info` length in bytes for HKDF-Expand, reserving room in the
/// inner SHA-256 input for the 64-byte pad, 32-byte previous block, and
/// 1-byte counter.
const MAX_INFO_BYTES: u64 = MAX_BYTES - 64 - 32 - 1;

/// Precomputed HMAC-SHA-256 inner and outer midstates after absorbing the
/// padded key. Cloning them avoids re-compressing the key pads on each
/// subsequent HKDF-Expand output block.
struct HmacKey {
    inner: Sha256State,
    outer: Sha256State,
}

impl HmacKey {
    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let mut hashed = Sha256State::new();
            hashed.absorb(key);
            let ([digest, _], _) = block.as_chunks_mut::<32>() else {
                unreachable!("a 64-octet block is two chunks of 32")
            };
            hashed.digest(digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut pad = block;
        pad.iter_mut().for_each(|b| *b ^= 0x36);
        let mut inner = Sha256State::new();
        inner.absorb(&pad);
        pad = block;
        pad.iter_mut().for_each(|b| *b ^= 0x5c);
        let mut outer = Sha256State::new();
        outer.absorb(&pad);
        block.zeroize();
        pad.zeroize();
        Self { inner, outer }
    }

    fn mac(&self, parts: &[&[u8]], out: &mut [u8; 32]) {
        let mut inner = self.inner.clone();
        for part in parts {
            inner.absorb(part);
        }
        inner.digest(out);
        let mut outer = self.outer.clone();
        outer.absorb(out);
        outer.digest(out);
    }
}

/// HKDF-SHA-256 composed in software over the hardware SHA-256 compression
/// instructions (ARMv8 provides no dedicated HMAC or HKDF instructions).
impl Hkdf<Sha256> for Armv8Sha256 {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        if salt.len() as u64 > MAX_BYTES || ikm.len() as u64 > MAX_BYTES - 64 {
            return Err(ErrorKind::Length);
        }
        HmacKey::new(salt).mac(&[ikm], prk);
        Ok(())
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.len() > 255 * 32 || info.len() as u64 > MAX_INFO_BYTES {
            return Err(ErrorKind::Length);
        }
        if out.is_empty() {
            return Ok(());
        }
        let key = HmacKey::new(prk);
        let mut block = [0u8; 32];
        let mut previous: &[u8] = &[];
        let mut last = [0u8; 32];
        for (chunk, counter) in out.chunks_mut(32).zip(1u8..=255) {
            key.mac(&[previous, info, &[counter]], &mut block);
            chunk.copy_from_slice(&block[..chunk.len()]);
            last = block;
            previous = &last;
        }
        block.zeroize();
        last.zeroize();
        Ok(())
    }
}

/// Expanded AES-128 round keys, zeroized on drop.
pub struct Aes128Schedule([[u8; 16]; 11]);

impl Drop for Aes128Schedule {
    fn drop(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

// `AESE` with a zero round key is SubBytes then ShiftRows; with all four
// columns equal, ShiftRows is the identity, leaving SubWord in each column.
#[target_feature(enable = "aes")]
fn sub_word(w: [u8; 4]) -> [u8; 4] {
    let v = vreinterpretq_u8_u32(vdupq_n_u32(u32::from_le_bytes(w)));
    let s = vaeseq_u8(v, vdupq_n_u8(0));
    vgetq_lane_u32::<0>(vreinterpretq_u32_u8(s)).to_le_bytes()
}

#[target_feature(enable = "aes")]
fn expand(key: &[u8; 16]) -> Aes128Schedule {
    let mut w = [[0u8; 4]; 44];
    for (word, chunk) in w.iter_mut().zip(key.as_chunks::<4>().0) {
        *word = *chunk;
    }
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t.rotate_left(1);
            t = sub_word(t);
            t[0] ^= rcon;
            rcon = (rcon << 1) ^ if rcon & 0x80 != 0 { 0x1b } else { 0 };
        }
        for b in 0..4 {
            w[i][b] = w[i - 4][b] ^ t[b];
        }
    }
    let mut rk = [[0u8; 16]; 11];
    for (round, words) in rk.iter_mut().zip(w.as_chunks::<4>().0) {
        *round = *words
            .as_flattened()
            .first_chunk()
            .expect("four words are sixteen octets");
    }
    w.as_flattened_mut().zeroize();
    Aes128Schedule(rk)
}

#[target_feature(enable = "aes")]
fn encrypt(rk: &[[u8; 16]; 11], blocks: &mut [[u8; 16]]) {
    let k = rk.each_ref().map(|round| load_u8x16(round));
    for block in blocks {
        let mut b = load_u8x16(block);
        for round in &k[..9] {
            b = vaesmcq_u8(vaeseq_u8(b, *round));
        }
        b = veorq_u8(vaeseq_u8(b, k[9]), k[10]);
        store_u8x16(block, b);
    }
}

impl ErrorType for Armv8Aes {
    type Error = ErrorKind;
}

impl BlockParams<Aes128> for Armv8Aes {
    type Key = Aes128Schedule;
}

impl BlockCipherEnc<Aes128> for Armv8Aes {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Aes128Schedule>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        // SAFETY: `Armv8Aes` can only be built by `detect`.
        unsafe { encrypt(&key.as_inner().0, blocks) };
        Ok(())
    }
}

impl BlockImportKey<Aes128> for Armv8Aes {
    fn import_block_key(
        &mut self,
        raw: &[u8; 16],
    ) -> Result<Key<Aes128, Aes128Schedule>, ErrorKind> {
        // SAFETY: as above.
        Ok(Key::new(unsafe { expand(raw) }))
    }
}

#[cfg(test)]
mod tests;
