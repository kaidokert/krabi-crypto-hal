//! SHA-512 and SHA-384 on the ARMv8.2 SHA-512 instructions.

use crate::load_u8x16;
use core::arch::aarch64::*;
use krabi_crypto_hal::alg::{Sha384, Sha512};
use krabi_crypto_hal::{ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, State};
use zeroize::Zeroize;

/// Capability token for ARMv8 SHA-512 (`FEAT_SHA512`). Rust detects
/// `FEAT_SHA512` and `FEAT_SHA3` together under the `"sha3"` target feature.
#[derive(Clone, Copy)]
pub struct Armv8Sha512(());

impl Armv8Sha512 {
    /// Detect `FEAT_SHA512` support at runtime via Rust's `"sha3"` target
    /// feature.
    pub fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("sha3").then_some(Self(()))
    }
}

const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const IV_512: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const IV_384: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

#[target_feature(enable = "neon")]
fn load_u64x2(words: &[u64; 2]) -> uint64x2_t {
    vcombine_u64(vcreate_u64(words[0]), vcreate_u64(words[1]))
}

#[target_feature(enable = "neon")]
fn store_u64x2(words: &mut [u64; 2], v: uint64x2_t) {
    words[0] = vgetq_lane_u64::<0>(v);
    words[1] = vgetq_lane_u64::<1>(v);
}

// Holds the chaining value in four pairs (ab, cd, ef, gh) and rotates the
// indices (x, y, z, w) each two-round step to avoid shifting the vector
// array.
#[target_feature(enable = "sha3")]
fn compress(h: &mut [u64; 8], block: &[u8; 128]) {
    let (pairs, _) = h.as_chunks_mut::<2>();
    let mut v = [0, 1, 2, 3].map(|i| load_u64x2(&pairs[i]));
    let start = v;
    let (bytes, _) = block.as_chunks::<16>();
    let mut s: [uint64x2_t; 8] =
        core::array::from_fn(|i| vreinterpretq_u64_u8(vrev64q_u8(load_u8x16(&bytes[i]))));
    let (k, _) = K.as_chunks::<2>();
    for (step, k) in k.iter().enumerate() {
        let i = step % 8;
        if step >= 8 {
            s[i] = vsha512su1q_u64(
                vsha512su0q_u64(s[i], s[(i + 1) % 8]),
                s[(i + 7) % 8],
                vextq_u64::<1>(s[(i + 4) % 8], s[(i + 5) % 8]),
            );
        }
        let x = 3 - step % 4;
        let (y, z, w) = ((x + 3) % 4, (x + 2) % 4, (x + 1) % 4);
        let wk = vaddq_u64(s[i], load_u64x2(k));
        let sum = vaddq_u64(vextq_u64::<1>(wk, wk), v[x]);
        let t = vsha512hq_u64(sum, vextq_u64::<1>(v[y], v[x]), vextq_u64::<1>(v[z], v[y]));
        v[x] = vsha512h2q_u64(t, v[z], v[w]);
        v[z] = vaddq_u64(v[z], t);
    }
    for (pair, (now, before)) in pairs.iter_mut().zip(v.into_iter().zip(start)) {
        store_u64x2(pair, vaddq_u64(now, before));
    }
}

/// In-memory SHA-512 or SHA-384 state, zeroized on drop.
#[derive(Clone)]
pub struct Sha512State {
    h: [u64; 8],
    buf: [u8; 128],
    buffered: usize,
    total: u128,
}

impl Drop for Sha512State {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.h.zeroize();
    }
}

/// Maximum message length in bytes for SHA-512 (128-bit bit-length field).
const MAX_BYTES: u128 = u128::MAX / 8;

impl Sha512State {
    fn new(iv: [u64; 8]) -> Self {
        Self {
            h: iv,
            buf: [0; 128],
            buffered: 0,
            total: 0,
        }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        self.total += data.len() as u128;
        if self.buffered > 0 {
            let take = (128 - self.buffered).min(data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 128 {
                return;
            }
            // SAFETY: module-private; only reachable through `Armv8Sha512`
            // methods after `Armv8Sha512::detect` confirmed the `sha3` feature.
            unsafe { compress(&mut self.h, &self.buf) };
            self.buffered = 0;
        }
        let (blocks, rest) = data.as_chunks::<128>();
        for block in blocks {
            // SAFETY: as above.
            unsafe { compress(&mut self.h, block) };
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    fn digest(&mut self, out: &mut [u8]) {
        let bits = self.total * 8;
        let pad = if self.buffered < 112 {
            112 - self.buffered
        } else {
            240 - self.buffered
        };
        let mut tail = [0u8; 144];
        tail[0] = 0x80;
        tail[pad..pad + 16].copy_from_slice(&bits.to_be_bytes());
        self.absorb(&tail[..pad + 16]);
        for (chunk, word) in out.chunks_mut(8).zip(self.h) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
    }
}

impl ErrorType for Armv8Sha512 {
    type Error = ErrorKind;
}

macro_rules! sha512_family {
    ($alg:ty, $iv:expr, $len:literal) => {
        impl HashParams<$alg> for Armv8Sha512 {
            type State = Sha512State;
        }

        impl Hash<$alg> for Armv8Sha512 {
            fn init(&mut self) -> Result<State<$alg, Sha512State>, ErrorKind> {
                Ok(State::new(Sha512State::new($iv)))
            }

            fn update(
                &mut self,
                state: &mut State<$alg, Sha512State>,
                data: &[u8],
            ) -> Result<(), ErrorKind> {
                let state = state.as_inner_mut();
                if data.len() as u128 > MAX_BYTES - state.total {
                    return Err(ErrorKind::Length);
                }
                state.absorb(data);
                Ok(())
            }

            fn finalize(
                &mut self,
                state: State<$alg, Sha512State>,
                out: &mut [u8; $len],
            ) -> Result<(), ErrorKind> {
                state.into_inner().digest(out);
                Ok(())
            }
        }

        impl HashSnapshot<$alg> for Armv8Sha512 {
            fn snapshot(
                &mut self,
                state: &State<$alg, Sha512State>,
                out: &mut [u8; $len],
            ) -> Result<(), ErrorKind> {
                state.as_inner().clone().digest(out);
                Ok(())
            }
        }
    };
}

sha512_family!(Sha512, IV_512, 64);
sha512_family!(Sha384, IV_384, 48);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_past_the_length_field_is_refused() {
        let Some(mut cpu) = Armv8Sha512::detect() else {
            return;
        };
        let mut state = Hash::<Sha512>::init(&mut cpu).unwrap();
        state.as_inner_mut().total = MAX_BYTES - 1;
        assert_eq!(cpu.update(&mut state, &[0; 2]), Err(ErrorKind::Length));
        assert_eq!(cpu.update(&mut state, &[0; 1]), Ok(()));
        assert_eq!(cpu.update(&mut state, &[0; 1]), Err(ErrorKind::Length));
        let mut snap = [0u8; 64];
        let mut out = [0u8; 64];
        cpu.snapshot(&state, &mut snap).unwrap();
        cpu.finalize(state, &mut out).unwrap();
        assert_eq!(snap, out);
    }
}
