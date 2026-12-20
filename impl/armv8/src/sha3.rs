//! SHA3-256, SHA3-384, and SHA3-512 using the ARMv8.2 `FEAT_SHA3`
//! instructions (`EOR3`, `RAX1`, `XAR`, `BCAX`).

use core::arch::aarch64::*;
use krabi_crypto_hal::alg::{Sha3_256, Sha3_384, Sha3_512};
use krabi_crypto_hal::{ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, State};
use zeroize::Zeroize;

/// Capability token for ARMv8 SHA-3 (`FEAT_SHA3`).
#[derive(Clone, Copy)]
pub struct Armv8Sha3(());

impl Armv8Sha3 {
    /// Detect `FEAT_SHA3` support at runtime.
    pub fn detect() -> Option<Self> {
        std::arch::is_aarch64_feature_detected!("sha3").then_some(Self(()))
    }
}

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

// `FEAT_SHA3` instructions operate only on 128-bit vectors, so each 64-bit
// lane is broadcast into a `uint64x2_t` and read back from lane 0.
#[target_feature(enable = "sha3")]
fn keccak_f1600(state: &mut [u64; 25]) {
    let mut a: [uint64x2_t; 25] = core::array::from_fn(|i| vdupq_n_u64(state[i]));
    for rc in &RC {
        let c: [uint64x2_t; 5] = core::array::from_fn(|x| {
            veor3q_u64(veor3q_u64(a[x], a[x + 5], a[x + 10]), a[x + 15], a[x + 20])
        });
        let d: [uint64x2_t; 5] =
            core::array::from_fn(|x| vrax1q_u64(c[(x + 4) % 5], c[(x + 1) % 5]));
        let b0 = vxarq_u64::<0>(a[0], d[0]);
        let b16 = vxarq_u64::<28>(a[5], d[0]);
        let b7 = vxarq_u64::<61>(a[10], d[0]);
        let b23 = vxarq_u64::<23>(a[15], d[0]);
        let b14 = vxarq_u64::<46>(a[20], d[0]);
        let b10 = vxarq_u64::<63>(a[1], d[1]);
        let b1 = vxarq_u64::<20>(a[6], d[1]);
        let b17 = vxarq_u64::<54>(a[11], d[1]);
        let b8 = vxarq_u64::<19>(a[16], d[1]);
        let b24 = vxarq_u64::<62>(a[21], d[1]);
        let b20 = vxarq_u64::<2>(a[2], d[2]);
        let b11 = vxarq_u64::<58>(a[7], d[2]);
        let b2 = vxarq_u64::<21>(a[12], d[2]);
        let b18 = vxarq_u64::<49>(a[17], d[2]);
        let b9 = vxarq_u64::<3>(a[22], d[2]);
        let b5 = vxarq_u64::<36>(a[3], d[3]);
        let b21 = vxarq_u64::<9>(a[8], d[3]);
        let b12 = vxarq_u64::<39>(a[13], d[3]);
        let b3 = vxarq_u64::<43>(a[18], d[3]);
        let b19 = vxarq_u64::<8>(a[23], d[3]);
        let b15 = vxarq_u64::<37>(a[4], d[4]);
        let b6 = vxarq_u64::<44>(a[9], d[4]);
        let b22 = vxarq_u64::<25>(a[14], d[4]);
        let b13 = vxarq_u64::<56>(a[19], d[4]);
        let b4 = vxarq_u64::<50>(a[24], d[4]);
        a[0] = vbcaxq_u64(b0, b2, b1);
        a[1] = vbcaxq_u64(b1, b3, b2);
        a[2] = vbcaxq_u64(b2, b4, b3);
        a[3] = vbcaxq_u64(b3, b0, b4);
        a[4] = vbcaxq_u64(b4, b1, b0);
        a[5] = vbcaxq_u64(b5, b7, b6);
        a[6] = vbcaxq_u64(b6, b8, b7);
        a[7] = vbcaxq_u64(b7, b9, b8);
        a[8] = vbcaxq_u64(b8, b5, b9);
        a[9] = vbcaxq_u64(b9, b6, b5);
        a[10] = vbcaxq_u64(b10, b12, b11);
        a[11] = vbcaxq_u64(b11, b13, b12);
        a[12] = vbcaxq_u64(b12, b14, b13);
        a[13] = vbcaxq_u64(b13, b10, b14);
        a[14] = vbcaxq_u64(b14, b11, b10);
        a[15] = vbcaxq_u64(b15, b17, b16);
        a[16] = vbcaxq_u64(b16, b18, b17);
        a[17] = vbcaxq_u64(b17, b19, b18);
        a[18] = vbcaxq_u64(b18, b15, b19);
        a[19] = vbcaxq_u64(b19, b16, b15);
        a[20] = vbcaxq_u64(b20, b22, b21);
        a[21] = vbcaxq_u64(b21, b23, b22);
        a[22] = vbcaxq_u64(b22, b24, b23);
        a[23] = vbcaxq_u64(b23, b20, b24);
        a[24] = vbcaxq_u64(b24, b21, b20);
        a[0] = veorq_u64(a[0], vdupq_n_u64(*rc));
    }
    for (lane, v) in state.iter_mut().zip(a) {
        *lane = vgetq_lane_u64::<0>(v);
    }
}

/// In-memory SHA-3 state, zeroized on drop. `RATE` is the sponge rate in
/// octets.
#[derive(Clone)]
pub struct Sha3State<const RATE: usize> {
    lanes: [u64; 25],
    buf: [u8; RATE],
    buffered: usize,
}

// Free function so `absorb` can split-borrow `&mut self.lanes` and `&self.buf`
// in place without copying buffered input onto the stack.
fn permute<const RATE: usize>(lanes: &mut [u64; 25], block: &[u8; RATE]) {
    for (lane, word) in lanes.iter_mut().zip(block.as_chunks::<8>().0) {
        *lane ^= u64::from_le_bytes(*word);
    }
    // SAFETY: module-private; only reachable through `Armv8Sha3` methods after
    // `Armv8Sha3::detect` confirmed the `sha3` feature.
    unsafe { keccak_f1600(lanes) };
}

impl<const RATE: usize> Drop for Sha3State<RATE> {
    fn drop(&mut self) {
        self.lanes.zeroize();
        self.buf.zeroize();
    }
}

impl<const RATE: usize> Sha3State<RATE> {
    fn new() -> Self {
        Self {
            lanes: [0; 25],
            buf: [0; RATE],
            buffered: 0,
        }
    }

    fn permute_block(&mut self, block: &[u8; RATE]) {
        permute(&mut self.lanes, block);
    }

    fn absorb(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = (RATE - self.buffered).min(data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < RATE {
                return;
            }
            permute(&mut self.lanes, &self.buf);
            self.buffered = 0;
        }
        let (blocks, rest) = data.as_chunks::<RATE>();
        for block in blocks {
            self.permute_block(block);
        }
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    // Requires `out.len() <= RATE` (true for SHA3-256/384/512), so one
    // permutation and squeeze suffices. Applies the FIPS 202 SHA-3 domain
    // suffix (0x06) and pad10*1.
    fn digest(&mut self, out: &mut [u8]) {
        let mut block = [0u8; RATE];
        block[..self.buffered].copy_from_slice(&self.buf[..self.buffered]);
        block[self.buffered] ^= 0x06;
        block[RATE - 1] ^= 0x80;
        self.permute_block(&block);
        block.zeroize();
        for (chunk, lane) in out.chunks_mut(8).zip(self.lanes) {
            chunk.copy_from_slice(&lane.to_le_bytes()[..chunk.len()]);
        }
    }
}

impl ErrorType for Armv8Sha3 {
    type Error = ErrorKind;
}

macro_rules! sha3 {
    ($alg:ty, $rate:literal, $len:literal) => {
        impl HashParams<$alg> for Armv8Sha3 {
            type State = Sha3State<$rate>;
        }

        impl Hash<$alg> for Armv8Sha3 {
            fn init(&mut self) -> Result<State<$alg, Sha3State<$rate>>, ErrorKind> {
                Ok(State::new(Sha3State::new()))
            }

            // SHA-3 has no message-length field, so `update` cannot fail with
            // `ErrorKind::Length`.
            fn update(
                &mut self,
                state: &mut State<$alg, Sha3State<$rate>>,
                data: &[u8],
            ) -> Result<(), ErrorKind> {
                state.as_inner_mut().absorb(data);
                Ok(())
            }

            fn finalize(
                &mut self,
                state: State<$alg, Sha3State<$rate>>,
                out: &mut [u8; $len],
            ) -> Result<(), ErrorKind> {
                state.into_inner().digest(out);
                Ok(())
            }
        }

        impl HashSnapshot<$alg> for Armv8Sha3 {
            fn snapshot(
                &mut self,
                state: &State<$alg, Sha3State<$rate>>,
                out: &mut [u8; $len],
            ) -> Result<(), ErrorKind> {
                state.as_inner().clone().digest(out);
                Ok(())
            }
        }
    };
}

sha3!(Sha3_256, 136, 32);
sha3!(Sha3_384, 104, 48);
sha3!(Sha3_512, 72, 64);
