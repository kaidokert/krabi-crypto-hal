//! Algorithm markers.
//!
//! Each capability trait is parameterized by an algorithm marker so one
//! machine can implement several algorithms (for example, SHA-256 and
//! SHA-512) and key, block, and digest buffers are `[u8; N]` arrays checked
//! at compile time. The provided markers are uninhabited enums, and
//! [`BlockAlg`] and [`HashAlg`] are open traits so other crates can define
//! additional algorithms.

mod sealed {
    pub trait Sealed {}
    impl<const N: usize> Sealed for [u8; N] {}
}

/// A fixed-size octet array used for key, block, and digest buffers.
///
/// Implemented only for `[u8; N]`; sealed so `LEN` matches the slice length
/// and methods can be added without breaking callers.
pub trait ByteArray: AsRef<[u8]> + AsMut<[u8]> + Sized + sealed::Sealed {
    /// Length in octets.
    const LEN: usize;
    /// An all-zero value (`Default` is not implemented for `[u8; N]` when
    /// `N > 32`).
    fn zeroed() -> Self;
}

impl<const N: usize> ByteArray for [u8; N] {
    const LEN: usize = N;
    fn zeroed() -> Self {
        [0; N]
    }
}

/// A block cipher.
pub trait BlockAlg {
    /// Raw key octet array.
    type KeyBytes: ByteArray;
    /// Single block octet array.
    type Block: ByteArray;
}

/// A hash function.
pub trait HashAlg {
    /// Input block size in octets, used by HMAC constructions.
    const BLOCK_LEN: usize;
    /// Digest output octet array.
    type Digest: ByteArray;
}

macro_rules! marker {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub enum $name {}
    };
}

marker!(
    /// AES with a 128-bit key.
    Aes128
);
impl BlockAlg for Aes128 {
    type KeyBytes = [u8; 16];
    type Block = [u8; 16];
}

marker!(
    /// SHA-256.
    Sha256
);
impl HashAlg for Sha256 {
    const BLOCK_LEN: usize = 64;
    type Digest = [u8; 32];
}

marker!(
    /// SHA-384.
    Sha384
);
impl HashAlg for Sha384 {
    const BLOCK_LEN: usize = 128;
    type Digest = [u8; 48];
}

marker!(
    /// SHA-512.
    Sha512
);
impl HashAlg for Sha512 {
    const BLOCK_LEN: usize = 128;
    type Digest = [u8; 64];
}

marker!(
    /// SHA3-256 (FIPS 202). The block length is the sponge rate.
    Sha3_256
);
impl HashAlg for Sha3_256 {
    const BLOCK_LEN: usize = 136;
    type Digest = [u8; 32];
}

marker!(
    /// SHA3-384 (FIPS 202). The block length is the sponge rate.
    Sha3_384
);
impl HashAlg for Sha3_384 {
    const BLOCK_LEN: usize = 104;
    type Digest = [u8; 48];
}

marker!(
    /// SHA3-512 (FIPS 202). The block length is the sponge rate.
    Sha3_512
);
impl HashAlg for Sha3_512 {
    const BLOCK_LEN: usize = 72;
    type Digest = [u8; 64];
}
