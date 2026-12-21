//! OpenSSL 3 adapter for CI and trait contract testing (not intended for
//! production use).
//!
//! [`OpenSsl`] calls libcrypto through its default library context. All
//! signing methods ignore `entropy`; for ECDSA nonces, PSS salt, and RSA
//! blinding, OpenSSL draws from its own generator. Signing keys are imported
//! through the `import_*_key` inherent methods on [`OpenSsl`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod ec;
mod rsa;

use krabi_crypto_hal::alg::{
    Aes128, Aes128Gcm, ChaCha20Poly1305, PublicExp, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384,
    Sha512,
};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, BlockCipherEnc, BlockImportKey, BlockParams, Error,
    ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, Hkdf, Key, ModExp, State,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::cipher::{Cipher, CipherRef};
use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use openssl::hash::{Hasher, MessageDigest};
use openssl::pkey::PKey;
use openssl::sign::Signer;
use std::ffi::c_int;
use std::panic::AssertUnwindSafe;
use zeroize::{Zeroize, Zeroizing};

/// Error returned by [`OpenSsl`], carrying OpenSSL's error stack when present.
#[derive(Debug, Clone)]
pub enum OpenSslError {
    /// OpenSSL reported an error, mapped to `kind`.
    Library {
        /// Coarse error category for generic callers.
        kind: ErrorKind,
        /// OpenSSL error stack.
        stack: ErrorStack,
    },
    /// Error without an associated OpenSSL error stack.
    Other(ErrorKind),
}

impl OpenSslError {
    fn with_kind(kind: ErrorKind) -> impl FnOnce(ErrorStack) -> Self {
        move |stack| Self::Library { kind, stack }
    }
}

impl From<ErrorKind> for OpenSslError {
    fn from(kind: ErrorKind) -> Self {
        Self::Other(kind)
    }
}

impl From<ErrorStack> for OpenSslError {
    fn from(stack: ErrorStack) -> Self {
        Self::Library {
            kind: ErrorKind::Backend,
            stack,
        }
    }
}

impl Error for OpenSslError {
    fn kind(&self) -> ErrorKind {
        match *self {
            Self::Library { kind, .. } | Self::Other(kind) => kind,
        }
    }
}

impl core::fmt::Display for OpenSslError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Library { kind, stack } => write!(f, "{kind}: {stack}"),
            Self::Other(kind) => write!(f, "{kind}"),
        }
    }
}

impl std::error::Error for OpenSslError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Library { stack, .. } => Some(stack),
            Self::Other(_) => None,
        }
    }
}

/// OpenSSL 3 libcrypto machine using the default library context.
#[derive(Debug)]
pub struct OpenSsl(());

impl Default for OpenSsl {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenSsl {
    /// Initialize OpenSSL's libcrypto state and return a machine handle.
    pub fn new() -> Self {
        openssl::init();
        Self(())
    }
}

impl ErrorType for OpenSsl {
    type Error = OpenSslError;
}

// OpenSSL's C API takes buffer lengths as `c_int`.
fn c_len(len: usize) -> Result<(), OpenSslError> {
    if c_int::try_from(len).is_ok() {
        Ok(())
    } else {
        Err(ErrorKind::Length.into())
    }
}

pub(crate) fn copy_exact(from: &[u8], to: &mut [u8]) -> Result<(), OpenSslError> {
    if from.len() != to.len() {
        return Err(ErrorKind::Backend.into());
    }
    to.copy_from_slice(from);
    Ok(())
}

// `openssl::hash::Hasher::clone` asserts success and panics on allocation or
// OpenSSL failure; catch panics so `snapshot` stays fallible without `unsafe`.
fn copy(state: &Hasher) -> Result<Hasher, OpenSslError> {
    std::panic::catch_unwind(AssertUnwindSafe(|| state.clone())).map_err(|_| {
        // Drain any error OpenSSL pushed before the panic.
        let _ = ErrorStack::get();
        ErrorKind::Backend.into()
    })
}

macro_rules! hash {
    ($alg:ty, $md:expr, $len:literal) => {
        impl HashParams<$alg> for OpenSsl {
            /// OpenSSL incremental digest context.
            type State = Hasher;
        }

        impl Hash<$alg> for OpenSsl {
            fn init(&mut self) -> Result<State<$alg, Hasher>, OpenSslError> {
                Ok(State::new(Hasher::new($md)?))
            }

            fn update(
                &mut self,
                state: &mut State<$alg, Hasher>,
                data: &[u8],
            ) -> Result<(), OpenSslError> {
                Ok(state.as_inner_mut().update(data)?)
            }

            fn finalize(
                &mut self,
                state: State<$alg, Hasher>,
                out: &mut [u8; $len],
            ) -> Result<(), OpenSslError> {
                copy_exact(&state.into_inner().finish()?, out)
            }
        }

        impl HashSnapshot<$alg> for OpenSsl {
            fn snapshot(
                &mut self,
                state: &State<$alg, Hasher>,
                out: &mut [u8; $len],
            ) -> Result<(), OpenSslError> {
                copy_exact(&copy(state.as_inner())?.finish()?, out)
            }
        }
    };
}

hash!(Sha256, MessageDigest::sha256(), 32);
hash!(Sha384, MessageDigest::sha384(), 48);
hash!(Sha512, MessageDigest::sha512(), 64);
hash!(Sha3_256, MessageDigest::sha3_256(), 32);
hash!(Sha3_384, MessageDigest::sha3_384(), 48);
hash!(Sha3_512, MessageDigest::sha3_512(), 64);

fn hmac(
    md: MessageDigest,
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), OpenSslError> {
    c_len(key.len())?;
    let key = PKey::hmac(key)?;
    let mut mac = Signer::new(md, &key)?;
    for part in parts {
        mac.update(part)?;
    }
    let mut full = Zeroizing::new([0u8; 64]);
    if mac.sign(&mut full[..])? != out.len() {
        return Err(ErrorKind::Backend.into());
    }
    out.copy_from_slice(&full[..out.len()]);
    Ok(())
}

// Implemented over HMAC because OpenSSL's HKDF KDF caps `info` length.
fn hkdf_extract(
    md: MessageDigest,
    salt: &[u8],
    ikm: &[u8],
    prk: &mut [u8],
) -> Result<(), OpenSslError> {
    let zeros = [0u8; 64];
    let salt = if salt.is_empty() {
        &zeros[..prk.len()]
    } else {
        salt
    };
    hmac(md, salt, &[ikm], prk)
}

fn hkdf_expand(
    md: MessageDigest,
    prk: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), OpenSslError> {
    if out.len() > 255 * prk.len() {
        return Err(ErrorKind::Length.into());
    }
    let mut block = Zeroizing::new([0u8; 64]);
    let block = &mut block[..prk.len()];
    let mut previous = 0;
    for (i, chunk) in out.chunks_mut(prk.len()).enumerate() {
        let counter = [i as u8 + 1];
        let feed: [&[u8]; 3] = [&block[..previous], info, &counter];
        let mut next = Zeroizing::new([0u8; 64]);
        if let Err(e) = hmac(md, prk, &feed, &mut next[..prk.len()]) {
            out.zeroize();
            return Err(e);
        }
        block.copy_from_slice(&next[..prk.len()]);
        previous = prk.len();
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    Ok(())
}

macro_rules! hkdf {
    ($alg:ty, $md:expr, $len:literal) => {
        impl Hkdf<$alg> for OpenSsl {
            fn extract(
                &mut self,
                salt: &[u8],
                ikm: &[u8],
                prk: &mut [u8; $len],
            ) -> Result<(), OpenSslError> {
                hkdf_extract($md, salt, ikm, prk)
            }

            fn expand(
                &mut self,
                prk: &[u8; $len],
                info: &[u8],
                out: &mut [u8],
            ) -> Result<(), OpenSslError> {
                hkdf_expand($md, prk, info, out)
            }
        }
    };
}

hkdf!(Sha256, MessageDigest::sha256(), 32);
hkdf!(Sha384, MessageDigest::sha384(), 48);

fn aead_seal(
    cipher: &CipherRef,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &mut [u8],
) -> Result<(), OpenSslError> {
    c_len(aad.len())?;
    c_len(buf.len())?;
    let mut ctx = CipherCtx::new()?;
    ctx.encrypt_init(Some(cipher), Some(key), Some(nonce))?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)?;
    }
    if !buf.is_empty() && ctx.cipher_update_inplace(buf, buf.len())? != buf.len() {
        return Err(ErrorKind::Backend.into());
    }
    if ctx.cipher_final(&mut [])? != 0 {
        return Err(ErrorKind::Backend.into());
    }
    ctx.tag(tag)?;
    Ok(())
}

fn aead_open(
    cipher: &CipherRef,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<(), OpenSslError> {
    c_len(aad.len())?;
    c_len(buf.len())?;
    let mut ctx = CipherCtx::new()?;
    ctx.decrypt_init(Some(cipher), Some(key), Some(nonce))?;
    ctx.set_tag(tag)?;
    if !aad.is_empty() {
        ctx.cipher_update(aad, None)?;
    }
    if !buf.is_empty() && ctx.cipher_update_inplace(buf, buf.len())? != buf.len() {
        return Err(ErrorKind::Backend.into());
    }
    if ctx.cipher_final(&mut [])? != 0 {
        return Err(ErrorKind::Backend.into());
    }
    Ok(())
}

macro_rules! aead {
    ($alg:ty, $cipher:expr, $key:literal) => {
        impl AeadParams<$alg> for OpenSsl {
            /// Raw key octets, zeroized on drop.
            type Key = Zeroizing<[u8; $key]>;
        }

        impl AeadImportKey<$alg> for OpenSsl {
            fn import_key(
                &mut self,
                raw: &[u8; $key],
            ) -> Result<Key<$alg, Zeroizing<[u8; $key]>>, OpenSslError> {
                Ok(Key::new(Zeroizing::new(*raw)))
            }
        }

        impl Aead<$alg> for OpenSsl {
            fn seal(
                &mut self,
                key: &Key<$alg, Zeroizing<[u8; $key]>>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &mut [u8; 16],
            ) -> Result<(), OpenSslError> {
                let result = aead_seal($cipher, &**key.as_inner(), nonce, aad, buf, tag);
                if result.is_err() {
                    tag.zeroize();
                }
                result
            }

            fn open(
                &mut self,
                key: &Key<$alg, Zeroizing<[u8; $key]>>,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &[u8; 16],
            ) -> Result<(), AeadError> {
                let result = aead_open($cipher, &**key.as_inner(), nonce, aad, buf, tag);
                if result.is_err() {
                    buf.zeroize();
                }
                result.map_err(AeadError::from)
            }
        }
    };
}

aead!(Aes128Gcm, Cipher::aes_128_gcm(), 16);
aead!(ChaCha20Poly1305, Cipher::chacha20_poly1305(), 32);

impl BlockParams<Aes128> for OpenSsl {
    /// AES-128 key octets, zeroized on drop.
    type Key = Zeroizing<[u8; 16]>;
}

impl BlockImportKey<Aes128> for OpenSsl {
    fn import_block_key(
        &mut self,
        raw: &[u8; 16],
    ) -> Result<Key<Aes128, Zeroizing<[u8; 16]>>, OpenSslError> {
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

const ECB_CHUNK: usize = 32;

impl BlockCipherEnc<Aes128> for OpenSsl {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Zeroizing<[u8; 16]>>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), OpenSslError> {
        if blocks.is_empty() {
            return Ok(());
        }
        let mut ctx = CipherCtx::new()?;
        ctx.encrypt_init(Some(Cipher::aes_128_ecb()), Some(&**key.as_inner()), None)?;
        ctx.set_padding(false);
        // `CipherCtx::cipher_update_inplace` requires one extra block of buffer
        // capacity even with padding disabled.
        let mut scratch = Zeroizing::new([0u8; (ECB_CHUNK + 1) * 16]);
        for chunk in blocks.chunks_mut(ECB_CHUNK) {
            let flat = chunk.as_flattened_mut();
            scratch[..flat.len()].copy_from_slice(flat);
            if ctx.cipher_update_inplace(&mut scratch[..], flat.len())? != flat.len() {
                return Err(ErrorKind::Backend.into());
            }
            flat.copy_from_slice(&scratch[..flat.len()]);
        }
        Ok(())
    }
}

// OpenSSL's `BN_mod_exp` accepts empty slices, leading zeros, even moduli, and
// `base >= modulus`; pre-check lengths before values to match `modular`.
fn check_modexp_operands(
    base: &[u8],
    exponent: &[u8],
    modulus: &[u8],
    out: &[u8],
) -> Result<c_int, OpenSslError> {
    let width = modulus.len();
    let fits = |operand: &[u8]| !operand.is_empty() && operand.len() <= width;
    if width == 0 || out.len() != width || !fits(base) || !fits(exponent) {
        return Err(ErrorKind::Length.into());
    }
    let width_i32 = c_int::try_from(width).map_err(|_| ErrorKind::Length)?;
    if modulus[0] == 0
        || modulus[width - 1] & 1 == 0
        || modulus == [1]
        || (base.len() == width && base >= modulus)
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(width_i32)
}

impl ModExp<PublicExp> for OpenSsl {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), OpenSslError> {
        let width = check_modexp_operands(base, exponent, modulus, out)?;
        let n = BigNum::from_slice(modulus)?;
        let b = BigNum::from_slice(base)?;
        let e = BigNum::from_slice(exponent)?;
        let mut ctx = BigNumContext::new()?;
        let mut r = BigNum::new()?;
        r.mod_exp(&b, &e, &n, &mut ctx)?;
        copy_exact(&r.to_vec_padded(width)?, out)
    }
}

#[cfg(test)]
mod tests;
