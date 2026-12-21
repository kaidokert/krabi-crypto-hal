//! RSASSA-PSS with SHA-256 signing.

use crate::{OpenSsl, OpenSslError};
use krabi_crypto_hal::alg::{RsaPss2048Sha256, RsaPss3072Sha256, RsaPss4096Sha256};
use krabi_crypto_hal::{ErrorKind, Sign, SignParams, SigningKey};
use openssl::bn::{BigNum, BigNumContext};
use openssl::md::Md;
use openssl::pkey::{PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::RsaPssSaltlen;
use zeroize::Zeroize;

fn secret_bn(octets: &[u8]) -> Result<BigNum, OpenSslError> {
    let mut n = BigNum::new_secure()?;
    n.copy_from_slice(octets)?;
    n.set_const_time();
    Ok(n)
}

fn import(raw: &[u8], len: usize) -> Result<PKey<Private>, OpenSslError> {
    let invalid = || OpenSslError::with_kind(ErrorKind::InvalidInput);
    let (n, rest) = raw.split_at(len);
    let (e, rest) = rest.split_at(8);
    let half = len / 2;
    let part = |i: usize| secret_bn(&rest[i * half..(i + 1) * half]);
    // Require exact modulus bit width for the selected scheme marker.
    if n[0] & 0x80 == 0 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let n = BigNum::from_slice(n)?;
    let e = BigNum::from_slice(e)?;
    // `e = 1` passes `RSA_check_key` with `d = 1`, and even `e` has no modular
    // inverse mod phi(n).
    if e.num_bits() < 2 || !e.is_odd() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let (p, q) = (part(0)?, part(1)?);
    // Reject `p < 2` or `q < 2` before subtracting 1 so `phi` is never zero
    // or negative.
    if p.num_bits() < 2 || q.num_bits() < 2 {
        return Err(ErrorKind::InvalidInput.into());
    }
    let one = BigNum::from_u32(1)?;
    let mut p1 = BigNum::new_secure()?;
    p1.set_const_time();
    p1.checked_sub(&p, &one)?;
    let mut q1 = BigNum::new_secure()?;
    q1.set_const_time();
    q1.checked_sub(&q, &one)?;
    let mut ctx = BigNumContext::new_secure()?;
    let mut phi = BigNum::new_secure()?;
    phi.set_const_time();
    phi.checked_mul(&p1, &q1, &mut ctx)?;
    let mut d = BigNum::new_secure()?;
    d.set_const_time();
    d.mod_inverse(&e, &phi, &mut ctx).map_err(invalid())?;
    let rsa = Rsa::from_private_components(n, e, d, p, q, part(2)?, part(3)?, part(4)?)
        .map_err(invalid())?;
    if !rsa.check_key().map_err(invalid())? {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(PKey::from_rsa(rsa)?)
}

fn pss_context(key: &PKey<Private>, sign: bool) -> Result<PkeyCtx<Private>, OpenSslError> {
    let mut ctx = PkeyCtx::new(key)?;
    if sign {
        ctx.sign_init()?;
    } else {
        ctx.verify_init()?;
    }
    ctx.set_rsa_padding(Padding::PKCS1_PSS)?;
    ctx.set_signature_md(Md::sha256())?;
    ctx.set_rsa_mgf1_md(Md::sha256())?;
    ctx.set_rsa_pss_saltlen(RsaPssSaltlen::custom(32))?;
    Ok(ctx)
}

fn sign(key: &PKey<Private>, digest: &[u8], signature: &mut [u8]) -> Result<(), OpenSslError> {
    if pss_context(key, true)?.sign(digest, Some(signature))? != signature.len() {
        return Err(ErrorKind::Backend.into());
    }
    // Verify before releasing the signature because a faulted CRT computation
    // reveals a factor of the modulus.
    if !pss_context(key, false)?.verify(digest, signature)? {
        return Err(ErrorKind::Backend.into());
    }
    Ok(())
}

fn public_key(key: &PKey<Private>, out: &mut [u8]) -> Result<(), OpenSslError> {
    let rsa = key.rsa()?;
    let (n, e) = out.split_at_mut(out.len() - 8);
    n.copy_from_slice(&rsa.n().to_vec_padded(n.len() as i32)?);
    e.copy_from_slice(&rsa.e().to_vec_padded(8)?);
    Ok(())
}

macro_rules! rsa_pss {
    ($alg:ty, $import:ident, $len:literal, $public:literal, $secret:literal) => {
        impl SignParams<$alg> for OpenSsl {
            /// OpenSSL RSA private key, cleared by OpenSSL when freed.
            type SigningKey = PKey<Private>;
        }

        impl OpenSsl {
            #[doc = concat!("Import an `", stringify!($alg), "` signing key laid out as")]
            /// big-endian `n || e || p || q || dp || dq || qinv`, where `n` is
            /// the modulus width, `e` is 8 octets, and each of `p`, `q`, `dp`,
            /// `dq`, and `qinv` is half the modulus width.
            ///
            /// Returns [`ErrorKind::InvalidInput`] if the modulus lacks its
            /// top bit, `e` is even or less than 3, or OpenSSL key validation
            /// fails.
            pub fn $import(
                &mut self,
                raw: &[u8; $secret],
            ) -> Result<SigningKey<$alg, PKey<Private>>, OpenSslError> {
                import(raw, $len).map(SigningKey::new)
            }
        }

        impl Sign<$alg> for OpenSsl {
            fn public_key(
                &mut self,
                key: &SigningKey<$alg, PKey<Private>>,
                out: &mut [u8; $public],
            ) -> Result<(), OpenSslError> {
                public_key(key.as_inner(), out)
            }

            fn sign(
                &mut self,
                key: &SigningKey<$alg, PKey<Private>>,
                input: &[u8; 32],
                _entropy: &[u8; 32],
                signature: &mut [u8; $len],
            ) -> Result<(), OpenSslError> {
                let result = sign(key.as_inner(), input, signature);
                if result.is_err() {
                    signature.zeroize();
                }
                result
            }
        }
    };
}

rsa_pss!(RsaPss2048Sha256, import_rsa_pss_2048_key, 256, 264, 904);
rsa_pss!(RsaPss3072Sha256, import_rsa_pss_3072_key, 384, 392, 1352);
rsa_pss!(RsaPss4096Sha256, import_rsa_pss_4096_key, 512, 520, 1800);
