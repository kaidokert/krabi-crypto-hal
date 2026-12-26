//! X25519, NIST P-256, and P-384 key exchange; ECDSA and Ed25519 signatures.

use crate::{OpenSsl, OpenSslError, copy_exact};
use krabi_crypto_hal::alg::{EcdsaP256, EcdsaP384, Ed25519, P256, P384, X25519};
use krabi_crypto_hal::{
    ErrorKind, KeyExchange, KxParams, Secret, Sign, SignParams, SigningKey, Verify, VerifyError,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcKeyRef, EcPoint, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::{Signer, Verifier};
use zeroize::Zeroize;

impl KxParams<X25519> for OpenSsl {
    /// OpenSSL X25519 private key, cleared by OpenSSL when freed.
    type Secret = PKey<Private>;
}

impl KeyExchange<X25519> for OpenSsl {
    /// Uses `entropy` directly as the X25519 private key.
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 32],
    ) -> Result<Secret<X25519, PKey<Private>>, OpenSslError> {
        // OpenSSL applies RFC 7748 §5 clamping to raw X25519 private keys.
        let key = PKey::private_key_from_raw_bytes(entropy, Id::X25519)?;
        copy_exact(&key.raw_public_key()?, public)?;
        Ok(Secret::new(key))
    }

    fn agree(
        &mut self,
        secret: Secret<X25519, PKey<Private>>,
        peer: &[u8; 32],
        shared: &mut [u8; 32],
    ) -> Result<(), OpenSslError> {
        let key = secret.into_inner();
        let result = (|| {
            let peer = PKey::public_key_from_raw_bytes(peer, Id::X25519)?;
            let mut deriver = Deriver::new(&key)?;
            deriver.set_peer(&peer)?;
            // OpenSSL 3 reports an all-zero X25519 output via
            // `PROV_R_FAILED_DURING_DERIVATION`.
            let derived = match deriver.derive(shared) {
                Ok(n) => n,
                Err(stack)
                    if stack.errors().iter().any(|e| {
                        e.library() == Some("Provider routines")
                            && e.reason() == Some("failed during derivation")
                    }) =>
                {
                    return Err(OpenSslError::Library {
                        kind: ErrorKind::InvalidInput,
                        stack,
                    });
                }
                Err(stack) => return Err(stack.into()),
            };
            if derived != 32 {
                return Err(ErrorKind::Backend.into());
            }
            if shared
                .iter()
                .fold(0u8, |acc, &b| core::hint::black_box(acc | b))
                == 0
            {
                return Err(ErrorKind::InvalidInput.into());
            }
            Ok(())
        })();
        if result.is_err() {
            shared.zeroize();
        }
        result
    }
}

struct Curve {
    group: EcGroup,
    len: usize,
}

impl Curve {
    fn p256() -> Result<Self, OpenSslError> {
        Ok(Self {
            group: EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?,
            len: 32,
        })
    }

    fn p384() -> Result<Self, OpenSslError> {
        Ok(Self {
            group: EcGroup::from_curve_name(Nid::SECP384R1)?,
            len: 48,
        })
    }

    fn order(&self) -> Result<BigNum, OpenSslError> {
        let mut order = BigNum::new()?;
        let mut ctx = BigNumContext::new()?;
        self.group.order(&mut order, &mut ctx)?;
        Ok(order)
    }

    fn private_key(&self, scalar: &[u8]) -> Result<EcKey<Private>, OpenSslError> {
        let mut d = BigNum::new_secure()?;
        d.copy_from_slice(scalar)?;
        d.set_const_time();
        if d.num_bits() == 0 || d >= self.order()? {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut ctx = BigNumContext::new_secure()?;
        let mut point = EcPoint::new(&self.group)?;
        point.mul_generator2(&self.group, &d, &mut ctx)?;
        Ok(EcKey::from_private_components(&self.group, &d, &point)?)
    }

    // Check the curve equation first so invalid points return `Ok(None)`
    // instead of a backend `ErrorStack` from `EcPoint::from_bytes` (`Verify`
    // maps `None` to `VerifyError::Invalid`, and `KeyExchange::agree` to
    // `InvalidInput`).
    fn public_key(&self, xy: &[u8]) -> Result<Option<EcKey<openssl::pkey::Public>>, OpenSslError> {
        let (x, y) = xy.split_at(self.len);
        if !self.on_curve(x, y)? {
            return Ok(None);
        }
        let mut sec1 = Vec::with_capacity(1 + xy.len());
        sec1.push(0x04);
        sec1.extend_from_slice(xy);
        let mut ctx = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&self.group, &sec1, &mut ctx)?;
        Ok(Some(EcKey::from_public_key(&self.group, &point)?))
    }

    // Both P-256 and P-384 have prime order and affine coordinates cannot
    // encode the point at infinity, so checking reduced coordinates on the
    // Weierstrass curve is complete public-key validation.
    fn on_curve(&self, x: &[u8], y: &[u8]) -> Result<bool, OpenSslError> {
        let mut ctx = BigNumContext::new()?;
        let (mut p, mut a, mut b) = (BigNum::new()?, BigNum::new()?, BigNum::new()?);
        self.group
            .components_gfp(&mut p, &mut a, &mut b, &mut ctx)?;
        let x = BigNum::from_slice(x)?;
        let y = BigNum::from_slice(y)?;
        if x >= p || y >= p {
            return Ok(false);
        }
        let mut lhs = BigNum::new()?;
        lhs.mod_sqr(&y, &p, &mut ctx)?;
        let mut x2 = BigNum::new()?;
        x2.mod_sqr(&x, &p, &mut ctx)?;
        let mut x2a = BigNum::new()?;
        x2a.mod_add(&x2, &a, &p, &mut ctx)?;
        let mut rhs = BigNum::new()?;
        rhs.mod_mul(&x2a, &x, &p, &mut ctx)?;
        let mut sum = BigNum::new()?;
        sum.mod_add(&rhs, &b, &p, &mut ctx)?;
        Ok(lhs == sum)
    }

    fn write_public<T: openssl::pkey::HasPublic>(
        &self,
        key: &EcKeyRef<T>,
        out: &mut [u8],
    ) -> Result<(), OpenSslError> {
        let mut ctx = BigNumContext::new()?;
        let sec1 =
            key.public_key()
                .to_bytes(&self.group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
        let xy = sec1.strip_prefix(&[0x04]).ok_or(ErrorKind::Backend)?;
        copy_exact(xy, out)
    }

    fn generate(&self, entropy: &[u8], public: &mut [u8]) -> Result<PKey<Private>, OpenSslError> {
        let key = self.private_key(entropy)?;
        self.write_public(&key, public)?;
        Ok(PKey::from_ec_key(key)?)
    }

    fn agree(
        &self,
        secret: PKey<Private>,
        peer: &[u8],
        shared: &mut [u8],
    ) -> Result<(), OpenSslError> {
        let result = (|| {
            let peer = self
                .public_key(peer)?
                .ok_or(OpenSslError::Other(ErrorKind::InvalidInput))?;
            let peer = PKey::from_ec_key(peer)?;
            let mut deriver = Deriver::new(&secret)?;
            deriver.set_peer(&peer)?;
            if deriver.derive(shared)? != self.len {
                return Err(ErrorKind::Backend.into());
            }
            Ok(())
        })();
        if result.is_err() {
            shared.zeroize();
        }
        result
    }

    fn sign(
        &self,
        key: &EcKeyRef<Private>,
        digest: &[u8],
        signature: &mut [u8],
    ) -> Result<(), OpenSslError> {
        let result = (|| {
            let sig = EcdsaSig::sign(digest, key)?;
            let (r, s) = signature.split_at_mut(self.len);
            r.copy_from_slice(&sig.r().to_vec_padded(self.len as i32)?);
            s.copy_from_slice(&sig.s().to_vec_padded(self.len as i32)?);
            Ok(())
        })();
        if result.is_err() {
            signature.zeroize();
        }
        result
    }

    fn verify(&self, digest: &[u8], public: &[u8], signature: &[u8]) -> Result<bool, OpenSslError> {
        let Some(key) = self.public_key(public)? else {
            return Ok(false);
        };
        let order = self.order()?;
        let (r, s) = signature.split_at(self.len);
        let r = BigNum::from_slice(r)?;
        let s = BigNum::from_slice(s)?;
        let in_range = |v: &BigNum| v.num_bits() != 0 && *v < order;
        if !in_range(&r) || !in_range(&s) {
            return Ok(false);
        }
        let sig = EcdsaSig::from_private_components(r, s)?;
        match sig.verify(digest, &key) {
            Ok(valid) => Ok(valid),
            // OpenSSL 3 reports `u1*G + u2*Q = O` via `EC_R_POINT_AT_INFINITY`
            // instead of returning 0; per FIPS 186-5 that is an invalid signature.
            Err(stack)
                if stack.errors().iter().any(|e| {
                    e.library() == Some("elliptic curve routines")
                        && e.reason() == Some("point at infinity")
                }) =>
            {
                Ok(false)
            }
            Err(stack) => Err(stack.into()),
        }
    }
}

macro_rules! nist {
    ($group:ty, $sig:ty, $curve:ident, $import:ident, $len:literal, $point:literal) => {
        impl KxParams<$group> for OpenSsl {
            /// OpenSSL EC private key, cleared by OpenSSL when freed.
            type Secret = PKey<Private>;
        }

        impl KeyExchange<$group> for OpenSsl {
            /// Uses `entropy` directly as the big-endian private scalar.
            fn generate(
                &mut self,
                entropy: &[u8; $len],
                public: &mut [u8; $point],
            ) -> Result<Secret<$group, PKey<Private>>, OpenSslError> {
                Curve::$curve()?.generate(entropy, public).map(Secret::new)
            }

            fn agree(
                &mut self,
                secret: Secret<$group, PKey<Private>>,
                peer: &[u8; $point],
                shared: &mut [u8; $len],
            ) -> Result<(), OpenSslError> {
                match Curve::$curve() {
                    Ok(curve) => curve.agree(secret.into_inner(), peer, shared),
                    Err(e) => {
                        shared.zeroize();
                        Err(e)
                    }
                }
            }
        }

        impl SignParams<$sig> for OpenSsl {
            /// OpenSSL EC private key, cleared by OpenSSL when freed.
            type SigningKey = EcKey<Private>;
        }

        impl OpenSsl {
            #[doc = concat!("Import an `", stringify!($sig), "` signing key from its big-endian private scalar.")]
            ///
            /// Returns [`ErrorKind::InvalidInput`] if `raw` is zero or not
            /// strictly below the curve order.
            pub fn $import(
                &mut self,
                raw: &[u8; $len],
            ) -> Result<SigningKey<$sig, EcKey<Private>>, OpenSslError> {
                Curve::$curve()?.private_key(raw).map(SigningKey::new)
            }
        }

        impl Sign<$sig> for OpenSsl {
            fn public_key(
                &mut self,
                key: &SigningKey<$sig, EcKey<Private>>,
                out: &mut [u8; $point],
            ) -> Result<(), OpenSslError> {
                Curve::$curve()?.write_public(key.as_inner(), out)
            }

            fn sign(
                &mut self,
                key: &SigningKey<$sig, EcKey<Private>>,
                input: &[u8; $len],
                _entropy: &[u8; $len],
                signature: &mut [u8; $point],
            ) -> Result<(), OpenSslError> {
                match Curve::$curve() {
                    Ok(curve) => curve.sign(key.as_inner(), input, signature),
                    Err(e) => {
                        signature.zeroize();
                        Err(e)
                    }
                }
            }
        }

        impl Verify<$sig> for OpenSsl {
            fn verify(
                &mut self,
                input: &[u8; $len],
                public_key: &[u8; $point],
                signature: &[u8; $point],
            ) -> Result<(), VerifyError<OpenSslError>> {
                if Curve::$curve()?.verify(input, public_key, signature)? {
                    Ok(())
                } else {
                    Err(VerifyError::Invalid)
                }
            }
        }
    };
}

nist!(P256, EcdsaP256, p256, import_ecdsa_p256_key, 32, 64);
nist!(P384, EcdsaP384, p384, import_ecdsa_p384_key, 48, 96);

impl SignParams<Ed25519> for OpenSsl {
    /// OpenSSL Ed25519 private key, cleared by OpenSSL when freed.
    type SigningKey = PKey<Private>;
}

impl OpenSsl {
    /// Import an Ed25519 signing key from its 32-octet seed.
    pub fn import_ed25519_key(
        &mut self,
        raw: &[u8; 32],
    ) -> Result<SigningKey<Ed25519, PKey<Private>>, OpenSslError> {
        Ok(SigningKey::new(PKey::private_key_from_raw_bytes(
            raw,
            Id::ED25519,
        )?))
    }
}

impl Sign<Ed25519> for OpenSsl {
    fn public_key(
        &mut self,
        key: &SigningKey<Ed25519, PKey<Private>>,
        out: &mut [u8; 32],
    ) -> Result<(), OpenSslError> {
        copy_exact(&key.as_inner().raw_public_key()?, out)
    }

    fn sign(
        &mut self,
        key: &SigningKey<Ed25519, PKey<Private>>,
        input: &[u8],
        _entropy: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<(), OpenSslError> {
        let result = (|| {
            let mut signer = Signer::new_without_digest(key.as_inner())?;
            if signer.sign_oneshot(signature, input)? != 64 {
                return Err(ErrorKind::Backend.into());
            }
            Ok(())
        })();
        if result.is_err() {
            signature.zeroize();
        }
        result
    }
}

impl Verify<Ed25519> for OpenSsl {
    fn verify(
        &mut self,
        input: &[u8],
        public_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<OpenSslError>> {
        let valid = (|| -> Result<bool, OpenSslError> {
            let key = PKey::public_key_from_raw_bytes(public_key, Id::ED25519)?;
            let mut verifier = Verifier::new_without_digest(&key)?;
            Ok(verifier.verify_oneshot(signature, input)?)
        })()?;
        if valid {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}
