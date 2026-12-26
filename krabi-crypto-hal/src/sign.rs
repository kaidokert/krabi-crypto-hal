//! Digital signature generation and verification.
//!
//! Key creation and provisioning vary by hardware (generated on-chip, factory
//! provisioned, or imported) and are outside these traits; signing drivers
//! expose them as inherent methods where applicable.

use crate::alg::SigAlg;
use crate::error::{ErrorType, VerifyError};
use crate::material::SigningKey;

/// The signing-key type a machine uses for scheme `S`.
///
/// Separate from [`Sign`] so future or external traits over the same machine
/// can share `SigningKey` (matching [`BlockParams`](crate::BlockParams) and
/// [`HashParams`](crate::HashParams)).
pub trait SignParams<S: SigAlg> {
    /// Driver-specific signing key representation (opaque private key handle,
    /// wrapped blob, or private slot newtype).
    type SigningKey;
}

/// A machine that signs with scheme `S`.
pub trait Sign<S: SigAlg>: SignParams<S> + ErrorType {
    /// Write the public key matching `key` to `out`. On `Err`, `out` is
    /// unspecified.
    fn public_key(
        &mut self,
        key: &SigningKey<S, Self::SigningKey>,
        out: &mut S::PublicKey,
    ) -> Result<(), Self::Error>;

    /// Sign `input` and write the signature to `signature`.
    ///
    /// Callers must pass fresh `entropy` on every call. `entropy` is a hedge,
    /// not a raw nonce: a software signer must derive per-signature
    /// randomness (such as an ECDSA nonce via hedged RFC 6979) from the key,
    /// `input`, and `entropy` together, so repeating `entropy` across
    /// distinct inputs does not reuse a nonce. Drivers with an internal RNG
    /// or deterministic scheme may ignore `entropy`.
    ///
    /// On `Err`, `signature` is unspecified unless the scheme marker requires
    /// zeroing it.
    fn sign(
        &mut self,
        key: &SigningKey<S, Self::SigningKey>,
        input: &S::Input,
        entropy: &S::Entropy,
        signature: &mut S::Signature,
    ) -> Result<(), Self::Error>;

    /// Release a signing key.
    ///
    /// The default drops `key` without contacting the machine. Drivers whose
    /// keys occupy hardware slots override this method to free them, since
    /// `Drop` has neither a reference to the machine nor a way to return an
    /// error.
    fn destroy_signing_key(
        &mut self,
        key: SigningKey<S, Self::SigningKey>,
    ) -> Result<(), Self::Error> {
        drop(key);
        Ok(())
    }
}

/// A machine that verifies signatures of scheme `S`.
///
/// When a machine implements multiple signature schemes, `verify` has no
/// tagged key argument to infer `S`, so direct calls qualify the scheme
/// (`Verify::<EcdsaP256>::verify(&mut m, ..)`).
pub trait Verify<S: SigAlg>: ErrorType {
    /// Verify `signature` over `input` under `public_key`.
    ///
    /// Returns `Ok(())` when the signature is valid, [`VerifyError::Invalid`]
    /// when the signature is rejected or `public_key` or `signature` fails
    /// scheme validation (including public-key validation and signature
    /// component range checks), and [`VerifyError::Machine`] on a machine
    /// failure. Implementations must perform all checks required by the scheme
    /// marker even when the underlying accelerator omits them, and must not
    /// report a machine failure as [`VerifyError::Invalid`].
    fn verify(
        &mut self,
        input: &S::Input,
        public_key: &S::PublicKey,
        signature: &S::Signature,
    ) -> Result<(), VerifyError<Self::Error>>;
}

impl<S: SigAlg, T: SignParams<S> + ?Sized> SignParams<S> for &mut T {
    type SigningKey = T::SigningKey;
}

impl<S: SigAlg, T: Sign<S> + ?Sized> Sign<S> for &mut T {
    fn public_key(
        &mut self,
        key: &SigningKey<S, T::SigningKey>,
        out: &mut S::PublicKey,
    ) -> Result<(), T::Error> {
        (**self).public_key(key, out)
    }

    fn sign(
        &mut self,
        key: &SigningKey<S, T::SigningKey>,
        input: &S::Input,
        entropy: &S::Entropy,
        signature: &mut S::Signature,
    ) -> Result<(), T::Error> {
        (**self).sign(key, input, entropy, signature)
    }

    fn destroy_signing_key(&mut self, key: SigningKey<S, T::SigningKey>) -> Result<(), T::Error> {
        (**self).destroy_signing_key(key)
    }
}

impl<S: SigAlg, T: Verify<S> + ?Sized> Verify<S> for &mut T {
    fn verify(
        &mut self,
        input: &S::Input,
        public_key: &S::PublicKey,
        signature: &S::Signature,
    ) -> Result<(), VerifyError<T::Error>> {
        (**self).verify(input, public_key, signature)
    }
}
