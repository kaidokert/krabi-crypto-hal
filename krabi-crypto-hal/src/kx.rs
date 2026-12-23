//! Ephemeral Diffie-Hellman key exchange.

use crate::alg::DhAlg;
use crate::error::ErrorType;
use crate::material::Secret;

/// The ephemeral-secret type a machine uses for group `G`.
///
/// Separate from [`KeyExchange`] so sibling traits over the same machine can
/// share `Secret`.
pub trait KxParams<G: DhAlg> {
    /// Driver-specific ephemeral secret representation (scalar, wrapped blob,
    /// or private slot newtype).
    type Secret;
}

/// A machine that performs ephemeral key exchange in group `G`.
///
/// Public keys and shared secrets use the raw fixed-width encodings defined
/// on each group marker.
///
/// When a machine implements multiple groups, `generate` has no tagged
/// argument to infer `G`, so direct calls specify the group in the result type
/// (for example, `let s: Secret<P256, _> = m.generate(..)?;`).
pub trait KeyExchange<G: DhAlg>: KxParams<G> + ErrorType {
    /// Generate an ephemeral key pair, writing the public key to `public`.
    ///
    /// `entropy` must be secret, independent, single-use output from a
    /// cryptographically secure RNG. A machine that
    /// interprets `entropy` directly as a scalar returns
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) if the
    /// value falls outside the valid scalar range, and the caller retries with
    /// fresh entropy. A machine with fixed transient slots returns
    /// [`ErrorKind::NoSlot`](crate::ErrorKind::NoSlot) when none are free. A
    /// machine with its own RNG may ignore `entropy`. On `Err`, `public` is
    /// unspecified.
    fn generate(
        &mut self,
        entropy: &G::Entropy,
        public: &mut G::Public,
    ) -> Result<Secret<G, Self::Secret>, Self::Error>;

    /// Compute the shared secret, consuming the ephemeral secret.
    ///
    /// The implementation validates `peer` and returns
    /// [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput) if `peer`
    /// is not a valid group element or the result is the identity (all zeros
    /// for X25519). Implementations must release any hardware slot associated
    /// with `secret` even when returning `Err` (if release cannot be
    /// confirmed, see [`material`](crate::material#disposal)), and `shared`
    /// is unspecified on `Err`.
    fn agree(
        &mut self,
        secret: Secret<G, Self::Secret>,
        peer: &G::Public,
        shared: &mut G::Shared,
    ) -> Result<(), Self::Error>;

    /// Release an unused ephemeral secret, for example when a handshake is
    /// abandoned.
    ///
    /// The default drops in-memory secrets. Drivers whose secrets occupy
    /// hardware slots override this method to free them, since `Drop` has
    /// neither a reference to the machine nor a way to return an error.
    fn discard_secret(&mut self, secret: Secret<G, Self::Secret>) -> Result<(), Self::Error> {
        drop(secret);
        Ok(())
    }
}

impl<G: DhAlg, T: KxParams<G> + ?Sized> KxParams<G> for &mut T {
    type Secret = T::Secret;
}

impl<G: DhAlg, T: KeyExchange<G> + ?Sized> KeyExchange<G> for &mut T {
    fn generate(
        &mut self,
        entropy: &G::Entropy,
        public: &mut G::Public,
    ) -> Result<Secret<G, T::Secret>, T::Error> {
        (**self).generate(entropy, public)
    }

    fn agree(
        &mut self,
        secret: Secret<G, T::Secret>,
        peer: &G::Public,
        shared: &mut G::Shared,
    ) -> Result<(), T::Error> {
        (**self).agree(secret, peer, shared)
    }

    fn discard_secret(&mut self, secret: Secret<G, T::Secret>) -> Result<(), T::Error> {
        (**self).discard_secret(secret)
    }
}
