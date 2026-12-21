//! Authenticated encryption with associated data (AEAD).

use crate::alg::AeadAlg;
use crate::error::{AeadError, ErrorType};
use crate::material::Key;

/// The key type a machine uses for AEAD algorithm `A`.
///
/// Separate from [`Aead`] so sibling traits over the same machine can share
/// `Key`.
pub trait AeadParams<A: AeadAlg> {
    /// Driver-specific key representation (raw octets, expanded schedule,
    /// wrapped blob, or private slot newtype).
    type Key;
}

/// A machine that performs AEAD algorithm `A`.
///
/// Authentication tags are detached from the payload buffer.
pub trait Aead<A: AeadAlg>: AeadParams<A> + ErrorType {
    /// Encrypt `buf` in place and write the authentication tag to `tag`.
    ///
    /// Callers must not reuse a nonce with the same key. On `Err`, the
    /// contents of `buf` and `tag` are unspecified, and the implementation
    /// must overwrite any partial tag it wrote.
    fn seal(
        &mut self,
        key: &Key<A, Self::Key>,
        nonce: &A::Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut A::Tag,
    ) -> Result<(), Self::Error>;

    /// Verify `tag` and decrypt `buf` in place.
    ///
    /// On `Err`, the implementation must overwrite `buf` so unauthenticated
    /// plaintext is not left with the caller.
    fn open(
        &mut self,
        key: &Key<A, Self::Key>,
        nonce: &A::Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &A::Tag,
    ) -> Result<(), AeadError>;

    /// Release a key.
    ///
    /// The default drops in-memory keys. Drivers whose keys occupy hardware
    /// slots override this method to free them, since `Drop` has neither a
    /// reference to the machine nor a way to return an error.
    fn destroy_key(&mut self, key: Key<A, Self::Key>) -> Result<(), Self::Error> {
        drop(key);
        Ok(())
    }
}

/// A machine that accepts plaintext key octets for AEAD algorithm `A`.
///
/// Machines whose keys are provisioned or generated internally do not
/// implement this trait; callers that supply raw keys require it explicitly.
pub trait AeadImportKey<A: AeadAlg>: Aead<A> {
    /// Import plaintext key octets and return a tagged key handle.
    fn import_key(&mut self, raw: &A::KeyBytes) -> Result<Key<A, Self::Key>, Self::Error>;
}

impl<A: AeadAlg, T: AeadParams<A> + ?Sized> AeadParams<A> for &mut T {
    type Key = T::Key;
}

impl<A: AeadAlg, T: Aead<A> + ?Sized> Aead<A> for &mut T {
    fn seal(
        &mut self,
        key: &Key<A, T::Key>,
        nonce: &A::Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut A::Tag,
    ) -> Result<(), T::Error> {
        (**self).seal(key, nonce, aad, buf, tag)
    }

    fn open(
        &mut self,
        key: &Key<A, T::Key>,
        nonce: &A::Nonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &A::Tag,
    ) -> Result<(), AeadError> {
        (**self).open(key, nonce, aad, buf, tag)
    }

    fn destroy_key(&mut self, key: Key<A, T::Key>) -> Result<(), T::Error> {
        (**self).destroy_key(key)
    }
}

impl<A: AeadAlg, T: AeadImportKey<A> + ?Sized> AeadImportKey<A> for &mut T {
    fn import_key(&mut self, raw: &A::KeyBytes) -> Result<Key<A, T::Key>, T::Error> {
        (**self).import_key(raw)
    }
}
