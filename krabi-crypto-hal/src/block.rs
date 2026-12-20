//! Block-cipher traits for hardware whose accelerator is a bare block core.
//!
//! A software mode (such as GCM, CCM, or CTR) built over these traits can
//! reuse any bare block-cipher driver. Only forward encryption is defined
//! because those modes do not use block decryption.

use crate::alg::BlockAlg;
use crate::error::ErrorType;
use crate::material::Key;

/// The key type a machine uses for block cipher `B`.
///
/// Separate from [`BlockCipherEnc`] so sibling traits over the same machine
/// can share `Key`.
pub trait BlockParams<B: BlockAlg> {
    /// Driver-specific key representation (raw octets, expanded schedule,
    /// wrapped blob, or private slot newtype).
    type Key;
}

/// A machine that encrypts blocks of cipher `B`.
pub trait BlockCipherEnc<B: BlockAlg>: BlockParams<B> + ErrorType {
    /// Encrypt each block in place.
    ///
    /// Required in slice form so drivers can amortize DMA setup or interleave
    /// multiple blocks in a pipeline. An empty `blocks` slice is a no-op
    /// returning `Ok(())`. On `Err`, the contents of `blocks` are unspecified.
    fn encrypt_blocks(
        &mut self,
        key: &Key<B, Self::Key>,
        blocks: &mut [B::Block],
    ) -> Result<(), Self::Error>;

    /// Encrypt one block in place.
    fn encrypt_block(
        &mut self,
        key: &Key<B, Self::Key>,
        block: &mut B::Block,
    ) -> Result<(), Self::Error> {
        self.encrypt_blocks(key, core::slice::from_mut(block))
    }

    /// Release a key.
    ///
    /// The default drops in-memory keys. Drivers whose keys occupy hardware
    /// slots override this method to free them, since `Drop` has neither a
    /// reference to the machine nor a way to return an error.
    fn destroy_block_key(&mut self, key: Key<B, Self::Key>) -> Result<(), Self::Error> {
        drop(key);
        Ok(())
    }
}

/// A machine that accepts plaintext key octets for block cipher `B`.
///
/// This method (like [`BlockCipherEnc::destroy_block_key`]) includes `block`
/// in its name to avoid call ambiguity if a machine also implements
/// higher-level keyed traits.
pub trait BlockImportKey<B: BlockAlg>: BlockCipherEnc<B> {
    /// Import plaintext key octets and return a tagged key handle.
    fn import_block_key(&mut self, raw: &B::KeyBytes) -> Result<Key<B, Self::Key>, Self::Error>;
}

impl<B: BlockAlg, T: BlockParams<B> + ?Sized> BlockParams<B> for &mut T {
    type Key = T::Key;
}

impl<B: BlockAlg, T: BlockCipherEnc<B> + ?Sized> BlockCipherEnc<B> for &mut T {
    fn encrypt_blocks(
        &mut self,
        key: &Key<B, T::Key>,
        blocks: &mut [B::Block],
    ) -> Result<(), T::Error> {
        (**self).encrypt_blocks(key, blocks)
    }

    fn encrypt_block(
        &mut self,
        key: &Key<B, T::Key>,
        block: &mut B::Block,
    ) -> Result<(), T::Error> {
        (**self).encrypt_block(key, block)
    }

    fn destroy_block_key(&mut self, key: Key<B, T::Key>) -> Result<(), T::Error> {
        (**self).destroy_block_key(key)
    }
}

impl<B: BlockAlg, T: BlockImportKey<B> + ?Sized> BlockImportKey<B> for &mut T {
    fn import_block_key(&mut self, raw: &B::KeyBytes) -> Result<Key<B, T::Key>, T::Error> {
        (**self).import_block_key(raw)
    }
}
