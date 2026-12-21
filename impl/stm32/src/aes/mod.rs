//! AES-128-GCM (and AES-128 block encryption where backed by an ECB core) on
//! the STM32 CRYP / AES peripheral.

#[cfg(feature = "_aes-v3")]
mod aes_v3;
#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
mod ecb_gcm;

use krabi_crypto_hal::alg::Aes128Gcm;
use krabi_crypto_hal::{Aead, AeadError, AeadImportKey, AeadParams, ErrorKind, ErrorType, Key};
#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey, BlockParams, alg::Aes128};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::chip::AesPeripheral;

/// Owns the STM32 AES / CRYP peripheral.
///
/// The board enables the peripheral clock before calling [`Stm32Aes::new`].
pub struct Stm32Aes {
    peripheral: AesPeripheral,
}

impl Stm32Aes {
    /// Take ownership of the clocked AES / CRYP peripheral.
    pub fn new(peripheral: AesPeripheral) -> Self {
        Self { peripheral }
    }

    /// Release the underlying PAC peripheral token.
    pub fn free(self) -> AesPeripheral {
        self.peripheral
    }
}

impl ErrorType for Stm32Aes {
    type Error = ErrorKind;
}

impl AeadParams<Aes128Gcm> for Stm32Aes {
    type Key = Zeroizing<[u8; 16]>;
}

impl AeadImportKey<Aes128Gcm> for Stm32Aes {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, Self::Key>, ErrorKind> {
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

impl Aead<Aes128Gcm> for Stm32Aes {
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), ErrorKind> {
        #[cfg(feature = "_aes-v3")]
        let result = aes_v3::gcm(&self.peripheral, key.as_inner(), nonce, aad, buf, true, tag);
        #[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
        let result = ecb_gcm::gcm(
            &self.peripheral,
            key.as_inner(),
            nonce,
            aad,
            buf,
            false,
            tag,
        );

        if let Err(error) = result {
            buf.zeroize();
            tag.zeroize();
            return Err(error);
        }
        Ok(())
    }

    fn open(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        let mut computed = Zeroizing::new([0u8; 16]);
        #[cfg(feature = "_aes-v3")]
        let result = aes_v3::gcm(
            &self.peripheral,
            key.as_inner(),
            nonce,
            aad,
            buf,
            false,
            &mut computed,
        );
        #[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
        let result = ecb_gcm::gcm(
            &self.peripheral,
            key.as_inner(),
            nonce,
            aad,
            buf,
            true,
            &mut computed,
        );

        match result {
            Ok(()) if bool::from(computed.ct_eq(tag)) => Ok(()),
            _ => {
                buf.zeroize();
                Err(AeadError)
            }
        }
    }
}

#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
impl BlockParams<Aes128> for Stm32Aes {
    type Key = Zeroizing<[u8; 16]>;
}

#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
impl BlockImportKey<Aes128> for Stm32Aes {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, Self::Key>, ErrorKind> {
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
impl BlockCipherEnc<Aes128> for Stm32Aes {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Self::Key>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        if let Err(error) = ecb_gcm::encrypt_blocks(&self.peripheral, key.as_inner(), blocks) {
            blocks.as_flattened_mut().zeroize();
            return Err(error);
        }
        Ok(())
    }
}
