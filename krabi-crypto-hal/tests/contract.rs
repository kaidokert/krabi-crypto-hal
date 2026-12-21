//! Contract tests exercising the traits with non-cryptographic mock
//! implementations.

use krabi_crypto_hal::alg::{
    Aes128, BlockAlg, ByteArray, EcdsaP256, EcdsaP384, Ed25519, HashAlg, RsaPss2048Sha256,
    RsaPss3072Sha256, RsaPss4096Sha256, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512,
    SigAlg,
};
use krabi_crypto_hal::{
    BlockCipherEnc, BlockImportKey, BlockParams, Error as _, ErrorKind, ErrorType, Hash,
    HashParams, HashSnapshot, Hkdf, Key, Sign, SignParams, SigningKey, State, Verify,
};

#[derive(Default)]
struct Mock {
    slots_in_use: u8,
    open_hashes: u8,
    fail_update: bool,
}

impl ErrorType for Mock {
    type Error = ErrorKind;
}

impl BlockParams<Aes128> for Mock {
    type Key = [u8; 16];
}

impl BlockCipherEnc<Aes128> for Mock {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, [u8; 16]>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        for block in blocks {
            for (b, k) in block.iter_mut().zip(key.as_inner()) {
                *b ^= k;
            }
        }
        Ok(())
    }
}

impl BlockImportKey<Aes128> for Mock {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, [u8; 16]>, ErrorKind> {
        Ok(Key::new(*raw))
    }
}

impl HashParams<Sha256> for Mock {
    type State = u32;
}

impl Hash<Sha256> for Mock {
    fn init(&mut self) -> Result<State<Sha256, u32>, ErrorKind> {
        self.open_hashes += 1;
        Ok(State::new(0))
    }

    fn update(&mut self, state: &mut State<Sha256, u32>, data: &[u8]) -> Result<(), ErrorKind> {
        if self.fail_update {
            return Err(ErrorKind::Backend);
        }
        *state.as_inner_mut() += data.iter().map(|&b| u32::from(b)).sum::<u32>();
        Ok(())
    }

    fn discard_state(&mut self, _state: State<Sha256, u32>) -> Result<(), ErrorKind> {
        self.open_hashes -= 1;
        Ok(())
    }

    fn finalize(&mut self, state: State<Sha256, u32>, out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.open_hashes -= 1;
        out.fill(0);
        out[..4].copy_from_slice(&state.into_inner().to_be_bytes());
        Ok(())
    }
}

impl HashSnapshot<Sha256> for Mock {
    fn snapshot(
        &mut self,
        state: &State<Sha256, u32>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        out.fill(0);
        out[..4].copy_from_slice(&state.as_inner().to_be_bytes());
        Ok(())
    }
}

impl Hkdf<Sha256> for Mock {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        prk.fill(salt.len() as u8 ^ ikm.len() as u8);
        Ok(())
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.len() > 255 * 32 {
            return Err(ErrorKind::Length);
        }
        out.fill(prk[0] ^ info.len() as u8);
        Ok(())
    }
}

// Take `E` by value so callers can pass either an owned machine or `&mut M`
// through the blanket impl.
fn by_value_hash<E: Hash<Sha256>>(mut engine: E, data: &[u8]) -> Result<[u8; 32], E::Error> {
    let mut out = [0u8; 32];
    engine.digest(data, &mut out)?;
    Ok(out)
}

fn by_value_block<E: BlockImportKey<Aes128>>(
    mut engine: E,
    raw_key: &[u8; 16],
    block: &mut [u8; 16],
) -> Result<(), E::Error> {
    let key = engine.import_block_key(raw_key)?;
    engine.encrypt_block(&key, block)?;
    engine.destroy_block_key(key)
}

fn by_value_hkdf<E: Hkdf<Sha256>>(
    mut engine: E,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), E::Error> {
    let mut prk = [0u8; 32];
    engine.extract(salt, ikm, &mut prk)?;
    engine.expand(&prk, info, out)
}

fn expected_digest(sum: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&sum.to_be_bytes());
    out
}

#[test]
fn two_hashes_and_a_snapshot() {
    let mut m = Mock::default();
    let mut a = m.init().unwrap();
    let mut b = m.init().unwrap();
    m.update(&mut a, &[1, 2]).unwrap();
    m.update(&mut b, &[10]).unwrap();
    let mut mid = [0xaa; 32];
    <&mut Mock as HashSnapshot<Sha256>>::snapshot(&mut &mut m, &a, &mut mid).unwrap();
    let cloned = a.clone();
    assert_eq!(cloned.into_inner(), 3);
    m.update(&mut a, &[3]).unwrap();
    let (mut ea, mut eb) = ([0xaa; 32], [0xaa; 32]);
    m.finalize(a, &mut ea).unwrap();
    m.finalize(b, &mut eb).unwrap();
    assert_eq!(mid, expected_digest(3));
    assert_eq!(ea, expected_digest(6));
    assert_eq!(eb, expected_digest(10));
    assert_eq!(m.open_hashes, 0);
}

#[test]
fn default_methods_and_mut_ref_blanket_impl() {
    let mut m = Mock::default();
    assert_eq!(
        by_value_hash(&mut m, &[1, 2, 3]).unwrap(),
        expected_digest(6)
    );
    assert_eq!(
        by_value_hash(Mock::default(), &[4]).unwrap(),
        expected_digest(4)
    );

    let key = m.import_block_key(&[0xff; 16]).unwrap();
    let mut one = [1u8; 16];
    let mut many = [[1u8; 16]];
    m.encrypt_block(&key, &mut one).unwrap();
    m.encrypt_blocks(&key, &mut many).unwrap();
    assert_eq!(one, [0xfe; 16]);
    assert_eq!(many[0], [0xfe; 16]);
    m.destroy_block_key(key).unwrap();

    let mut via_ref = [1u8; 16];
    by_value_block(&mut m, &[0xff; 16], &mut via_ref).unwrap();
    assert_eq!(via_ref, [0xfe; 16]);
}

#[test]
fn failed_digest_releases_the_hash_session() {
    let mut m = Mock {
        fail_update: true,
        ..Mock::default()
    };
    let mut out = [0u8; 32];
    assert_eq!(m.digest(b"x", &mut out), Err(ErrorKind::Backend));
    assert_eq!(m.open_hashes, 0);
}

#[test]
fn algorithm_sizes() {
    fn hash_sizes<H: HashAlg>() -> (usize, usize) {
        assert_eq!(H::Digest::zeroed().as_ref().len(), H::Digest::LEN);
        (H::Digest::LEN, H::BLOCK_LEN)
    }
    fn block_sizes<B: BlockAlg>() -> (usize, usize) {
        (B::KeyBytes::LEN, B::Block::LEN)
    }
    assert_eq!(block_sizes::<Aes128>(), (16, 16));
    assert_eq!(hash_sizes::<Sha256>(), (32, 64));
    assert_eq!(hash_sizes::<Sha384>(), (48, 128));
    assert_eq!(hash_sizes::<Sha512>(), (64, 128));
    assert_eq!(hash_sizes::<Sha3_256>(), (32, 136));
    assert_eq!(hash_sizes::<Sha3_384>(), (48, 104));
    assert_eq!(hash_sizes::<Sha3_512>(), (64, 72));

    fn fixed_sig_sizes<S: SigAlg<Input: ByteArray>>() -> (usize, usize, usize, usize) {
        (
            S::Input::LEN,
            S::PublicKey::LEN,
            S::Signature::LEN,
            S::Entropy::LEN,
        )
    }
    assert_eq!(fixed_sig_sizes::<EcdsaP256>(), (32, 64, 64, 32));
    assert_eq!(fixed_sig_sizes::<EcdsaP384>(), (48, 96, 96, 48));
    assert_eq!(fixed_sig_sizes::<RsaPss2048Sha256>(), (32, 264, 256, 32));
    assert_eq!(fixed_sig_sizes::<RsaPss3072Sha256>(), (32, 392, 384, 32));
    assert_eq!(fixed_sig_sizes::<RsaPss4096Sha256>(), (32, 520, 512, 32));
    assert_eq!(
        (
            <Ed25519 as SigAlg>::PublicKey::LEN,
            <Ed25519 as SigAlg>::Signature::LEN,
            <Ed25519 as SigAlg>::Entropy::LEN,
        ),
        (32, 64, 32)
    );
}

#[test]
fn hkdf() {
    let mut m = Mock::default();
    let mut okm = [0u8; 42];
    by_value_hkdf(&mut m, &[], b"ikm", b"info", &mut okm).unwrap();
    assert_eq!(okm, [3 ^ 4; 42]);
    let mut big = vec![0u8; 255 * 32 + 1];
    assert_eq!(m.expand(&[0; 32], &[], &mut big), Err(ErrorKind::Length));
}

#[derive(Debug, PartialEq)]
enum EngineFault {
    Timeout,
    Status(u32),
}

impl krabi_crypto_hal::Error for EngineFault {
    fn kind(&self) -> ErrorKind {
        match self {
            EngineFault::Timeout | EngineFault::Status(_) => ErrorKind::Backend,
        }
    }
}

struct Engine {
    status: u32,
    timeout: bool,
}

impl ErrorType for Engine {
    type Error = EngineFault;
}

impl BlockParams<Aes128> for Engine {
    type Key = ();
}

impl BlockCipherEnc<Aes128> for Engine {
    fn encrypt_blocks(
        &mut self,
        _: &Key<Aes128, ()>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), EngineFault> {
        if blocks.is_empty() {
            return Ok(());
        }
        if self.timeout {
            return Err(EngineFault::Timeout);
        }
        if self.status != 0 {
            return Err(EngineFault::Status(self.status));
        }
        Ok(())
    }
}

// Generic over `E` so the test checks type-erasure of driver errors to `ErrorKind`.
fn encrypt_one<E: BlockCipherEnc<Aes128>>(
    machine: &mut E,
    key: &Key<Aes128, E::Key>,
) -> Result<(), ErrorKind> {
    let mut block = [0u8; 16];
    machine.encrypt_block(key, &mut block).map_err(|e| e.kind())
}

impl SignParams<Ed25519> for Engine {
    type SigningKey = ();
}

impl Sign<Ed25519> for Engine {
    fn public_key(
        &mut self,
        _: &SigningKey<Ed25519, ()>,
        out: &mut [u8; 32],
    ) -> Result<(), EngineFault> {
        out.fill(0);
        Ok(())
    }

    fn sign(
        &mut self,
        _: &SigningKey<Ed25519, ()>,
        _: &[u8],
        _: &[u8; 32],
        sig: &mut [u8; 64],
    ) -> Result<(), EngineFault> {
        sig.fill(0);
        Ok(())
    }
}

#[test]
fn a_driver_error_keeps_its_detail_and_reports_a_kind() {
    let mut engine = Engine {
        status: 0x0d,
        timeout: false,
    };
    let key = Key::new(());
    assert_eq!(engine.encrypt_blocks(&key, &mut []), Ok(()));
    assert_eq!(engine.destroy_signing_key(SigningKey::new(())), Ok(()));
    assert_eq!(encrypt_one(&mut engine, &key), Err(ErrorKind::Backend));
    assert_eq!(
        engine.encrypt_block(&key, &mut [0; 16]),
        Err(EngineFault::Status(0x0d))
    );
    engine.timeout = true;
    assert_eq!(
        <&mut Engine as BlockCipherEnc<Aes128>>::encrypt_blocks(
            &mut &mut engine,
            &key,
            &mut [[0; 16]]
        ),
        Err(EngineFault::Timeout)
    );
    assert_eq!(ErrorKind::Busy.kind(), ErrorKind::Busy);
    assert!(!format!("{}", ErrorKind::Backend).is_empty());
}

impl SignParams<EcdsaP256> for Mock {
    type SigningKey = u8;
}

impl Sign<EcdsaP256> for Mock {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, u8>,
        out: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        out.fill(*key.as_inner());
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, u8>,
        hash: &[u8; 32],
        entropy: &[u8; 32],
        sig: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        sig[..32].copy_from_slice(hash);
        sig[32..].fill(*key.as_inner() ^ entropy[0]);
        Ok(())
    }

    fn destroy_signing_key(&mut self, _key: SigningKey<EcdsaP256, u8>) -> Result<(), ErrorKind> {
        self.slots_in_use -= 1;
        Ok(())
    }
}

impl Verify<EcdsaP256> for Mock {
    fn verify(
        &mut self,
        hash: &[u8; 32],
        _public: &[u8; 64],
        sig: &[u8; 64],
    ) -> Result<bool, ErrorKind> {
        if self.fail_update {
            return Err(ErrorKind::Backend);
        }
        Ok(sig[..32] == hash[..])
    }
}

impl SignParams<Ed25519> for Mock {
    type SigningKey = u8;
}

impl Sign<Ed25519> for Mock {
    fn public_key(
        &mut self,
        key: &SigningKey<Ed25519, u8>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        out.fill(*key.as_inner());
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<Ed25519, u8>,
        message: &[u8],
        _entropy: &[u8; 32],
        sig: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        sig.fill(*key.as_inner() ^ message.len() as u8);
        Ok(())
    }

    fn destroy_signing_key(&mut self, _key: SigningKey<Ed25519, u8>) -> Result<(), ErrorKind> {
        self.slots_in_use -= 1;
        Ok(())
    }
}

impl Verify<Ed25519> for Mock {
    fn verify(
        &mut self,
        message: &[u8],
        public: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<bool, ErrorKind> {
        Ok(*sig == [public[0] ^ message.len() as u8; 64])
    }
}

struct RsaSlot {
    slot: u8,
    faulty: bool,
}

macro_rules! mock_rsa {
    ($alg:ty) => {
        impl SignParams<$alg> for Mock {
            type SigningKey = RsaSlot;
        }
        impl Sign<$alg> for Mock {
            fn public_key(
                &mut self,
                key: &SigningKey<$alg, RsaSlot>,
                out: &mut <$alg as SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                let n_len = out.len() - 8;
                let (n, e) = out.split_at_mut(n_len);
                n.fill(0x80 | key.as_inner().slot);
                e.copy_from_slice(&65537u64.to_be_bytes());
                Ok(())
            }
            fn sign(
                &mut self,
                key: &SigningKey<$alg, RsaSlot>,
                input: &[u8; 32],
                entropy: &[u8; 32],
                signature: &mut <$alg as SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                signature.fill(key.as_inner().slot ^ input[0] ^ entropy[0]);
                if key.as_inner().faulty {
                    signature.fill(0);
                    return Err(ErrorKind::Backend);
                }
                Ok(())
            }
            fn destroy_signing_key(
                &mut self,
                _key: SigningKey<$alg, RsaSlot>,
            ) -> Result<(), ErrorKind> {
                self.slots_in_use -= 1;
                Ok(())
            }
        }
    };
}
mock_rsa!(RsaPss2048Sha256);
mock_rsa!(RsaPss3072Sha256);

fn sign_with<S: SigAlg, M: Sign<S>>(
    mut machine: M,
    key: SigningKey<S, M::SigningKey>,
    input: &S::Input,
    entropy: &S::Entropy,
) -> Result<(S::PublicKey, S::Signature), M::Error> {
    let (mut public, mut sig) = (S::PublicKey::zeroed(), S::Signature::zeroed());
    machine.public_key(&key, &mut public)?;
    machine.sign(&key, input, entropy, &mut sig)?;
    machine.destroy_signing_key(key)?;
    Ok((public, sig))
}

fn verify_with<S: SigAlg, M: Verify<S>>(
    mut machine: M,
    input: &S::Input,
    public: &S::PublicKey,
    sig: &S::Signature,
) -> Result<bool, M::Error> {
    machine.verify(input, public, sig)
}

#[test]
fn sign_verify_and_key_release() {
    let mut m = Mock {
        slots_in_use: 1,
        ..Mock::default()
    };
    let key: SigningKey<EcdsaP256, u8> = SigningKey::new(9);
    let mut public = [0u8; 64];
    m.public_key(&key, &mut public).unwrap();
    assert_eq!(public, [9; 64]);
    let mut sig = [0u8; 64];
    m.sign(&key, &[3; 32], &[1; 32], &mut sig).unwrap();
    assert_eq!(sig[..32], [3; 32]);
    assert_eq!(sig[32..], [9 ^ 1; 32]);
    assert_eq!(
        Verify::<EcdsaP256>::verify(&mut m, &[3; 32], &public, &sig),
        Ok(true)
    );
    assert_eq!(
        Verify::<EcdsaP256>::verify(&mut m, &[4; 32], &public, &sig),
        Ok(false)
    );
    m.fail_update = true;
    assert_eq!(
        Verify::<EcdsaP256>::verify(&mut m, &[3; 32], &public, &sig),
        Err(ErrorKind::Backend)
    );
    m.destroy_signing_key(key).unwrap();
    assert_eq!(m.slots_in_use, 0);
}

#[test]
fn generic_consumer_handles_prehash_and_whole_message_schemes() {
    let mut m = Mock {
        slots_in_use: 3,
        ..Mock::default()
    };
    for message in [&b"any length"[..], b""] {
        let (public, sig) =
            sign_with::<Ed25519, _>(&mut m, SigningKey::new(9), message, &[0; 32]).unwrap();
        assert_eq!(public, [9; 32]);
        assert_eq!(sig, [9 ^ message.len() as u8; 64]);
        assert_eq!(
            verify_with::<Ed25519, _>(&mut m, message, &public, &sig),
            Ok(true)
        );
        assert_eq!(
            verify_with::<Ed25519, _>(&mut m, b"other", &public, &sig),
            Ok(false)
        );
    }
    let (public, sig) =
        sign_with::<EcdsaP256, _>(&mut m, SigningKey::new(9), &[3; 32], &[1; 32]).unwrap();
    assert_eq!(public, [9; 64]);
    assert_eq!(
        verify_with::<EcdsaP256, _>(&mut m, &[3; 32], &public, &sig),
        Ok(true)
    );
    assert_eq!(m.slots_in_use, 0);
}

#[test]
fn rsa_signs_by_key_width_and_zeros_signature_on_fault() {
    let mut m = Mock {
        slots_in_use: 3,
        ..Mock::default()
    };
    let rsa2048: SigningKey<RsaPss2048Sha256, RsaSlot> = SigningKey::new(RsaSlot {
        slot: 2,
        faulty: false,
    });
    let rsa3072: SigningKey<RsaPss3072Sha256, RsaSlot> = SigningKey::new(RsaSlot {
        slot: 3,
        faulty: false,
    });
    let ecdsa: SigningKey<EcdsaP256, u8> = SigningKey::new(9);

    let mut ecdsa_sig = [0u8; 64];
    m.sign(&ecdsa, &[3; 32], &[1; 32], &mut ecdsa_sig).unwrap();
    m.destroy_signing_key(ecdsa).unwrap();

    let (pub2048, sig2048) = sign_with(&mut m, rsa2048, &[5; 32], &[1; 32]).unwrap();
    assert_eq!(pub2048[..256], [0x82; 256]);
    assert_eq!(pub2048[256..], 65537u64.to_be_bytes());
    assert_eq!(sig2048, [2 ^ 5 ^ 1; 256]);

    let (pub3072, sig3072) = sign_with(&mut m, rsa3072, &[5; 32], &[1; 32]).unwrap();
    assert_eq!(pub3072[..384], [0x83; 384]);
    assert_eq!(pub3072[384..], 65537u64.to_be_bytes());
    assert_eq!(sig3072, [3 ^ 5 ^ 1; 384]);
    assert_eq!(m.slots_in_use, 0);

    let faulty: SigningKey<RsaPss2048Sha256, RsaSlot> = SigningKey::new(RsaSlot {
        slot: 2,
        faulty: true,
    });
    let mut sig = [0xffu8; 256];
    assert_eq!(
        m.sign(&faulty, &[5; 32], &[1; 32], &mut sig),
        Err(ErrorKind::Backend)
    );
    assert_eq!(sig, [0; 256]);
}
