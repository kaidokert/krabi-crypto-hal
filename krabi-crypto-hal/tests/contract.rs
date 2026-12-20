//! Contract tests exercising the traits with non-cryptographic mock
//! implementations.

use krabi_crypto_hal::alg::{
    Aes128, BlockAlg, ByteArray, HashAlg, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512,
};
use krabi_crypto_hal::{
    BlockCipherEnc, BlockImportKey, BlockParams, Error as _, ErrorKind, ErrorType, Hash,
    HashParams, HashSnapshot, Hkdf, Key, State,
};

#[derive(Default)]
struct Mock {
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

// Exercises both owned machines and `&mut` references via the blanket impl.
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

// Verifies generic callers can erase driver errors to `ErrorKind`.
fn encrypt_one<E: BlockCipherEnc<Aes128>>(
    machine: &mut E,
    key: &Key<Aes128, E::Key>,
) -> Result<(), ErrorKind> {
    let mut block = [0u8; 16];
    machine.encrypt_block(key, &mut block).map_err(|e| e.kind())
}

#[test]
fn a_driver_error_keeps_its_detail_and_reports_a_kind() {
    let mut engine = Engine {
        status: 0x0d,
        timeout: false,
    };
    let key = Key::new(());
    assert_eq!(engine.encrypt_blocks(&key, &mut []), Ok(()));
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
