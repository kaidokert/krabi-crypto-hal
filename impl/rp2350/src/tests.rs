use super::*;
use krabi_crypto_hal::Hkdf;

// Inject peripheral errors without a real bus. Successful digests use a
// marker so accidental publication on cleanup failure is visible.
#[derive(Default)]
pub(super) struct Engine {
    fail_restart: bool,
    restarts_left: core::cell::Cell<Option<usize>>,
    fail_block: bool,
}

impl Engine {
    pub(super) fn restart(&self) -> Result<(), ErrorKind> {
        if let Some(n) = self.restarts_left.get() {
            self.restarts_left
                .set(Some(n.checked_sub(1).ok_or(ErrorKind::Backend)?));
        }
        if self.fail_restart {
            Err(ErrorKind::Backend)
        } else {
            Ok(())
        }
    }

    pub(super) fn block(&self, _: &[u8; 64]) -> Result<(), ErrorKind> {
        if self.fail_block {
            Err(ErrorKind::NotReady)
        } else {
            Ok(())
        }
    }

    pub(super) fn read_digest(&self, out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        out.fill(0xab);
        Ok(())
    }
}

#[test]
fn cleanup_failure_withholds_digest_until_reset() {
    let mut hw = Rp2350Hash::from_engine(Engine::default());
    let mut out = [1; 32];
    let state = hw.init().unwrap();
    hw.hw.fail_restart = true;
    assert_eq!(hw.finalize(state, &mut out), Err(ErrorKind::Backend));
    assert_eq!(out, [0; 32]);
    assert!(matches!(hw.init(), Err(ErrorKind::Poisoned)));
    hw.hw.fail_restart = false;
    hw.reset().unwrap();
    hw.digest(b"ok", &mut out).unwrap();
    assert_eq!(out, [0xab; 32]);
}

#[test]
fn finish_error_survives_failed_restart() {
    let mut hw = Rp2350Hash::from_engine(Engine::default());
    let state = hw.init().unwrap();
    hw.hw.fail_block = true;
    hw.hw.fail_restart = true;
    let mut out = [1; 32];
    assert_eq!(hw.finalize(state, &mut out), Err(ErrorKind::NotReady));
    assert_eq!(out, [0; 32]);
    assert!(matches!(hw.init(), Err(ErrorKind::Poisoned)));
}

#[test]
fn length_rejection_preserves_stream() {
    let mut hw = Rp2350Hash::from_engine(Engine::default());
    let mut state = hw.init().unwrap();
    state.as_inner_mut().bytes = u64::MAX / 8 - 1;
    assert_eq!(hw.update(&mut state, &[1, 2]), Err(ErrorKind::Length));
    hw.update(&mut state, &[1]).unwrap();
    assert_eq!(state.as_inner().bytes, u64::MAX / 8);
    hw.finalize(state, &mut [0; 32]).unwrap();
}

#[test]
fn stale_tokens_cannot_reset_current_stream() {
    let mut hw = Rp2350Hash::from_engine(Engine::default());
    let mut stale = hw.init().unwrap();
    hw.reset().unwrap();
    let other = hw.init().unwrap();
    hw.reset().unwrap();
    let current = hw.init().unwrap();
    assert_eq!(hw.update(&mut stale, b""), Err(ErrorKind::InvalidInput));
    assert_eq!(hw.discard_state(stale), Err(ErrorKind::InvalidInput));
    assert_eq!(
        hw.finalize(other, &mut [0; 32]),
        Err(ErrorKind::InvalidInput)
    );
    hw.finalize(current, &mut [0; 32]).unwrap();
}

#[test]
fn hkdf_preserves_block_error_and_clears_prk_on_failed_cleanup() {
    let mut hw = Rp2350Hash::from_engine(Engine {
        fail_block: true,
        restarts_left: core::cell::Cell::new(Some(1)),
        ..Engine::default()
    });
    let mut prk = [0xff; 32];
    assert_eq!(
        hw.extract(b"salt", b"ikm", &mut prk),
        Err(ErrorKind::NotReady)
    );
    assert_eq!(prk, [0; 32]);
    assert!(matches!(hw.init(), Err(ErrorKind::Poisoned)));
}
