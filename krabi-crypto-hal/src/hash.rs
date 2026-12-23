//! Hashing and HKDF.

use crate::alg::HashAlg;
use crate::error::ErrorType;
use crate::material::State;

/// The running-state type a machine uses for hash `H`.
///
/// Separate from [`Hash`] so sibling traits over the same machine can share
/// `State`.
pub trait HashParams<H: HashAlg> {
    /// Driver-specific running hash state.
    type State;
}

/// A machine that computes hash `H` incrementally.
///
/// The running state is held by the caller. Where the hardware can export
/// its context, multiple hashes can be in progress concurrently through one
/// machine.
///
/// # Machines that cannot export state
///
/// If the running hash state is stored in the peripheral, a second `init`
/// would redirect an older state's updates into the new hash and yield a
/// wrong digest without reporting an error. Such an implementation must
/// either refuse an overlapping `init`, or tag each state with a generation
/// and fail operations on a stale one.
pub trait Hash<H: HashAlg>: HashParams<H> + ErrorType {
    /// Start a new incremental hash session.
    fn init(&mut self) -> Result<State<H, Self::State>, Self::Error>;

    /// Feed `data` into the running hash.
    ///
    /// On `Err`, the running state is unspecified: do not pass `state` to
    /// further hashing calls (`update`, `finalize`, or
    /// [`HashSnapshot::snapshot`]); a live `state` remains valid to pass only
    /// to [`Hash::discard_state`] to release any held hardware context.
    fn update(&mut self, state: &mut State<H, Self::State>, data: &[u8])
    -> Result<(), Self::Error>;

    /// Finish the hash and write the digest to `out`.
    ///
    /// Implementations must release any hardware context associated with
    /// `state` even when returning `Err` (if release cannot be confirmed, see
    /// [`material`](crate::material#disposal)), and `out` is unspecified on
    /// `Err`.
    fn finalize(
        &mut self,
        state: State<H, Self::State>,
        out: &mut H::Digest,
    ) -> Result<(), Self::Error>;

    /// Abandon a running hash without producing a digest.
    ///
    /// Drivers that hold the active hash context in the peripheral (and
    /// refuse overlapping `init` calls) override this method to release that
    /// context, since `Drop` has neither a reference to the machine nor a way
    /// to return an error.
    fn discard_state(&mut self, state: State<H, Self::State>) -> Result<(), Self::Error> {
        drop(state);
        Ok(())
    }

    /// Hash `data` in one call.
    fn digest(&mut self, data: &[u8], out: &mut H::Digest) -> Result<(), Self::Error> {
        let mut state = self.init()?;
        if let Err(e) = self.update(&mut state, data) {
            // Release the hardware session on failure without masking the update error.
            let _ = self.discard_state(state);
            return Err(e);
        }
        self.finalize(state, out)
    }
}

/// A machine that can read the digest of a running hash without ending it.
///
/// Separate from [`Hash`] because only protocols such as transcript hashes
/// require intermediate digests, and not all engines support them. This trait
/// does not require `Self::State: Clone`, because duplicating an OS or token
/// handle can fail.
pub trait HashSnapshot<H: HashAlg>: Hash<H> {
    /// Write the current digest to `out` without consuming `state`. On `Err`,
    /// `out` is unspecified.
    fn snapshot(
        &mut self,
        state: &State<H, Self::State>,
        out: &mut H::Digest,
    ) -> Result<(), Self::Error>;
}

/// A machine that performs HKDF (RFC 5869) over hash `H`.
///
/// The pseudorandom key is written through a caller-owned output buffer so
/// the caller controls its storage and erasure.
pub trait Hkdf<H: HashAlg>: ErrorType {
    /// `HKDF-Extract(salt, ikm)`. An empty `salt` is treated as
    /// `H::Digest::LEN` zero octets per RFC 5869 §2.2 (equivalent to a zero
    /// key block in HMAC). On `Err`, `prk` is unspecified.
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut H::Digest) -> Result<(), Self::Error>;

    /// `HKDF-Expand(prk, info, out.len())`. Returns
    /// [`ErrorKind::Length`](crate::ErrorKind::Length) if
    /// `out.len() > 255 * H::Digest::LEN`. An empty `out` slice is a no-op
    /// returning `Ok(())`. On `Err`, the contents of `out` are unspecified.
    fn expand(&mut self, prk: &H::Digest, info: &[u8], out: &mut [u8]) -> Result<(), Self::Error>;
}

impl<H: HashAlg, T: HashParams<H> + ?Sized> HashParams<H> for &mut T {
    type State = T::State;
}

impl<H: HashAlg, T: Hash<H> + ?Sized> Hash<H> for &mut T {
    fn init(&mut self) -> Result<State<H, T::State>, T::Error> {
        (**self).init()
    }

    fn update(&mut self, state: &mut State<H, T::State>, data: &[u8]) -> Result<(), T::Error> {
        (**self).update(state, data)
    }

    fn finalize(&mut self, state: State<H, T::State>, out: &mut H::Digest) -> Result<(), T::Error> {
        (**self).finalize(state, out)
    }

    fn discard_state(&mut self, state: State<H, T::State>) -> Result<(), T::Error> {
        (**self).discard_state(state)
    }

    fn digest(&mut self, data: &[u8], out: &mut H::Digest) -> Result<(), T::Error> {
        (**self).digest(data, out)
    }
}

impl<H: HashAlg, T: HashSnapshot<H> + ?Sized> HashSnapshot<H> for &mut T {
    fn snapshot(
        &mut self,
        state: &State<H, T::State>,
        out: &mut H::Digest,
    ) -> Result<(), T::Error> {
        (**self).snapshot(state, out)
    }
}

impl<H: HashAlg, T: Hkdf<H> + ?Sized> Hkdf<H> for &mut T {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut H::Digest) -> Result<(), T::Error> {
        (**self).extract(salt, ikm, prk)
    }

    fn expand(&mut self, prk: &H::Digest, info: &[u8], out: &mut [u8]) -> Result<(), T::Error> {
        (**self).expand(prk, info, out)
    }
}
