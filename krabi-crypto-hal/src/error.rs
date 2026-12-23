//! Error types and mapping for hardware crypto engines.
//!
//! Each machine declares one error type via [`ErrorType`], shared by all
//! capabilities it implements because a single peripheral's faults cross
//! capability boundaries. Drivers use their own type to preserve hardware
//! error details and implement [`Error::kind`] to map to [`ErrorKind`] for
//! generic callers (or use [`ErrorKind`] directly if no extra detail is
//! needed). Authenticated decryption ([`Aead::open`](crate::Aead::open))
//! returns the opaque [`AeadError`], and signature verification
//! ([`Verify::verify`](crate::Verify::verify)) returns [`VerifyError`].

/// Coarse failure category returned by an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// A command failure, bus or DMA fault, or timeout.
    Backend,
    /// The machine is currently in use, for example from a non-blocking
    /// sharing wrapper or a single-context peripheral with an open session.
    Busy,
    /// An earlier fault or abandoned operation left the machine unusable;
    /// subsequent calls fail until the engine is reset.
    Poisoned,
    /// An input was rejected by the operation's domain rules.
    InvalidInput,
    /// A slice argument had a length the operation does not accept.
    Length,
    /// This machine does not provide the operation.
    Unsupported,
    /// Refused on policy grounds: authorization, a locked slot, or a canceled
    /// user-presence check.
    Denied,
    /// The machine has not finished starting up.
    NotReady,
    /// No free slot for transient material.
    NoSlot,
}

impl core::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ErrorKind::Backend => "crypto engine failed",
            ErrorKind::Busy => "crypto engine busy",
            ErrorKind::Poisoned => "crypto engine needs reset",
            ErrorKind::InvalidInput => "input rejected",
            ErrorKind::Length => "invalid length",
            ErrorKind::Unsupported => "operation unsupported",
            ErrorKind::Denied => "operation denied",
            ErrorKind::NotReady => "crypto engine not ready",
            ErrorKind::NoSlot => "no free slot",
        })
    }
}

impl core::error::Error for ErrorKind {}

/// A machine's error type.
///
/// Only `Debug` is required for diagnostic formatting; `Display` and
/// [`core::error::Error`] are optional.
pub trait Error: core::fmt::Debug {
    /// Map this error to a coarse [`ErrorKind`].
    fn kind(&self) -> ErrorKind;
}

impl Error for ErrorKind {
    #[inline]
    fn kind(&self) -> ErrorKind {
        *self
    }
}

/// The error type of a machine, shared by every capability it implements.
pub trait ErrorType {
    /// Error type returned by this machine's trait methods, except
    /// [`Aead::open`](crate::Aead::open) (which returns [`AeadError`]) and
    /// [`Verify::verify`](crate::Verify::verify) (which returns
    /// [`VerifyError<Self::Error>`](VerifyError)).
    type Error: Error;
}

impl<T: ErrorType + ?Sized> ErrorType for &mut T {
    type Error = T::Error;
}

/// Authenticated decryption failed.
///
/// Opaque by design: a forged tag, a busy engine, and a hardware fault all
/// produce the same value so decryption errors do not act as a fault oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadError;

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AEAD open failed")
    }
}

impl core::error::Error for AeadError {}

impl<E: Error> From<E> for AeadError {
    #[inline]
    fn from(_: E) -> Self {
        AeadError
    }
}

/// Failure returned by [`Verify::verify`](crate::Verify::verify).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError<E> {
    /// The signature did not verify, or the public key or signature failed
    /// scheme validation (encoding, key validation, or component range
    /// checks).
    Invalid,
    /// The machine failed before producing a verification verdict.
    Machine(E),
}

impl<E: core::fmt::Display> core::fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Invalid => f.write_str("invalid signature"),
            Self::Machine(error) => core::fmt::Display::fmt(error, f),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for VerifyError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid => None,
            Self::Machine(error) => Some(error),
        }
    }
}

impl<E: Error> From<E> for VerifyError<E> {
    #[inline]
    fn from(error: E) -> Self {
        Self::Machine(error)
    }
}
