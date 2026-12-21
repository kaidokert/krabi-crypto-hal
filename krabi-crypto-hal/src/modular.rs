//! Modular exponentiation on big-endian integers of run-time width.
//!
//! Operands are big-endian octet slices whose width is determined at run time
//! by the modulus slice length (for example, an RSA modulus parsed from a
//! certificate).
//!
//! # Operand rules
//!
//! Lengths are validated before values so an input violating both a length
//! rule and a value rule returns [`ErrorKind::Length`](crate::ErrorKind::Length)
//! consistently across fixed-width hardware drivers and software
//! implementations.
//!
//! - `modulus` sets the operation width. It must be non-empty and within the
//!   widths the machine supports; otherwise
//!   [`ErrorKind::Length`](crate::ErrorKind::Length). Its first octet must be
//!   non-zero, and its value must be odd and at least 3; otherwise
//!   [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput).
//! - `out` must have the same length as `modulus`; otherwise
//!   [`ErrorKind::Length`](crate::ErrorKind::Length). On success, `out` holds
//!   `base^exponent mod modulus`, big-endian and zero-padded to
//!   `modulus.len()`. On `Err`, `out` is unspecified.
//! - `base` must be non-empty and at most `modulus.len()` octets (even when
//!   leading octets are zero); otherwise
//!   [`ErrorKind::Length`](crate::ErrorKind::Length). A shorter slice is read
//!   as left-padded with zeros. Its numerical value must be strictly less than
//!   `modulus`; otherwise
//!   [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput).
//! - `exponent` is an unsigned magnitude, not reduced modulo `modulus`. It
//!   must be non-empty and at most `modulus.len()` octets (and within any
//!   machine exponent-length limit); otherwise
//!   [`ErrorKind::Length`](crate::ErrorKind::Length).
//! - Zero is encoded as a non-empty slice of zero octets. When `exponent` is
//!   zero, the result is `1` (including `0^0 mod modulus = 1`).
//!
//! Machine width limits are reported as
//! [`ErrorKind::Length`](crate::ErrorKind::Length) at call time so callers can
//! fall back to software arithmetic on unsupported widths.

use crate::alg::ExpKind;
use crate::error::ErrorType;

/// A machine that performs modular exponentiation with exponent visibility `K`.
///
/// Timing requirements are defined by the [`ExpKind`] marker (see
/// [`PublicExp`](crate::alg::PublicExp)).
pub trait ModExp<K: ExpKind>: ErrorType {
    /// Compute `base^exponent mod modulus` and write the big-endian result to
    /// `out`.
    ///
    /// Operands must satisfy the module-level [operand rules](crate::modular#operand-rules).
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), Self::Error>;
}

impl<K: ExpKind, T: ModExp<K> + ?Sized> ModExp<K> for &mut T {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), T::Error> {
        (**self).exp(base, exponent, modulus, out)
    }
}
