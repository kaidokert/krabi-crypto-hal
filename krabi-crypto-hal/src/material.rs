//! Algorithm-tagged wrappers for caller-held cryptographic material.
//!
//! A machine defines an inner type for its keys, signing keys, and hash
//! states (for example, raw octets, an expanded schedule, a wrapped blob, a
//! digest context, or a slot index). The wrapper carries the algorithm marker
//! so that:
//!
//! - material for one algorithm cannot be passed to another, even when a
//!   machine uses the same inner type for both;
//! - methods taking [`Key`], [`SigningKey`], or [`State`] can infer the
//!   algorithm type parameter from the argument, which Rust cannot do through
//!   an associated type alone.
//!
//! ```compile_fail
//! use krabi_crypto_hal::State;
//! use krabi_crypto_hal::alg::{Sha256, Sha512};
//! fn sha256_only(_: &State<Sha256, [u8; 32]>) {}
//! let state: State<Sha512, [u8; 32]> = State::new([0; 32]);
//! sha256_only(&state);
//! ```
//!
//! None of [`Key`], [`SigningKey`], or [`State`] implements `Debug`,
//! preventing accidental `#[derive(Debug)]` on structs that hold
//! cryptographic material.
//!
//! # Disposal
//!
//! The wrappers treat `Inner` as opaque (it may be a slot index, not secret
//! bytes) and add no memory erasure of their own on drop. Any inner type
//! holding secret octets in RAM must erase them in its `Drop` implementation.
//! Material backed by a hardware resource is released through the machine
//! with [`BlockCipherEnc::destroy_block_key`](crate::BlockCipherEnc::destroy_block_key),
//! [`Sign::destroy_signing_key`](crate::Sign::destroy_signing_key), or
//! [`Hash::discard_state`](crate::Hash::discard_state).

use core::marker::PhantomData;

macro_rules! branded {
    ($(#[$doc:meta])* $name:ident, $alg:ident) => {
        $(#[$doc])*
        // `fn() -> $alg`: the wrapper carries an algorithm marker and holds no
        // value of it, so auto traits do not depend on the marker.
        pub struct $name<$alg, Inner>(Inner, PhantomData<fn() -> $alg>);

        impl<$alg, Inner> $name<$alg, Inner> {
            /// Wrap material produced by a machine. Intended for driver
            /// implementations.
            pub const fn new(inner: Inner) -> Self {
                Self(inner, PhantomData)
            }

            /// Borrow the machine's inner representation.
            pub const fn as_inner(&self) -> &Inner {
                &self.0
            }

            /// Mutably borrow the machine's inner representation.
            pub const fn as_inner_mut(&mut self) -> &mut Inner {
                &mut self.0
            }

            /// Consume the wrapper and return the inner value without its
            /// algorithm tag.
            pub fn into_inner(self) -> Inner {
                self.0
            }
        }
    };
}

branded!(
    /// A symmetric key for algorithm `A`.
    Key,
    A
);
branded!(
    /// A running hash state for algorithm `H`.
    State,
    H
);
branded!(
    /// A signing key for scheme `S`.
    SigningKey,
    S
);

impl<H, Inner: Clone> Clone for State<H, Inner> {
    fn clone(&self) -> Self {
        Self::new(self.0.clone())
    }
}
