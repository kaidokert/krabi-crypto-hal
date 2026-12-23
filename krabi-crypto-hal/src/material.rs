//! Algorithm-tagged wrappers for caller-held cryptographic material.
//!
//! A machine defines an inner type for its keys, ephemeral secrets, signing
//! keys, and hash states (for example, raw octets, an expanded schedule, a
//! wrapped blob, a digest context, or a slot index). The wrapper carries the
//! algorithm marker so that:
//!
//! - material for one algorithm cannot be passed directly to another, even
//!   when a machine uses the same inner type for both;
//! - methods taking [`Key`], [`Secret`], [`SigningKey`], or [`State`] can
//!   infer the algorithm type parameter from the argument, which Rust cannot
//!   do through an associated type alone.
//!
//! ```compile_fail
//! use krabi_crypto_hal::Key;
//! use krabi_crypto_hal::alg::{Aes128Ccm8, Aes128Gcm};
//! fn gcm_only(_: &Key<Aes128Gcm, [u8; 16]>) {}
//! let key: Key<Aes128Ccm8, [u8; 16]> = Key::new([0; 16]);
//! gcm_only(&key);
//! ```
//!
//! [`Secret`] is move-only regardless of `Inner`, preventing accidental reuse
//! of the same wrapper after consumption:
//!
//! ```compile_fail
//! use krabi_crypto_hal::Secret;
//! use krabi_crypto_hal::alg::P256;
//! let secret: Secret<P256, u8> = Secret::new(3);
//! let first = secret;
//! let second = secret;
//! ```
//!
//! None of [`Key`], [`Secret`], [`SigningKey`], or [`State`] implements
//! `Debug`, preventing accidental `#[derive(Debug)]` on structs that hold
//! cryptographic material.
//!
//! # Opacity and handle identity
//!
//! `new`, `as_inner`, `as_inner_mut`, and `into_inner` are public so external
//! drivers can construct and access their own material. The wrappers provide
//! type-level algorithm tagging and omit `Copy` and `Clone` on [`Key`],
//! [`Secret`], and [`SigningKey`]; preventing callers from forging,
//! duplicating, mutating, or re-tagging a handle relies on the driver using
//! opaque inner types with private fields (non-`Clone` where duplication must
//! be prevented, and distinct per algorithm where re-tagging must be
//! prevented).
//!
//! Operations on handles backed by machine state — including disposal — must
//! not silently resolve to a different resource: stale handles, and handles
//! from another machine instance that do not refer to the same underlying
//! material, must fail with `Err`.
//!
//! # Disposal
//!
//! The wrappers treat `Inner` as opaque (it may be a slot index, not secret
//! bytes) and add no memory erasure of their own on drop. Any inner type
//! holding secret octets in RAM must erase them in its `Drop` implementation.
//! Material backed by a hardware resource is released through the machine
//! with [`Aead::destroy_key`](crate::Aead::destroy_key),
//! [`BlockCipherEnc::destroy_block_key`](crate::BlockCipherEnc::destroy_block_key),
//! [`KeyExchange::discard_secret`](crate::KeyExchange::discard_secret),
//! [`Sign::destroy_signing_key`](crate::Sign::destroy_signing_key), or
//! [`Hash::discard_state`](crate::Hash::discard_state).
//!
//! Because disposal (and other handle-consuming operations such as
//! [`KeyExchange::agree`](crate::KeyExchange::agree) and
//! [`Hash::finalize`](crate::Hash::finalize)) takes the handle by value, the
//! caller cannot retry it after `Err`. If release cannot be confirmed, the
//! implementation must keep the resource reserved or block conflicting
//! operations (for example, with
//! [`ErrorKind::NoSlot`](crate::ErrorKind::NoSlot),
//! [`ErrorKind::Busy`](crate::ErrorKind::Busy), or
//! [`ErrorKind::Poisoned`](crate::ErrorKind::Poisoned)) until recovery.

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
    /// A one-shot ephemeral secret for group `G`. Never `Clone` or `Copy`.
    Secret,
    G
);
branded!(
    /// A running hash state for algorithm `H`.
    ///
    /// When `Inner` implements `Clone`, cloning must produce an independent
    /// copy of the running hash state: updating, finalizing, discarding, or
    /// dropping either state must not affect the other.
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
