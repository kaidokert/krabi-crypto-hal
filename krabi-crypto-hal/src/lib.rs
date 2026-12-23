//! Blocking, `no_std` traits for hardware crypto engines.
//!
//! # Model
//!
//! - **Machine**: a peripheral, a secure element on a bus, or a set of CPU
//!   instructions. Traits operate on already-initialized machines and take
//!   `&mut self` to model exclusive access to stateful hardware.
//! - **Material**: keys ([`Key`]), ephemeral secrets ([`Secret`]), signing
//!   keys ([`SigningKey`]), and running hash states ([`State`]), wrapping
//!   driver-defined associated inner types (`AeadParams::Key`,
//!   `BlockParams::Key`, `KxParams::Secret`, `SignParams::SigningKey`,
//!   `HashParams::State`). Where the hardware can export its context or
//!   allocate multiple slots, several material handles can be live while the
//!   machine is borrowed for one operation at a time. A machine that does not
//!   expose raw key bytes can use a wrapped blob or hardware slot index as its
//!   inner type.
//!
//! # Algorithms as type parameters
//!
//! Algorithm capability traits ([`Aead`], [`BlockCipherEnc`], [`Hash`],
//! [`Hkdf`], [`KeyExchange`], [`Sign`], and [`Verify`]) are parameterized by
//! an algorithm marker implementing [`alg::AeadAlg`], [`alg::BlockAlg`],
//! [`alg::HashAlg`], [`alg::DhAlg`], or [`alg::SigAlg`]; [`ModExp`] is
//! parameterized by an exponent-visibility marker implementing
//! [`alg::ExpKind`]. One machine implements a trait once per supported
//! algorithm, and fixed-size algorithm inputs and outputs are `[u8; N]`
//! arrays. Material is wrapped with its algorithm marker ([`Key`], [`Secret`],
//! [`SigningKey`], [`State`]), preventing cross-algorithm misuse and letting
//! methods that take material infer the algorithm type parameter.
//!
//! # Capability levels
//!
//! Higher-level traits ([`Aead`], [`Hash`], [`Hkdf`], [`KeyExchange`],
//! [`Sign`], [`Verify`]) expose complete algorithms. Primitives
//! ([`BlockCipherEnc`], [`ModExp`]) expose bare block-cipher and modular
//! exponentiation cores for building software modes and asymmetric schemes.
//!
//! # Buffer lifetime
//!
//! Caller buffers (slices and fixed-size arrays) may be accessed by hardware
//! only during the call. Once a method returns (`Ok` or `Err`), the machine
//! must not read or write any buffer it was passed; if an in-flight transfer
//! cannot be canceled, the driver must halt or reset the engine before
//! returning.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aead;
pub mod alg;
pub mod block;
pub mod error;
pub mod hash;
pub mod kx;
pub mod material;
pub mod modular;
pub mod sign;

pub use aead::{Aead, AeadImportKey, AeadParams};
pub use block::{BlockCipherEnc, BlockImportKey, BlockParams};
pub use error::{AeadError, Error, ErrorKind, ErrorType, VerifyError};
pub use hash::{Hash, HashParams, HashSnapshot, Hkdf};
pub use kx::{KeyExchange, KxParams};
pub use material::{Key, Secret, SigningKey, State};
pub use modular::ModExp;
pub use sign::{Sign, SignParams, Verify};
