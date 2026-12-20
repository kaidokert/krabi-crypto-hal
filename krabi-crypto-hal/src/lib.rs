//! Blocking, `no_std` traits for hardware crypto engines.
//!
//! # Model
//!
//! - **Machine**: a peripheral, a secure element on a bus, or a set of CPU
//!   instructions. Traits take `&mut self` to model exclusive access to
//!   stateful hardware on already-initialized machines.
//! - **Material**: keys ([`Key`]) and running hash states ([`State`]),
//!   wrapping driver-defined associated inner types (`BlockParams::Key`,
//!   `HashParams::State`). Where the hardware can export its context or
//!   allocate multiple slots, several keys or hash states can be live while
//!   the machine is borrowed for one operation at a time. A machine that does
//!   not expose raw key bytes can use a wrapped blob or hardware slot index
//!   as its inner type.
//!
//! # Algorithms as type parameters
//!
//! Each capability is parameterized by an algorithm marker implementing
//! [`alg::BlockAlg`] or [`alg::HashAlg`] (such as `BlockCipherEnc<B>`,
//! `Hash<H>`, and `Hkdf<H>`). One machine implements a trait once per
//! supported algorithm, and key, block, and digest buffers are fixed-size
//! `[u8; N]` arrays. Material is wrapped with its algorithm marker ([`Key`],
//! [`State`]), preventing cross-algorithm misuse and letting methods that
//! take material infer the algorithm type parameter.
//!
//! # Capability levels
//!
//! Higher-level operations ([`Hash`], [`Hkdf`]) express complete algorithms
//! (incremental hashing and RFC 5869 key derivation) for engines that
//! accelerate them directly. Primitives ([`BlockCipherEnc`]) expose a bare
//! block-cipher core for software modes.
//!
//! # Buffer lifetime
//!
//! Slice arguments are borrowed only for the duration of the call. Once a
//! method returns (`Ok` or `Err`), the machine must not read or write any
//! buffer it was passed; if an in-flight transfer cannot be canceled, the
//! driver must halt or reset the engine before returning.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod alg;
pub mod block;
pub mod error;
pub mod hash;
pub mod material;

pub use block::{BlockCipherEnc, BlockImportKey, BlockParams};
pub use error::{Error, ErrorKind, ErrorType};
pub use hash::{Hash, HashParams, HashSnapshot, Hkdf};
pub use material::{Key, State};
