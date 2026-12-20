# krabi-crypto-hal

Blocking, `no_std` traits for hardware crypto engines.

A machine (`&mut self`) operates on caller-held material (keys in `Key` and
hash states in `State`, wrapping driver-defined associated types), while
`Hkdf` operates directly on caller byte buffers. Capabilities are
parameterized by algorithm markers, so one machine can implement several
algorithms with compile-time fixed-size `[u8; N]` key, block, and digest
types.

| module | traits |
|---|---|
| `block` | `BlockParams<B>`, `BlockCipherEnc<B>`, `BlockImportKey<B>` |
| `hash` | `HashParams<H>`, `Hash<H>`, `HashSnapshot<H>`, `Hkdf<H>` |

Algorithm markers: `Aes128`, `Sha256`, `Sha384`, `Sha512`, `Sha3_256`,
`Sha3_384`, `Sha3_512`.

Each machine declares one error type (`ErrorType`) shared across its traits.
That type preserves driver-specific details and maps to `ErrorKind` for
generic callers; drivers needing no extra detail can use `ErrorKind`
directly.
