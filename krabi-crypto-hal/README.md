# krabi-crypto-hal

Blocking, `no_std` traits for hardware crypto engines.

A machine (`&mut self`) operates on caller-held material (keys in `Key`,
signing keys in `SigningKey`, and hash states in `State`, wrapping
driver-defined associated types), while `Hkdf` and `Verify` operate directly
on caller byte buffers. Capabilities are parameterized by algorithm markers,
so one machine can implement several algorithms with `[u8; N]` buffers for
raw keys, public keys, blocks, digests, signatures, and entropy.

| module | traits |
|---|---|
| `block` | `BlockParams<B>`, `BlockCipherEnc<B>`, `BlockImportKey<B>` |
| `hash` | `HashParams<H>`, `Hash<H>`, `HashSnapshot<H>`, `Hkdf<H>` |
| `sign` | `SignParams<S>`, `Sign<S>`, `Verify<S>` |

Algorithm markers: `Aes128`, `Sha256`, `Sha384`, `Sha512`, `Sha3_256`,
`Sha3_384`, `Sha3_512`, `EcdsaP256`, `EcdsaP384`, `Ed25519`,
`RsaPss2048Sha256`, `RsaPss3072Sha256`, `RsaPss4096Sha256`.

Each machine declares one error type (`ErrorType`) shared across its traits.
That type can preserve driver-specific details while mapping to `ErrorKind`
for generic callers; drivers needing no extra detail can use `ErrorKind`
directly.
