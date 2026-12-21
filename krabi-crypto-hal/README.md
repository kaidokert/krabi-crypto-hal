# krabi-crypto-hal

Blocking, `no_std` traits for hardware crypto engines.

A machine (`&mut self`) operates on caller-held material (keys in `Key`,
ephemeral secrets in `Secret`, signing keys in `SigningKey`, and hash states
in `State`, wrapping driver-defined associated types), while `Hkdf`, `Verify`,
and `ModExp` operate directly on caller byte buffers. Capabilities are
parameterized by markers (`alg`), so one machine can implement several
algorithms with `[u8; N]` buffers for fixed-size inputs and outputs.

| module | traits |
|---|---|
| `aead` | `AeadParams<A>`, `Aead<A>`, `AeadImportKey<A>` |
| `block` | `BlockParams<B>`, `BlockCipherEnc<B>`, `BlockImportKey<B>` |
| `hash` | `HashParams<H>`, `Hash<H>`, `HashSnapshot<H>`, `Hkdf<H>` |
| `kx` | `KxParams<G>`, `KeyExchange<G>` |
| `modular` | `ModExp<K>` |
| `sign` | `SignParams<S>`, `Sign<S>`, `Verify<S>` |

Each machine declares one error type (`ErrorType`) shared across its traits.
That type can preserve driver-specific details while mapping to `ErrorKind`
for generic callers; drivers needing no extra detail can use `ErrorKind`
directly.
