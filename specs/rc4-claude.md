# RC4 Implementation Notes

## Class Structure

Four classes were added to implement the RC4 cipher and stream-based encryption:

- **`StreamCipher<S>`** — interface defining `init`, and two forms of `next`
- **`AbstractStreamCipher<S>`** — abstract class providing the bulk `next(state, n)` in terms of `next(state)`
- **`RC4`** — concrete stream cipher; extends `AbstractStreamCipher<RC4.State>`
- **`UnsynchronizedStreamEncryptor<S>`** — concrete symmetric encryptor; extends `SymmetricEncryptionProtocol<Long, byte[], byte[]>`

## Key Design Decisions

### State Representation (RC4)
`RC4.State` is a mutable inner class with fields `int[] S` (length 256), `int i`, and `int j`. Mutability was chosen to avoid awkward tuple returns in Java — `next()` modifies the state in place and returns the output byte.

### Key Derivation
The `init(long seed, long iv)` method converts the 64-bit `seed` into a 16-byte RC4 key. The seed occupies bytes 0–7 in big-endian order; bytes 8–15 are zero-padded. The IV is ignored per the spec.

### "Bits" vs. Bytes
The spec's `bits(m)` is interpreted as `m.length` (number of bytes). RC4 natively produces one byte per PRGA iteration, so one call to `next()` yields one byte (0–255). This means the stream cipher's unit is effectively a byte, not a literal bit.

### Key Type
`UnsynchronizedStreamEncryptor` uses `Long` as the key type, consistent with the rest of the codebase (which uses `long` throughout for RSA). This caps usable key size at 63 bits, which is acceptable for this educational implementation.

### Ciphertext Format
The ciphertext produced by `UnsynchronizedStreamEncryptor` is a flat `byte[]`:

```
[ IV (8 bytes, big-endian long) | encrypted data (plaintext.length bytes) ]
```

No extra framing class was introduced to keep the implementation minimal.

### IND-CPA Randomness
A fresh random IV is generated via `SecureRandom` on every `encrypt` call. Because the IV is embedded in the ciphertext, `decrypt` can recover it without any extra state. This gives IND-CPA security as described in Construction 3.31 (K&L).
