# MAC Implementation Notes

## Class Structure

Three classes were added:

- **`FiniteField<E>`** — interface abstracting field arithmetic so `DifferenceUniversalMAC` is not tied to any specific field
- **`GF128`** — concrete `FiniteField<BigInteger>` implementing GF(2^128) as used in GMAC
- **`DifferenceUniversalMAC<E>`** — extends `AbstractMessageAuthenticationCodeProtocol<E, byte[], E>`

## Key Design Decisions

### FiniteField Interface
Rather than hard-coding GF(2^128) into the MAC class, a `FiniteField<E>` interface was introduced. This keeps `DifferenceUniversalMAC` generic and makes it straightforward to substitute other fields in future (e.g. a prime-order field). The interface provides `elementSizeBytes()` and `fromBytes()` so the MAC class can split messages into blocks without knowing anything about the field's internal representation.

### GF(2^128) Arithmetic
Field elements are represented as `BigInteger` values in [0, 2^128). This avoids manual bit-twiddling and keeps the code readable at the cost of some performance — acceptable for an educational implementation.

- **Addition**: bitwise XOR (`BigInteger.xor`).
- **Multiplication**: schoolbook carry-less multiplication (shift-and-XOR), reduced modulo the GCM irreducible polynomial x^128 + x^7 + x^2 + x + 1. Reduction is done one bit at a time: whenever the running product reaches degree 128, it is XOR'd with the reduction polynomial before shifting the next bit.

### Message-to-Polynomial Translation
The message `byte[]` is split into 16-byte blocks (for GF(2^128)). The last block is zero-padded on the right via `Arrays.copyOfRange`, which silently fills beyond-bounds indices with zero. Each block is decoded big-endian into a field element. The first block is the highest-degree coefficient, giving a natural left-to-right reading order.

An empty message produces zero (the zero element of the field), since Horner's method starts at the accumulator and there are no coefficients to process.

### Horner's Method
Polynomial evaluation uses Horner's method:
```
acc = 0
for each coefficient c[i] (high to low degree):
    acc = (acc * key) + c[i]
```
This requires only n multiplications and n additions for a degree-(n-1) polynomial, rather than the O(n²) operations of the naïve approach.

### `generateKey` and the `bits` Parameter
The `bits` parameter from the `MessageAuthenticationCodeProtocol` interface is ignored. For a field-based MAC the key is always a uniform random field element; its size is determined by the field, not by the caller. For GF(2^128) that is always 128 bits.
