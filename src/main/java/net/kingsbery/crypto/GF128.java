package net.kingsbery.crypto;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * The finite field GF(2^128) as used in GMAC / GCM.
 *
 * Elements are BigInteger values in [0, 2^128).
 *
 * Addition  : bitwise XOR.
 * Multiplication: carry-less multiplication (CLMUL) reduced modulo the
 *   GCM irreducible polynomial x^128 + x^7 + x^2 + x + 1,
 *   represented as the 129-bit constant 0x100000000000000000000000000000087.
 */
public class GF128 implements FiniteField<BigInteger> {

    // x^128 + x^7 + x^2 + x + 1  (the GCM reduction polynomial, bit 128 explicit)
    private static final BigInteger REDUCTION_POLY =
            new BigInteger("100000000000000000000000000000087", 16);

    // Mask to keep values within 128 bits
    private static final BigInteger MASK_128 =
            BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);

    @Override
    public BigInteger zero() {
        return BigInteger.ZERO;
    }

    /** Addition in GF(2^128) is bitwise XOR. */
    @Override
    public BigInteger add(BigInteger a, BigInteger b) {
        return a.xor(b);
    }

    /**
     * Multiplication in GF(2^128): schoolbook carry-less multiplication
     * followed by reduction modulo the GCM irreducible polynomial.
     */
    @Override
    public BigInteger multiply(BigInteger a, BigInteger b) {
        BigInteger result = BigInteger.ZERO;
        BigInteger row = a;
        while (b.signum() != 0) {
            if (b.testBit(0)) {
                result = result.xor(row);
            }
            row = row.shiftLeft(1);
            if (row.testBit(128)) {
                // Reduce: XOR away the x^128 term using the reduction polynomial
                row = row.xor(REDUCTION_POLY);
            }
            b = b.shiftRight(1);
        }
        return result.and(MASK_128);
    }

    /** Uniform random element: 128 random bits. */
    @Override
    public BigInteger random(SecureRandom rng) {
        byte[] bytes = new byte[16];
        rng.nextBytes(bytes);
        // Ensure positive (clear sign bit interpretation by using signum=1 constructor)
        return new BigInteger(1, bytes);
    }

    @Override
    public int elementSizeBytes() {
        return 16;
    }

    /**
     * Decode a field element from 16 bytes (big-endian).
     * If the array is shorter than 16 bytes it is treated as right-aligned (zero-padded on the left).
     */
    @Override
    public BigInteger fromBytes(byte[] block) {
        return new BigInteger(1, block).and(MASK_128);
    }
}
