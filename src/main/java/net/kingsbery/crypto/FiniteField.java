package net.kingsbery.crypto;

import java.security.SecureRandom;

/**
 * Abstraction of a finite field whose elements have type E.
 * Implementations supply the field arithmetic needed by DifferenceUniversalMAC.
 */
public interface FiniteField<E> {

    /** The additive identity (zero element). */
    E zero();

    /** Field addition. */
    E add(E a, E b);

    /** Field multiplication. */
    E multiply(E a, E b);

    /** Return a uniformly random field element. */
    E random(SecureRandom rng);

    /** Number of bytes needed to represent one field element. */
    int elementSizeBytes();

    /**
     * Decode a field element from a byte array.
     * The array must be exactly elementSizeBytes() long.
     */
    E fromBytes(byte[] block);
}
