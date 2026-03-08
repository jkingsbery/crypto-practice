package net.kingsbery.crypto;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Difference-universal MAC following Katz & Lindell 3rd ed. §4.5.2.
 *
 * The message is viewed as a polynomial over a finite field F: each block of
 * field.elementSizeBytes() bytes becomes one coefficient, with the first block
 * as the highest-degree term. The tag is obtained by evaluating that polynomial
 * at the point represented by the key, using Horner's method.
 *
 * Type parameter E is the field-element type (for example, BigInteger for GF(2^128)).
 *
 * Key generation and tagging are provided here; verification is inherited from
 * AbstractMessageAuthenticationCodeProtocol (recompute and compare).
 */
public class DifferenceUniversalMAC<E> extends AbstractMessageAuthenticationCodeProtocol<E, byte[], E> {

    private final FiniteField<E> field;
    private final SecureRandom random = new SecureRandom();

    public DifferenceUniversalMAC(FiniteField<E> field) {
        this.field = field;
    }

    /**
     * Returns a uniformly random field element as the key.
     * The bits parameter is ignored; key length is determined by the field.
     */
    @Override
    public E generateKey(int bits) {
        return field.random(random);
    }

    /**
     * Evaluates the message polynomial at the key point.
     *
     * The message byte array is split into blocks of field.elementSizeBytes() bytes.
     * The last block is zero-padded on the right if the message length is not a
     * multiple of the block size. An empty message produces the zero element.
     *
     * Polynomial evaluation uses Horner's method:
     *   tag = c[0]*key^(n-1) + c[1]*key^(n-2) + ... + c[n-1]
     *       = (...((c[0]*key + c[1])*key + c[2])*key ... + c[n-1])
     */
    @Override
    public E tag(E key, byte[] message) {
        int blockSize = field.elementSizeBytes();
        int numBlocks = (message.length == 0) ? 0
                : (message.length + blockSize - 1) / blockSize;

        E acc = field.zero();
        for (int i = 0; i < numBlocks; i++) {
            int start = i * blockSize;
            // copyOfRange zero-pads if end exceeds message.length
            byte[] block = Arrays.copyOfRange(message, start, start + blockSize);

            E coeff = field.fromBytes(block);
            acc = field.add(field.multiply(acc, key), coeff);
        }
        return acc;
    }
}
