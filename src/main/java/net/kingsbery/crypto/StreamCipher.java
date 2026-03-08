package net.kingsbery.crypto;

/**
 * A pseudorandom generator (stream cipher) following K&L Section 3.6.1.
 * S is the type of the internal state.
 *
 * Each call to next() conceptually returns one bit of the pseudorandom stream,
 * represented here as an integer (0–255) for convenience with byte-oriented
 * ciphers like RC4.
 */
public interface StreamCipher<S> {

    /** Initialize the cipher with a seed key and an initialization vector. */
    S init(long seed, long iv);

    /** Return the next value from the stream and advance the state. */
    int next(S state);

    /** Return the next n values from the stream and advance the state. */
    int[] next(S state, int n);
}
