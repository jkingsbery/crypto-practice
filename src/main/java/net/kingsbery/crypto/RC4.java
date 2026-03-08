package net.kingsbery.crypto;

/**
 * RC4 stream cipher.
 * Based on Katz & Lindell, 3rd edition, Section 7.1.4 (p. 213).
 *
 * The initialization vector is ignored per the spec; only the seed key is used.
 * The key is derived from the low 8 bytes of the seed long, zero-padded to 16 bytes.
 *
 * All arithmetic is modulo 256.
 */
public class RC4 extends AbstractStreamCipher<RC4.State> {

    /** Mutable RC4 state: the permutation array S and indices i, j. */
    public static class State {
        final int[] S = new int[256];
        int i;
        int j;
    }

    /**
     * Key Scheduling Algorithm (KSA).
     * @param seed the cipher key (converted to a 16-byte array, big-endian, zero-padded)
     * @param iv   ignored per spec
     */
    @Override
    public State init(long seed, long iv) {
        // Convert seed (long = 8 bytes) into a 16-byte key, zero-padded in the first 8 bytes
        // Build the 256-element key schedule array from a 16-byte key.
        // The 16-byte key is: seed (big-endian, bytes 0–7) followed by 8 zero bytes.
        int[] k = new int[256];
        for (int i = 0; i < 256; i++) {
            int byteIndex = i % 16;
            if (byteIndex < 8) {
                int shift = (7 - byteIndex) * 8;
                k[i] = (int) ((seed >>> shift) & 0xFF);
            } else {
                k[i] = 0;
            }
        }

        State state = new State();
        for (int i = 0; i < 256; i++) {
            state.S[i] = i;
        }

        int j = 0;
        for (int i = 0; i < 256; i++) {
            j = (j + state.S[i] + k[i]) % 256;
            int tmp = state.S[i];
            state.S[i] = state.S[j];
            state.S[j] = tmp;
        }

        state.i = 0;
        state.j = 0;
        return state;
    }

    /**
     * Pseudo-Random Generation Algorithm (PRGA).
     * Advances the state and returns one output byte (0–255).
     */
    @Override
    public int next(State state) {
        state.i = (state.i + 1) % 256;
        state.j = (state.j + state.S[state.i]) % 256;

        int tmp = state.S[state.i];
        state.S[state.i] = state.S[state.j];
        state.S[state.j] = tmp;

        int t = (state.S[state.i] + state.S[state.j]) % 256;
        return state.S[t];
    }
}
