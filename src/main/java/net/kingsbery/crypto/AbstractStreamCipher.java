package net.kingsbery.crypto;

/**
 * Provides a default implementation of the bulk next() method in terms of the
 * single-step next().
 */
public abstract class AbstractStreamCipher<S> implements StreamCipher<S> {

    @Override
    public int[] next(S state, int n) {
        int[] result = new int[n];
        for (int i = 0; i < n; i++) {
            result[i] = next(state);
        }
        return result;
    }
}
