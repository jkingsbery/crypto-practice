package net.kingsbery.crypto;

public abstract class AbstractMessageAuthenticationCodeProtocol<K, M, T>
        implements MessageAuthenticationCodeProtocol<K, M, T> {

    @Override
    public abstract K generateKey(int bits);

    @Override
    public abstract T tag(K key, M message);

    /**
     * Canonical MAC verification: recompute the tag and compare to the provided one.
     */
    @Override
    public boolean verify(K key, M message, T tag) {
        T expected = this.tag(key, message);
        return expected.equals(tag);
    }
}
