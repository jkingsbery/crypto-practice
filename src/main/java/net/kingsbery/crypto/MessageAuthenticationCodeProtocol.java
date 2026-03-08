package net.kingsbery.crypto;

public interface MessageAuthenticationCodeProtocol<K, M, T> {

    K generateKey(int bits);

    T tag(K key, M message);

    boolean verify(K key, M message, T tag);
}
