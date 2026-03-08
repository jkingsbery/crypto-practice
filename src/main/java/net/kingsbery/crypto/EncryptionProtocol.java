package net.kingsbery.crypto;

public interface EncryptionProtocol<K, P, C> {

    K generateKey(int bits);

    C encrypt(K key, P plaintext);

    P decrypt(K key, C cipher);
}
