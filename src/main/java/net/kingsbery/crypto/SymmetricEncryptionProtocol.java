package net.kingsbery.crypto;

public abstract class SymmetricEncryptionProtocol<K, P, C> implements EncryptionProtocol<K, P, C> {

    @Override
    public abstract K generateKey(int bits);

    @Override
    public abstract C encrypt(K key, P plaintext);

    @Override
    public abstract P decrypt(K key, C cipher);
}
