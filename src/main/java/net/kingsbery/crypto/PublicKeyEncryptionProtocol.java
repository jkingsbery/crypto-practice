package net.kingsbery.crypto;

public abstract class PublicKeyEncryptionProtocol<P, C> implements EncryptionProtocol<KeySet, P, C> {

    @Override
    public abstract KeySet generateKey(int bits);

    @Override
    public abstract C encrypt(KeySet key, P plaintext);

    @Override
    public abstract P decrypt(KeySet key, C cipher);
}
