package net.kingsbery.crypto;

public class SymmetricAuthenticatedEncryption<K, P, C> implements EncryptionProtocol<K, P, C> {

    private final SymmetricEncryptionProtocol<K, P, C> cipher;
    // TODO: reconcile MAC key/message type params with the encryption scheme's type params
    private final MessageAuthenticationCodeProtocol<K, P, ?> mac;

    public SymmetricAuthenticatedEncryption(
            SymmetricEncryptionProtocol<K, P, C> cipher,
            MessageAuthenticationCodeProtocol<K, P, ?> mac) {
        this.cipher = cipher;
        this.mac = mac;
    }

    @Override
    public K generateKey(int bits) {
        // TODO: implement
        throw new UnsupportedOperationException("Not yet implemented");
    }

    @Override
    public C encrypt(K key, P plaintext) {
        // TODO: implement (e.g. encrypt-then-MAC)
        throw new UnsupportedOperationException("Not yet implemented");
    }

    @Override
    public P decrypt(K key, C cipher) {
        // TODO: implement
        throw new UnsupportedOperationException("Not yet implemented");
    }
}
