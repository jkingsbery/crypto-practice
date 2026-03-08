package net.kingsbery.crypto;

public class EncryptedChannel<P, C> implements PublicKeyAuthenticatedEncryption<P, C> {

    private final PublicKeyAuthenticatedEncryption<P, C> publicKeyScheme;
    private final SymmetricAuthenticatedEncryption<?, ?, P, ?, ?> symmetricScheme;

    public EncryptedChannel(
            PublicKeyAuthenticatedEncryption<P, C> publicKeyScheme,
            SymmetricAuthenticatedEncryption<?, ?, P, ?, ?> symmetricScheme) {
        this.publicKeyScheme = publicKeyScheme;
        this.symmetricScheme = symmetricScheme;
    }

    @Override
    public KeySet generateKey(int bits) {
        // TODO: implement
        throw new UnsupportedOperationException("Not yet implemented");
    }

    @Override
    public C encrypt(KeySet key, P plaintext) {
        // TODO: implement (e.g. hybrid encryption handshake as in TLS)
        throw new UnsupportedOperationException("Not yet implemented");
    }

    @Override
    public P decrypt(KeySet key, C cipher) {
        // TODO: implement
        throw new UnsupportedOperationException("Not yet implemented");
    }
}
