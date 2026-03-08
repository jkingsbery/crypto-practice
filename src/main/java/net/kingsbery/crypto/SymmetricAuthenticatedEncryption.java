package net.kingsbery.crypto;

/**
 * Authenticated symmetric encryption following K&L Construction 5.6
 * (encrypt-then-authenticate).
 *
 * Type parameters:
 *   KE — encryption key type
 *   KM — MAC key type
 *   P  — plaintext type
 *   C  — ciphertext type (output of the underlying cipher)
 *   T  — tag type (output of the MAC)
 *
 * The composite key is CombinedKey<KE, KM> and the composite ciphertext is
 * TaggedCiphertext<C, T>.
 */
public class SymmetricAuthenticatedEncryption<KE, KM, P, C, T>
        implements EncryptionProtocol<CombinedKey<KE, KM>, P, TaggedCiphertext<C, T>> {

    private final SymmetricEncryptionProtocol<KE, P, C> cipher;
    private final MessageAuthenticationCodeProtocol<KM, C, T> mac;

    public SymmetricAuthenticatedEncryption(
            SymmetricEncryptionProtocol<KE, P, C> cipher,
            MessageAuthenticationCodeProtocol<KM, C, T> mac) {
        this.cipher = cipher;
        this.mac = mac;
    }

    /** Generates independent encryption and MAC keys using the specified bit length for each. */
    @Override
    public CombinedKey<KE, KM> generateKey(int bits) {
        return new CombinedKey<>(cipher.generateKey(bits), mac.generateKey(bits));
    }

    /**
     * Encrypts then authenticates (Construction 5.6):
     * 1. c = cipher.encrypt(k_e, m)
     * 2. t = mac.tag(k_m, c)
     * 3. output <c, t>
     */
    @Override
    public TaggedCiphertext<C, T> encrypt(CombinedKey<KE, KM> key, P plaintext) {
        C c = cipher.encrypt(key.encKey(), plaintext);
        T t = mac.tag(key.macKey(), c);
        return new TaggedCiphertext<>(c, t);
    }

    /**
     * Verifies then decrypts (Construction 5.6):
     * 1. Check mac.verify(k_m, c, t) — throws if the ciphertext has been tampered with
     * 2. output cipher.decrypt(k_e, c)
     */
    @Override
    public P decrypt(CombinedKey<KE, KM> key, TaggedCiphertext<C, T> tagged) {
        if (!mac.verify(key.macKey(), tagged.ciphertext(), tagged.tag())) {
            throw new IllegalArgumentException(
                    "MAC verification failed: ciphertext has been tampered with");
        }
        return cipher.decrypt(key.encKey(), tagged.ciphertext());
    }
}
