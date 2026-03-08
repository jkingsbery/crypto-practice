package net.kingsbery.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;

import org.junit.jupiter.api.Test;

/**
 * Integration tests for SymmetricAuthenticatedEncryption wiring together
 * RC4-based stream encryption and GMAC (DifferenceUniversalMAC over GF(2^128)).
 */
public class SymmetricAuthenticatedEncryptionTest {

    // Concrete instance: RC4 stream cipher + GF(2^128) MAC
    private final SymmetricAuthenticatedEncryption<Long, BigInteger, byte[], byte[], BigInteger> ae =
            new SymmetricAuthenticatedEncryption<>(
                    new UnsynchronizedStreamEncryptor<>(new RC4()),
                    new DifferenceUniversalMAC<>(new GF128()));

    private CombinedKey<Long, BigInteger> freshKey() {
        return ae.generateKey(63);
    }

    // --- roundtrip tests ---------------------------------------------------

    @Test
    void encryptDecrypt_shortMessage_roundtrips() {
        byte[] plaintext = "Hello, authenticated world!".getBytes();
        CombinedKey<Long, BigInteger> key = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct = ae.encrypt(key, plaintext);
        byte[] recovered = ae.decrypt(key, ct);
        assertArrayEquals(plaintext, recovered);
    }

    @Test
    void encryptDecrypt_emptyMessage_roundtrips() {
        byte[] plaintext = new byte[0];
        CombinedKey<Long, BigInteger> key = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct = ae.encrypt(key, plaintext);
        byte[] recovered = ae.decrypt(key, ct);
        assertArrayEquals(plaintext, recovered);
    }

    @Test
    void encryptDecrypt_largeMessage_roundtrips() {
        byte[] plaintext = new byte[4096];
        for (int i = 0; i < plaintext.length; i++) plaintext[i] = (byte) i;
        CombinedKey<Long, BigInteger> key = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct = ae.encrypt(key, plaintext);
        byte[] recovered = ae.decrypt(key, ct);
        assertArrayEquals(plaintext, recovered);
    }

    // --- tamper-detection tests --------------------------------------------

    @Test
    void decrypt_throwsOnTamperedCiphertext() {
        byte[] plaintext = "tamper me".getBytes();
        CombinedKey<Long, BigInteger> key = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct = ae.encrypt(key, plaintext);

        // Flip a bit in the ciphertext body (after the 8-byte IV)
        byte[] badCipher = ct.ciphertext().clone();
        badCipher[8] ^= 0xFF;
        TaggedCiphertext<byte[], BigInteger> tampered = new TaggedCiphertext<>(badCipher, ct.tag());

        assertThrows(IllegalArgumentException.class, () -> ae.decrypt(key, tampered));
    }

    @Test
    void decrypt_throwsOnTamperedTag() {
        byte[] plaintext = "tamper the tag".getBytes();
        CombinedKey<Long, BigInteger> key = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct = ae.encrypt(key, plaintext);

        BigInteger badTag = ct.tag().xor(BigInteger.ONE);
        TaggedCiphertext<byte[], BigInteger> tampered = new TaggedCiphertext<>(ct.ciphertext(), badTag);

        assertThrows(IllegalArgumentException.class, () -> ae.decrypt(key, tampered));
    }

    @Test
    void decrypt_throwsOnWrongKey() {
        byte[] plaintext = "wrong key".getBytes();
        CombinedKey<Long, BigInteger> key = freshKey();
        CombinedKey<Long, BigInteger> wrongKey = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct = ae.encrypt(key, plaintext);

        assertThrows(IllegalArgumentException.class, () -> ae.decrypt(wrongKey, ct));
    }

    // --- key generation tests ----------------------------------------------

    @Test
    void generateKey_producesNonNullPair() {
        CombinedKey<Long, BigInteger> key = freshKey();
        assertNotNull(key.encKey());
        assertNotNull(key.macKey());
    }

    // --- IND-CPA property --------------------------------------------------

    @Test
    void encrypt_differentCallsProduceDifferentCiphertexts() {
        byte[] plaintext = "same message".getBytes();
        CombinedKey<Long, BigInteger> key = freshKey();
        TaggedCiphertext<byte[], BigInteger> ct1 = ae.encrypt(key, plaintext);
        TaggedCiphertext<byte[], BigInteger> ct2 = ae.encrypt(key, plaintext);

        // IND-CPA: IV is randomised on every encrypt call, so ciphertexts must differ
        assertFalse(java.util.Arrays.equals(ct1.ciphertext(), ct2.ciphertext()),
                "Repeated encryption should produce distinct ciphertexts due to random IV");
    }
}
