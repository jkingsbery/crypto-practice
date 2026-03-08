package net.kingsbery.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

public class UnsynchronizedStreamEncryptorTest {

    private final UnsynchronizedStreamEncryptor<RC4.State> encryptor =
            new UnsynchronizedStreamEncryptor<>(new RC4());

    @Test
    void encryptDecrypt_shortMessage_roundtrips() {
        byte[] plaintext = "Hello, RC4!".getBytes();
        Long key = 0x0102030405060708L;
        byte[] ciphertext = encryptor.encrypt(key, plaintext);
        byte[] recovered = encryptor.decrypt(key, ciphertext);
        assertArrayEquals(plaintext, recovered);
    }

    @Test
    void encryptDecrypt_emptyMessage_roundtrips() {
        byte[] plaintext = new byte[0];
        Long key = 0xDEADBEEFCAFEBABEL;
        byte[] ciphertext = encryptor.encrypt(key, plaintext);
        byte[] recovered = encryptor.decrypt(key, ciphertext);
        assertArrayEquals(plaintext, recovered);
    }

    @Test
    void encryptDecrypt_largeMessage_roundtrips() {
        byte[] plaintext = new byte[4096];
        for (int i = 0; i < plaintext.length; i++) {
            plaintext[i] = (byte) (i % 256);
        }
        Long key = 0xFEDCBA9876543210L;
        byte[] ciphertext = encryptor.encrypt(key, plaintext);
        byte[] recovered = encryptor.decrypt(key, ciphertext);
        assertArrayEquals(plaintext, recovered);
    }

    @Test
    void encrypt_ciphertextLengthIsPlaintextLengthPlusEight() {
        // Ciphertext = 8-byte IV + encrypted data
        byte[] plaintext = new byte[100];
        Long key = 0x1234567890ABCDEFL;
        byte[] ciphertext = encryptor.encrypt(key, plaintext);
        assertEquals(108, ciphertext.length);
    }

    @Test
    void encrypt_ciphertextDiffersFromPlaintext() {
        byte[] plaintext = new byte[32];
        Arrays.fill(plaintext, (byte) 0xAB);
        Long key = 0x0102030405060708L;
        byte[] ciphertext = encryptor.encrypt(key, plaintext);
        // Encrypted data (bytes 8 onward) should not equal the plaintext
        byte[] encryptedPart = Arrays.copyOfRange(ciphertext, 8, ciphertext.length);
        assertFalse(Arrays.equals(encryptedPart, plaintext),
                "Ciphertext data should differ from plaintext");
    }

    @Test
    void encrypt_differentKeysProduceDifferentCiphertexts() {
        byte[] plaintext = "same message".getBytes();
        // Force the same IV by using separate encryptors — since IV is random we
        // instead just verify that decrypting with the wrong key gives wrong output
        Long key1 = 0xAAAAAAAAAAAAAAAAL;
        Long key2 = 0x5555555555555555L;
        byte[] ct1 = encryptor.encrypt(key1, plaintext);
        // Decrypt ct1 with key2: result should NOT match plaintext
        byte[] wrongDecrypt = encryptor.decrypt(key2, ct1);
        assertFalse(Arrays.equals(plaintext, wrongDecrypt),
                "Decrypting with the wrong key should not recover the plaintext");
    }

    @Test
    void encrypt_sameKeyProducesRandomisedCiphertexts() {
        // Two encryptions of the same message should produce different ciphertexts
        // because the IV is chosen at random each time
        byte[] plaintext = "determinism test".getBytes();
        Long key = 0x0102030405060708L;
        byte[] ct1 = encryptor.encrypt(key, plaintext);
        byte[] ct2 = encryptor.encrypt(key, plaintext);
        assertFalse(Arrays.equals(ct1, ct2),
                "Repeated encryption of the same message should yield different ciphertexts");
    }

    @Test
    void generateKey_respectsBitLength() {
        for (int bits = 1; bits <= 32; bits++) {
            Long key = encryptor.generateKey(bits);
            long maxVal = (1L << bits) - 1L;
            assertTrue(key >= 0 && key <= maxVal,
                    "Generated key must fit in " + bits + " bits");
        }
    }
}
