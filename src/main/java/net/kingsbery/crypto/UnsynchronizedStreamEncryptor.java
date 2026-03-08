package net.kingsbery.crypto;

import java.security.SecureRandom;

/**
 * Stream-cipher-based symmetric encryption following Construction 3.31
 * (Katz & Lindell, 3rd ed.).
 *
 * Type parameters:
 *   K = Long  (the symmetric key; limits key size to 63 bits)
 *   P = byte[] (plaintext)
 *   C = byte[] (ciphertext: first 8 bytes are the IV, remainder is the encrypted data)
 *
 * "bits(m)" in the spec is interpreted as m.length bytes, matching RC4's byte-oriented output.
 */
public class UnsynchronizedStreamEncryptor<S> extends SymmetricEncryptionProtocol<Long, byte[], byte[]> {

    private final StreamCipher<S> streamCipher;
    private final SecureRandom random = new SecureRandom();

    public UnsynchronizedStreamEncryptor(StreamCipher<S> streamCipher) {
        this.streamCipher = streamCipher;
    }

    /** Returns a uniform random key with the given number of bits (max 63). */
    @Override
    public Long generateKey(int bits) {
        long mask = (bits >= 63) ? Long.MAX_VALUE : (1L << bits) - 1L;
        return random.nextLong() & mask;
    }

    /**
     * Encrypts plaintext under key k.
     * Chooses a random IV, generates a keystream, and XORs with the plaintext.
     * Output format: [8-byte IV (big-endian)] [ciphertext bytes]
     */
    @Override
    public byte[] encrypt(Long key, byte[] plaintext) {
        long iv = random.nextLong();
        int[] keystream = streamCipher.next(streamCipher.init(key, iv), plaintext.length);

        byte[] ciphertext = new byte[8 + plaintext.length];
        writeLong(ciphertext, 0, iv);
        for (int i = 0; i < plaintext.length; i++) {
            ciphertext[8 + i] = (byte) (keystream[i] ^ (plaintext[i] & 0xFF));
        }
        return ciphertext;
    }

    /**
     * Decrypts a ciphertext produced by encrypt().
     * Reads the IV from the first 8 bytes, regenerates the keystream, and XORs to recover plaintext.
     */
    @Override
    public byte[] decrypt(Long key, byte[] cipher) {
        long iv = readLong(cipher, 0);
        int dataLen = cipher.length - 8;
        int[] keystream = streamCipher.next(streamCipher.init(key, iv), dataLen);

        byte[] plaintext = new byte[dataLen];
        for (int i = 0; i < dataLen; i++) {
            plaintext[i] = (byte) (keystream[i] ^ (cipher[8 + i] & 0xFF));
        }
        return plaintext;
    }

    private static void writeLong(byte[] buf, int offset, long value) {
        for (int i = 7; i >= 0; i--) {
            buf[offset + i] = (byte) (value & 0xFF);
            value >>>= 8;
        }
    }

    private static long readLong(byte[] buf, int offset) {
        long value = 0;
        for (int i = 0; i < 8; i++) {
            value = (value << 8) | (buf[offset + i] & 0xFF);
        }
        return value;
    }
}
