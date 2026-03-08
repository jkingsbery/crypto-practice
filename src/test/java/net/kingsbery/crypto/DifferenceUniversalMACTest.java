package net.kingsbery.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;

import org.junit.jupiter.api.Test;

public class DifferenceUniversalMACTest {

    private final GF128 gf128 = new GF128();
    private final DifferenceUniversalMAC<BigInteger> mac = new DifferenceUniversalMAC<>(gf128);

    // A fixed key and a few messages used across multiple tests
    private static final BigInteger KEY =
            new BigInteger("deadbeefcafebabedeadbeefcafebabe", 16);
    private static final byte[] SHORT_MSG = "Hello, MAC!".getBytes();
    private static final byte[] LONG_MSG  = new byte[64]; // four 16-byte blocks

    static {
        for (int i = 0; i < LONG_MSG.length; i++) LONG_MSG[i] = (byte) i;
    }

    // --- tag() tests -------------------------------------------------------

    @Test
    void tag_deterministicForSameKeyAndMessage() {
        BigInteger t1 = mac.tag(KEY, SHORT_MSG);
        BigInteger t2 = mac.tag(KEY, SHORT_MSG);
        assertEquals(t1, t2);
    }

    @Test
    void tag_differentKeysProduceDifferentTags() {
        BigInteger key2 = new BigInteger("cafebabecafebabecafebabecafebabe", 16);
        // Must use a multi-block message: for a single-block message the tag equals
        // the sole coefficient regardless of key (degree-0 polynomial), so the key
        // only affects the output when the polynomial has degree >= 1.
        BigInteger t1 = mac.tag(KEY, LONG_MSG);
        BigInteger t2 = mac.tag(key2, LONG_MSG);
        assertFalse(t1.equals(t2), "Different keys should almost certainly produce different tags");
    }

    @Test
    void tag_differentMessagesProduceDifferentTags() {
        byte[] other = "Hello, MAC?".getBytes(); // differs in last byte
        BigInteger t1 = mac.tag(KEY, SHORT_MSG);
        BigInteger t2 = mac.tag(KEY, other);
        assertFalse(t1.equals(t2), "Different messages should produce different tags");
    }

    @Test
    void tag_emptyMessageReturnsZero() {
        // An empty message has no coefficients; Horner's method returns the zero element
        BigInteger t = mac.tag(KEY, new byte[0]);
        assertEquals(BigInteger.ZERO, t);
    }

    @Test
    void tag_singleBlockMessage() {
        // Exactly 16 bytes — one block, no padding needed
        byte[] msg = new byte[16];
        for (int i = 0; i < 16; i++) msg[i] = (byte) (i + 1);
        BigInteger t = mac.tag(KEY, msg);
        assertNotNull(t);
        // Expected: field.add(field.multiply(zero, KEY), fromBytes(msg)) = fromBytes(msg)
        // i.e. for a single-coefficient polynomial p(x) = c0, tag = c0 regardless of key
        BigInteger expected = gf128.fromBytes(msg);
        assertEquals(expected, t);
    }

    @Test
    void tag_multiBlockMessage() {
        BigInteger t = mac.tag(KEY, LONG_MSG);
        assertNotNull(t);
        // Result must be a valid 128-bit field element
        assertTrue(t.bitLength() <= 128);
        assertTrue(t.signum() >= 0);
    }

    @Test
    void tag_messageNotMultipleOfBlockSize() {
        // 20 bytes: one full 16-byte block + one 4-byte block (zero-padded to 16)
        byte[] msg = new byte[20];
        for (int i = 0; i < 20; i++) msg[i] = (byte) (i + 1);
        BigInteger t = mac.tag(KEY, msg);
        assertNotNull(t);

        // Manually compute expected value:
        // block0 = bytes 0-15, block1 = bytes 16-19 + 12 zero bytes
        byte[] b0 = java.util.Arrays.copyOfRange(msg, 0, 16);
        byte[] b1 = java.util.Arrays.copyOfRange(msg, 16, 32); // zero-padded
        BigInteger c0 = gf128.fromBytes(b0);
        BigInteger c1 = gf128.fromBytes(b1);
        BigInteger expected = gf128.add(gf128.multiply(c0, KEY), c1);
        assertEquals(expected, t);
    }

    // --- verify() tests ----------------------------------------------------

    @Test
    void verify_returnsTrueForCorrectTag() {
        BigInteger t = mac.tag(KEY, SHORT_MSG);
        assertTrue(mac.verify(KEY, SHORT_MSG, t));
    }

    @Test
    void verify_returnsFalseForTamperedTag() {
        BigInteger t = mac.tag(KEY, SHORT_MSG);
        BigInteger badTag = t.xor(BigInteger.ONE); // flip one bit
        assertFalse(mac.verify(KEY, SHORT_MSG, badTag));
    }

    @Test
    void verify_returnsFalseForTamperedMessage() {
        BigInteger t = mac.tag(KEY, SHORT_MSG);
        byte[] tampered = SHORT_MSG.clone();
        tampered[0] ^= 0xFF;
        assertFalse(mac.verify(KEY, tampered, t));
    }

    @Test
    void verify_returnsFalseForWrongKey() {
        // Must use a multi-block message — same reason as tag_differentKeysProduceDifferentTags.
        BigInteger t = mac.tag(KEY, LONG_MSG);
        BigInteger wrongKey = KEY.xor(BigInteger.ONE);
        assertFalse(mac.verify(wrongKey, LONG_MSG, t));
    }

    // --- generateKey() tests -----------------------------------------------

    @Test
    void generateKey_returnsNonNullElement() {
        BigInteger key = mac.generateKey(128);
        assertNotNull(key);
    }

    @Test
    void generateKey_returnsValidFieldElement() {
        BigInteger key = mac.generateKey(128);
        assertTrue(key.signum() >= 0);
        assertTrue(key.bitLength() <= 128);
    }

    @Test
    void generateKey_isRandomised() {
        BigInteger k1 = mac.generateKey(128);
        BigInteger k2 = mac.generateKey(128);
        // Astronomically unlikely to collide for a 128-bit field
        assertFalse(k1.equals(k2), "Two independently generated keys should differ");
    }
}
