package net.kingsbery.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

public class RC4Test {

    private final RC4 rc4 = new RC4();

    @Test
    void init_producesDeterministicState() {
        // Same seed should always produce the same keystream
        RC4.State state1 = rc4.init(0x0102030405060708L, 0L);
        RC4.State state2 = rc4.init(0x0102030405060708L, 0L);
        int[] ks1 = rc4.next(state1, 16);
        int[] ks2 = rc4.next(state2, 16);
        assertArrayEquals(ks1, ks2);
    }

    @Test
    void init_differentSeedsProduceDifferentKeystreams() {
        RC4.State state1 = rc4.init(0x0102030405060708L, 0L);
        RC4.State state2 = rc4.init(0xDEADBEEFCAFEBABEL, 0L);
        int[] ks1 = rc4.next(state1, 16);
        int[] ks2 = rc4.next(state2, 16);
        boolean differs = false;
        for (int i = 0; i < 16; i++) {
            if (ks1[i] != ks2[i]) { differs = true; break; }
        }
        assertTrue(differs, "Different seeds should produce different keystreams");
    }

    @Test
    void init_ivIsIgnored() {
        // Per spec, the IV is ignored; only the seed matters
        RC4.State state1 = rc4.init(0xABCDEF1234567890L, 0L);
        RC4.State state2 = rc4.init(0xABCDEF1234567890L, 999L);
        int[] ks1 = rc4.next(state1, 16);
        int[] ks2 = rc4.next(state2, 16);
        assertArrayEquals(ks1, ks2, "IV should have no effect on output");
    }

    @Test
    void next_outputInValidByteRange() {
        RC4.State state = rc4.init(0x0102030405060708L, 0L);
        for (int iter = 0; iter < 256; iter++) {
            int val = rc4.next(state);
            assertTrue(val >= 0 && val <= 255, "Each output byte must be in [0, 255]");
        }
    }

    @Test
    void next_bulkMatchesRepeatedSingleCalls() {
        long seed = 0xFEDCBA9876543210L;
        RC4.State stateA = rc4.init(seed, 0L);
        RC4.State stateB = rc4.init(seed, 0L);

        int[] bulk = rc4.next(stateA, 32);
        int[] individual = new int[32];
        for (int i = 0; i < 32; i++) {
            individual[i] = rc4.next(stateB);
        }
        assertArrayEquals(bulk, individual, "Bulk and individual next() should agree");
    }

    @Test
    void next_zeroSeedProducesNonTrivialOutput() {
        // Even the all-zero key must produce a non-trivial (non-zero, non-identity) stream
        RC4.State state = rc4.init(0L, 0L);
        int[] ks = rc4.next(state, 16);
        boolean hasNonZero = false;
        for (int v : ks) {
            if (v != 0) { hasNonZero = true; break; }
        }
        assertTrue(hasNonZero, "Keystream from all-zero seed should not be all zeros");
    }

    @Test
    void next_stateAdvancesAcrossCalls() {
        // Consecutive calls must continue the stream, not restart it
        RC4.State stateA = rc4.init(0x1234567890ABCDEFL, 0L);
        int first = rc4.next(stateA);
        int second = rc4.next(stateA);

        RC4.State stateB = rc4.init(0x1234567890ABCDEFL, 0L);
        int[] both = rc4.next(stateB, 2);

        assertEquals(first, both[0]);
        assertEquals(second, both[1]);
    }

    @Test
    void init_SStateIsPermutation() {
        // After KSA the S array must still be a permutation of 0..255
        RC4.State state = rc4.init(0x0807060504030201L, 0L);
        boolean[] seen = new boolean[256];
        for (int v : state.S) {
            assertTrue(v >= 0 && v < 256, "S values must be in [0,255]");
            seen[v] = true;
        }
        for (int v = 0; v < 256; v++) {
            assertTrue(seen[v], "S must contain every value 0..255 exactly once");
        }
    }
}
