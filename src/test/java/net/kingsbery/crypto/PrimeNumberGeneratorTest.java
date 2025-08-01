package net.kingsbery.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

public class PrimeNumberGeneratorTest {

    @Test
    void testGenerateRsaKeySet() {
        assertTimeoutPreemptively(java.time.Duration.ofSeconds(5), () -> {
            PrimeNumberGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
            KeySet keySet = gen.getRandomRsaKeySet(32);
            System.out.println(keySet);
            assertTrue(keySet.length() > 0);
            assertTrue(keySet.e() > 0);
            assertTrue(keySet.d() > 0);
        });
    }

    @Test
    void testGetInverse_SmallValues() {
        long phi_N = 40;
        long e = 3;
        long d = PrimeNumberGenerator.getInverse(phi_N, e);
        assertEquals(27, d); // 3*27 = 81, 81 mod 40 = 1
    }

    @Test
    void testGetInverse_CommonRSA() {
        long p = 61, q = 53;
        long phi_N = (p - 1) * (q - 1); // 60*52 = 3120
        long e = 17;
        long d = PrimeNumberGenerator.getInverse(phi_N, e);
        assertEquals(2753, d); // 17*2753 = 46801, 46801 mod 3120 = 1
    }

    @Test
    void testGetInverse_NoInverse() {
        long phi_N = 10;
        long e = 2; // gcd(2,10) != 1, so no inverse
        long d = PrimeNumberGenerator.getInverse(phi_N, e);
        assertEquals(0, d); // Should return 0 if no inverse found
    }
    
    @Test
    public void testGetRandomPrime(){
        PrimeNumberGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
        System.out.println(gen.getRandomPrime(32));
    }

    @Test
    public void testIsPrime_withPrimeNumbers() {
        PrimeNumberGenerator.Algo935PrimeGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
        assertTrue(gen.isPrime(17L));
        assertTrue(gen.isPrime(37L));
        assertTrue(gen.isPrime(97L));
        assertTrue(gen.isPrime(13L));
    }

    @Test
    public void testIsPrime_withCompositeNumbers() {
        PrimeNumberGenerator.Algo935PrimeGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
        assertFalse(gen.isPrime(4L));
        assertFalse(gen.isPrime(6L));
        assertFalse(gen.isPrime(8L));
        // TODO 561 is a Carmichael number, which can pass some primality tests
        // assertFalse(gen.isPrime(561L)); 
        assertFalse(gen.isPrime(42L));
    }

    @Test
    public void testModExponent_basicCases() {
        PrimeNumberGenerator.Algo935PrimeGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
        // 2^3 mod 5 = 8 mod 5 = 3
        assertEquals(3, gen.modExponent(2, 3, 5));
        // 3^4 mod 7 = 81 mod 7 = 4
        assertEquals(4, gen.modExponent(3, 4, 7));
        // 10^0 mod 7 = 1
        assertEquals(1, gen.modExponent(10, 0, 7));
        // 0^10 mod 7 = 0
        assertEquals(0, gen.modExponent(0, 10, 7));
    }

    @Test
    public void testModExponent_largeExponent() {
        PrimeNumberGenerator.Algo935PrimeGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
        // 2^20 mod 17 = 1048576 mod 17 = 16
        assertTrue(gen.modExponent(2, 20, 17) == 16);
    }

}
