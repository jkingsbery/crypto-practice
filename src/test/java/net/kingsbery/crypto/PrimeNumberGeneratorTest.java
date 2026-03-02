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
    void testGetInverse_ReturnsZeroIfNoInverseFound() {
        long phi_N = 10;
        long e = 2; // gcd(2,10) != 1, so no inverse
        long d = PrimeNumberGenerator.getInverse(phi_N, e);
        assertEquals(0, d);
    }
    
    @Test
    public void testGetRandomPrime(){
        PrimeNumberGenerator gen = new PrimeNumberGenerator.Algo935PrimeGenerator();
        System.out.println(gen.getRandomPrime(32));
    }

    @Test
    public void canCreate63bitPrime() {
        PrimeNumberGenerator gen = new PrimeNumberGenerator.MillerRabinPrimeGenerator();
        gen.getRandomPrime();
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

    @Test
    public void testIsPerfectPower() {
        assertTrue(PrimeNumberGenerator.isPerfectPower(4));   // 2^2
        assertTrue(PrimeNumberGenerator.isPerfectPower(8));   // 2^3
        assertTrue(PrimeNumberGenerator.isPerfectPower(27));  // 3^3
        assertTrue(PrimeNumberGenerator.isPerfectPower(81));  // 3^4
        assertTrue(PrimeNumberGenerator.isPerfectPower(625));  // 5^4
        assertFalse(PrimeNumberGenerator.isPerfectPower(5));  // prime
        assertFalse(PrimeNumberGenerator.isPerfectPower(12)); // not a perfect power
        assertFalse(PrimeNumberGenerator.isPerfectPower(1));  // too small
    }

    @Test
    public void testMillerRabinPrimality() {
        PrimeNumberGenerator.MillerRabinPrimeGenerator gen = new PrimeNumberGenerator.MillerRabinPrimeGenerator();

        // small primes
        assertTrue(gen.isPrime(2));
        assertTrue(gen.isPrime(3));
        assertTrue(gen.isPrime(5));
        assertTrue(gen.isPrime(97));

        // some random primes
        assertTrue(gen.isPrime(7919)); // 1000th prime
        assertTrue(gen.isPrime(104729)); // 10000th prime

        // composites
        assertFalse(gen.isPrime(4));
        assertFalse(gen.isPrime(9));
        assertFalse(gen.isPrime(15));

        // perfect powers should be rejected quickly
        assertFalse(gen.isPrime(27)); // 3^3
        assertFalse(gen.isPrime(65536)); // 2^16

        // Carmichael number - Miller-Rabin should catch it
        assertFalse(gen.isPrime(561));
        assertFalse(gen.isPrime(41041));

        // edge cases
        assertFalse(gen.isPrime(0));
        assertFalse(gen.isPrime(1));
        assertFalse(gen.isPrime(-7));
    }

}
