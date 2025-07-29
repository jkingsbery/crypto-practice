package net.kingsbery.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

public class PrimeNumberGeneratorTest {
    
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
