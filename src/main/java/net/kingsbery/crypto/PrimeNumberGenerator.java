package net.kingsbery.crypto;

import java.security.SecureRandom;
import java.math.BigInteger;

/**
 * A simple prime number generator for learning purposes. Not intended for production use. 
 * The use of long means that the largest primes we can generate are 63 bits, which is not 
 * secure for cryptographic applications. The code is also unoptimized,
 * since the goal is to understand the underlying algorithms rather than to generate primes efficiently.
 * All references are to Katz and Lindell, Introduction to Modern Cryptography, 3rd Edition.
 */
public abstract class PrimeNumberGenerator {
    
    SecureRandom rand = new SecureRandom();

    protected abstract boolean isPrime(long l);
    
    public long getRandomPrime(int bits) {
        // default error bound: using 3 * bits^2 attempts.
        // Based on Theorem 9.32 of Katz & Lindell: for any n>1, at least
        // a 1/(3n) fraction of the n-bit integers are prime. Setting error to 3*bits^2 means
        // the probability that a prime is not chosen in all t iterations of the algorithm is 
        // at most e^(-n). Using the definition in Katz and Lindell, page 326, of a negligible function, 
        // this means the probability of failure is negligible in n.
        return getRandomPrime(bits, 3*bits*bits);
    }

    /**
     * Convenience overload selecting the largest bit size that will not overflow
     * a signed `long` (i.e. uses 63 bits, since `Long.MAX_VALUE` is 2^63-1).
     */
    public long getRandomPrime() {
        return getRandomPrime(Long.SIZE - 1);
    }

    /**
     * Note that because this returns a long, this method is not cryptographically secure in practice. It is intended
     * as a learning exercise for the author.
     * 
     * @param bits 
     * @param error
     * @return
     */
    public long getRandomPrime(int bits, int error) {
        
        for(int i = 0; i < error; i++) {
            // Generate a random number with (bits-1) random bits, then set the highest bit
            long candidate = rand.nextLong(1L << (bits - 1));
            candidate |= (1L << (bits - 1)); // Ensure the highest bit is set
            if(isPrime(candidate)) {
                return candidate;
            }
        }
        throw new RuntimeException("Exceeded attempt count");
    }


    public Modulus getRandomModulus(int bits) {
        long p = getRandomPrime(bits);
        long q = getRandomPrime(bits);
        return new Modulus(p*q, p, q);
    }

    /**
     * Generates an RSA keypair of `bits` length.
     * 
     */
    public KeySet getRandomRsaKeySet(int bits) {
        Modulus modulus = getRandomModulus(bits);
        long phi_N = (modulus.p() - 1) * (modulus.q() - 1);

        // Common choice for e... See Katz and Lindell, Section page 333, Section 9.2.4
        // 65537 has low Hamming weight
        long e = 65537; 
        long d = getInverse(phi_N, e);
        return new KeySet(modulus.length(), e, d);
    }

    protected static long getInverse(long phi_N, long e) {
        long t = 0, newT = 1;
        long r = phi_N, newR = e;
        while (newR != 0) {
            long quotient = r / newR;
            long tempT = t - quotient * newT;
            t = newT;
            newT = tempT;
            long tempR = r - quotient * newR;
            r = newR;
            newR = tempR;
        }
        if (r > 1) return 0; // No inverse exists
        if (t < 0) t += phi_N;
        return t;
    }

    /**
     * quickly determines whether {@code n} is a perfect power,
     * i.e. n = a^b with integer a>1 and b>1.  Miller–Rabin assumes
     * the input is not a perfect power, so we filter those out here.
     *
     * This helper used to live inside MillerRabinPrimeGenerator but is
     * now promoted to the outer class so it can be called from tests.
     */
    protected static boolean isPerfectPower(long n) {
        if (n < 4) return false; // 0,1,2,3 are not considered
        int maxB = 63 - Long.numberOfLeadingZeros(n);
        for (int b = 2; b <= maxB; b++) {
            long a = (long) Math.round(Math.pow(n, 1.0 / b));
            if (a < 2) continue;
            long p = 1;
            for (int i = 0; i < b; i++) {
                p *= a;
                if (p > n) break;
            }
            if (p == n) {
                return true;
            }
        }
        return false;
    }

    /**
     * A prime number generator using Algorithm 9.35 from Katz and Lindell, page 326.
     * This is a simple primality test that checks if a random base a is a witness to the compositeness of l.
     * It uses the basic Fermat primality test, which is not as strong as Miller-Rabin, but is simpler to implement and understand.
     */
    public static class Algo935PrimeGenerator extends PrimeNumberGenerator {

        SecureRandom rand = new SecureRandom();

        @Override
        protected boolean isPrime(long l) {
            return isPrime(l, (int)Math.ceil(Math.log(l)));
        }

        protected boolean isPrime(long l, int t) {
            for(int i = 0; i<t; i++){
                long a = rand.nextLong(2, l);
                long val = modExponent(a, l-1, l);
                
                if(val != 1) {
                    //System.out.println("Candidate " + l + " failed with witness " + a);
                    return false;
                }
            }
            return true;
        }

        protected long modExponent(long a, long l, long l2) {
            // Efficient modular exponentiation: a^l mod l2
            long result = 1;
            a = a % l2;
            while (l > 0) {
                if ((l & 1) == 1) {
                    result = (result * a) % l2;
                }
                a = (a * a) % l2;
                l >>= 1;
            }
            return result;
        }

    }

    public static class MillerRabinPrimeGenerator extends PrimeNumberGenerator {

        SecureRandom rand = new SecureRandom();

        @Override
        protected boolean isPrime(long l) {
            return isPrime(l, 3 * Long.SIZE);
        }

        protected boolean isPrime(long l, int t) {
            if (l < 2) return false;
            if (l == 2 || l == 3) return true;
            if (l % 2 == 0) return false;

            // reject perfect powers before running the probabilistic checks
            if (PrimeNumberGenerator.isPerfectPower(l)) {
                return false;
            }

            for (int i = 0; i < t; i++) {
                long a = rand.nextLong(2, l - 1);
                long val = modExponent(a, l - 1, l);
                // Found a witness to compositeness, so l is not prime
                if (val != 1) {
                    return false;
                }
            }
            return true;
        }

        protected long modExponent(long a, long exp, long mod) {
            // Use BigInteger to avoid overflow when multiplying large longs.
            BigInteger base = BigInteger.valueOf(a).mod(BigInteger.valueOf(mod));
            BigInteger res = base.modPow(BigInteger.valueOf(exp), BigInteger.valueOf(mod));
            return res.longValue();
        }

        /**
         * quickly determines whether {@code n} is a perfect power,
         * i.e. n = a^b with integer a>1 and b>1.  Miller–Rabin assumes
         * the input is not a perfect power, so we filter those out here.
         *
         * Based on the simple algorithm described in https://en.wikipedia.org/wiki/Perfect_power
         */
        protected static boolean isPerfectPower(long n) {
            if (n < 4) return false; // 0,1,2,3 are not considered
            // try all exponents up to log2(n)
            int maxB = 63 - Long.numberOfLeadingZeros(n); // floor(log2(n))
            for (int b = 2; b <= maxB; b++) {
                long a = (long) Math.round(Math.pow(n, 1.0 / b));
                if (a < 2) continue;
                long p = 1;
                for (int i = 0; i < b; i++) {
                    p *= a;
                    if (p > n) break;
                }
                if (p == n) {
                    return true;
                }
            }
            return false;
        }
    }


}
