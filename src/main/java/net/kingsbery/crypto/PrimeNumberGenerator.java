package net.kingsbery.crypto;

import java.security.SecureRandom;

public abstract class PrimeNumberGenerator {
    
    SecureRandom rand = new SecureRandom();

    protected abstract boolean isPrime(long l);

    public long getRandomPrime(int bits) {
        return getRandomPrime(bits, 3*bits*bits);
    }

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

    public KeySet getRandomRsaKeySet(int bits) {
        Modulus modulus = getRandomModulus(bits);
        long phi_N = (modulus.p() - 1) * (modulus.q() - 1);
        long e = 65537; // Common choice for e... See Katz and Lindell, Section page 333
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
                    System.out.println("Candidate " + l + " failed with witness " + a);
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

    // TODO have this actually implement the Miller-Rabin test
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

            for (int i = 0; i < t; i++) {
                long a = rand.nextLong(2, l - 1);
                long val = modExponent(a, l - 1, l);
                if (val != 1) {
                    return false;
                }
            }
            return true;
        }

        protected long modExponent(long a, long exp, long mod) {
            long result = 1;
            a = a % mod;
            while (exp > 0) {
                if ((exp & 1) == 1) {
                    result = (result * a) % mod;
                }
                a = (a * a) % mod;
                exp >>= 1;
            }
            return result;
        }
    }


}
