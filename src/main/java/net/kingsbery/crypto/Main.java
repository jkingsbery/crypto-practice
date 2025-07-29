package net.kingsbery.crypto;

import java.security.SecureRandom;

// TODO pull out the random number generation into a separate class
public class Main {
    public static void main(String[] args) {
        RandomGeneratorTools randGenTools = new RandomGeneratorTools();

        System.out.println("Hello world!");
        System.out.println(randGenTools.getRandomPrime());
    }

    public static class RandomGeneratorTools {
        SecureRandom rand = new SecureRandom();
        //Keep it easy, start with longs
        public long getRandomPrime() {
            // TODO Auto-generated method stub
            throw new UnsupportedOperationException("Unimplemented method 'getRandomPrime'");
        }

        public long getRandomPrime(int bits, int error) {
            for(int i=0; i<error; i++){
                long candidate = rand.nextLong();
                if(isPrime(candidate)) {
                    return candidate;
                }
            }
            throw new RuntimeException("Exceeded attempt count");
        }

        /**
         * Uses the Miller-Rabin Primality Test. See Katz and Lindell, page 330 (Algorithm 9.44)
         * @param candidate
         * @return
         */
        private boolean isPrime(long candidate) {
            return isPrime(candidate, 3 * Long.SIZE);
        }

        private boolean isPrime(long candidate, int t) {
            if(candidate % 2 == 0) {
                return false;
            } else if(isPerfectPower(candidate)) {
                return false;
            } else {
                int r=0;
                int u=0;
                for(int j=1; j<t; j++){
                    int a = rand.nextInt();
                    int temp1 = power(a,u,candidate);
                    if(temp1 == 1 || temp1 == -1){
                        return false;
                    }
                    for(int i = 1; i<=r-1; i++){
                        int exponent=1;
                        int temp2 = power(a, exponent, candidate);
                        if(temp2 != -1) {
                            return false;
                        }
                    }
                }
            }
            return true;
        }

        private int power(int a, int u, long candidate) {
            // TODO Auto-generated method stub
            throw new UnsupportedOperationException("Unimplemented method 'power'");
        }

        private boolean isPerfectPower(long candidate) {
            // TODO Auto-generated method stub
            throw new UnsupportedOperationException("Unimplemented method 'isPerfectPower'");
        }

    }

    public static class Trivium {
        private static final int A_length = 93;
        private static final int B_length = 84;
        private static final int C_length = 111;

        int A[];
        int B[];
        int C[];

        public Trivium() {
            A = new int[93];
            B = new int[84];
            C = new int[111];

        }
    }
}