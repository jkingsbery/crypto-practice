package net.kingsbery.crypto;

public class Main {
    public static void main(String[] args) {
        PrimeNumberGenerator generator = new PrimeNumberGenerator.MillerRabinPrimeGenerator();

        System.out.println(generator.getRandomRsaKeySet(63));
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