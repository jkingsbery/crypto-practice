package net.kingsbery.crypto;

public record KeySet(long length, long e, long d) {

    public KeySet(long length, long e, long d) {
        this.length = length;
        this.e = e;
        this.d = d;
    }

}
