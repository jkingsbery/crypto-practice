package net.kingsbery.crypto;

/**
 * A paired encryption key (KE) and MAC key (KM), as used by
 * SymmetricAuthenticatedEncryption following K&L Construction 5.6.
 */
public record CombinedKey<KE, KM>(KE encKey, KM macKey) {}
