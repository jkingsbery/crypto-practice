package net.kingsbery.crypto;

/**
 * A ciphertext C bundled with its authentication tag T, as produced by
 * SymmetricAuthenticatedEncryption (encrypt-then-MAC, K&L Construction 5.6).
 */
public record TaggedCiphertext<C, T>(C ciphertext, T tag) {}
