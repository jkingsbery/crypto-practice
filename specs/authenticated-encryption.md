Since we now have concrete implementations of both a MAC and a basic symmetric encryption, let's fill out the details for authenticated encryption, following Katz and Lindell (K&L) 3rd edition Chapter 5.

We'll fil in the details for SymmetricAuthenticatedEncryption. We'll rely on an encrypt-then-authenticate as the default approach. 

To provide a general implementation, we'll follow Construction 5.6, for reference (and rephrasing a bit):
Assume we have a SymmetricEncryptionProtocol (sym) and a MessageAuthenticationCode (mac). Define a new private-key encryption scheme as follows:
1. generateKey - the key is the combined key calling generateKey on the two components (SymmetricEncryptionProtocol and MessageAuthenticationCode). We'll call this k_e, k_m for specifying the algorithm.
2. encrypt: on input a key (k_e, k_m) and a palintext message m (for our purposes, a message is an array of bytes, like in the other implementations), compute c = sym.encrypt(m, k_e), t = mac(c, k_m). Output ciphertext <c,t>
3. decrypt: on input a key (k_e, k_m) and a ciphertext <c,t>, check if mac.verify(c,t,k_m) is true. If yes, output sym(c, k_e). Else, throw an exception.

Finally, have a specific implementation that relies on our underlying primitives, symmetric encryption based on RC4 and a MAC based on GMAC. Write some tests showing the correctness of implementation of everything working together.