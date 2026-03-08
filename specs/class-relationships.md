I'm creating a cryptography library for educational purposes written in Java. It is largely based off of me trying to learn from Katz and Lindell 3rd edition.

This spec will be used for creating some initial interfaces and classes. Don't worry about implementing algorithms, that will come later. For now, just leave TODO's in the implementation 

We'll start with two interfaces: EncryptionProtocol and MessageAuthenticationCodeProtocol.

EncryptionProtocol has 3 methods:
1. generateKey, which takes a number of bits. The return type should be generic, because we will have two abstract implementations of this, one that generates symmetric keys, and one that generates public-private key pairs (we already have a class for key pairs in this project, called KeySet).
2. encrypt, which takes a key and a generic type and returns a generic type representing the cipher
3. decrypt, which takes a key and a generic type (the cipher) and returns the decrypted object.

MessageAuthenticationCodeProtocol has three methods:
1. generateKey takes a number of bits and outputs a key. In this case, the return type should be a generic
2. tag takes as input a key k and a message m (again, a generic) and returns a tag (also generic)
3. verify takes as input a key (a generic) a message (a generic) and a tag (again, a generic), and returns a boolean. 

AbstractMessageAuthenticationCodeProtocol should leave generateKey and tag as unimplemented, but for verify should provide the canonical implementation for a MAC.

As I mentioned, there are two kinds of EncryptionProtocols: public and symmetric (also known as private).

Another class we'll need in this package is an SymmetricAuthenticatedEncryption class. It implements the EncryptionProtocol interface, and it has two fields that should be populated as part of the constructor, a SymmetricEncryptionProtocol and a MessageAuthenticationCodeProtocol.

Another important class we should have a class EncryptedChannel that implements PublicKeyAuthenticatedEncryption. This class will represent protocols like TLS. It has fields that are populated in its constructor of type PublicKeyAuthenticatedEncryption and SymmetricAuthenticatedEncryption.

That makes up the main interfaces and abstract classes. In a future spec, we'll start specifying implementation classes.