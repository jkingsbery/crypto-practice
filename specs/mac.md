The next encryption primitive we're implementing is a MAC. We're going to follow a basic implementation from Katz and Lindell 3rd edition (K&L) 4.5.2. Like the other examples in this package, these implentations are for educational purposes, focusing on clarity and showing how the textbook implementation works, rather than fully optimized are production implementations.

We will define a class DifferenceUinversalMAC. It will take as its constructor a definition of a finite field. The main finite field we will worry about now is for GMAC, which is the finite field of 2^128 elements (where addition is bitwise XOR). However, we want to have some parameter representing this finite field, because we don't want DifferenceUinversalMAC to make assumptions about this.

The key generation operation is simple: choose a uniform random element from the finite field.

FOr calculating the tag, view the message m as a polynomial over the finite field, and calculate the tag by evaluating the message at the point represented by the key.

This class can extends AbstractMessageAuthenticationCodeProtocol, since it uses canonical verifiction.

The main complication here is translating the message to a polynomial. Assume the message is an array of bytes, and come up with a standard way of doing the translation.

Add tests to verify the implementation.