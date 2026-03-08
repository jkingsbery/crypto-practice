We are going to implement (again, for educational purposes, focusing clarity rather than optimizing) the RC4 stream cipher algorithm, using the following specification based on Katz and Lindell, 3rd edition, section 7.1.4 (page 213). We are then going to use that to implement an encryption protocol.

First, we're going to define an interface for a StreamCipher.  Following K&L Section 3.6.1, we define a StreamCipher as having two methods, init and next (with next overloaded with two different signatures)
1. init takes as input a seed s and an initialization vector IV and returns a generic representing a state.
2. next takes as input a current state (which is generic, with the same return type as init). Conceptually, it returns a bit, which we'll represent as an integer for simplicity.
3. next has an overloaded form takes as input a current state and a number of bits to return. It returns an array of integers.

We should have an AbstractStreamCipher that provides a default implementation of the overloaded version of next.

Next, we define the RC4 stream cipher. The init algorithm is as follows:
Input: 16-byte key k (ignore whatever is passed in as the initialization vector)
Output: initial state (S, i, j)
All addition is modulo 256

for i=0 to 255
  S[i] :=i
  k[i] :=k[i mod 16]

j := 0
for i = 0 to 255:
  j:= j + S[i]+k[i]
  Swap S[i] and S[j]

i:=0, j:=0
return initial state (S,i,j)

The algorithm for the next operation is:
Input: Current state (S, i ,j)
Output: Output byte, updated state (S, i, j)
All addition is still modulo 256

i:=i+1
j:=j+S[i]
Swap S[i] and S[j]
t:=S[i]+S[j]
y:=S[t]
return y and (S, i, j)

Finally, we use Construction 3.31 to turn RC4 into something we can ue for encryption. Define a class UnsynchronizedStreamEncryptor that implements SymmetricEncryptionProtocol, and requires as a field (populated by constructor) a StreamCipher, with the following implementation:
1. generateKey: takes a number of bits n, and returns a key that is a uniform random number with n bits (that is, between 0 and 2^n - 1).
2. encrypt: on input of a key k and a message m, choose uniform initialization vector IV which is n bits, and output a ciphertext <IV, streamCipher.next(streamCipher.init(k, IV), bits(m)) XOR m>
3. decrypt: on input a key k and a ciphertext <IV, c>, output 
m:=streamCipher.next(streamCipher.init(k, IV), bits(c)) XOR c

One of the big decisions here is how we represent m and c. Come up with a reasonable implementation that allows for encrypting several kilobytes of data.

