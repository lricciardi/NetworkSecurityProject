// Paillier
// To satisfy the homomorphic cipher requirement
// Plaintexts are integers in Zn
// Ciphertexts are integers in Z*n^2
//
// Homomorphic properties
// Additive
// D(E(m1, r1) * E(m2, r2) mod n^2) = m1 + m2 mod n
// D(E(m1, r1)*g^m2 mod n^2) = m1 + m2 mod n
//
// Scalar multiplication
// D(E(m1, r1)^k mod n^2) = km1 mod n

#ifndef PAILLIER_H
#define PAILLIER_H

#include <gmpxx.h>
#include <stdexcept>

namespace Paillier {
// key and ciphertext structs
struct PublicKey {
	mpz_class n;			// n = pq
	mpz_class g;			// we use g = n+1
	mpz_class n_squared;	// store so we only have to calculate it once
};
struct PrivateKey {
	mpz_class lambda;	// lcm(p-1, q-1)
	mpz_class mu;		// L(g^lambda mod n^2)^(-1) mod n
						// mu = lambda^(-1) for g=n+1
};
struct KeyPair {
	PublicKey publicKey;
	PrivateKey privateKey;
};
struct CipherText {
	mpz_class c;
};
struct PaillierError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// key generation
// bits = desired mod size
KeyPair generate_keypair(unsigned int bits = 2048);

// encryption and decryption
CipherText encrypt(const mpz_class&m, const PublicKey& k);
mpz_class decrypt(const CipherText& c, const KeyPair& kp);

// homomorphic operations
CipherText add(const CipherText& c1, const CipherText& c2, const PublicKey& k);
CipherText multiply(const CipherText& c, const mpz_class& scalar, const PublicKey& k);

} // namespace

#endif