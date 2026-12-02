// PKC system
// At grad level must defend against IND-CPA and IND-CCA
// so we choose to use Cramer-Shoup
#ifndef PKC_H
#define PKC_H

#include "ecc.h"

// Define key and ciphertext structs
struct PublicKey {
	Point C;
	Point D;
	Point H;
};

struct PrivateKey {
	mpz_class x1;
	mpz_class x2;
	mpz_class y1;
	mpz_class y2;
	mpz_class z;
};

struct KeyPair {
	PublicKey publicKey;
	PrivateKey privateKey;
};

struct CipherText {
	Point u1;	// r*G1
	Point u2;	// r*G2
	Point e;	// m + r*H
	Point v;	// r*(C + alpha*D)
};

// Functions
// Cramer-Shoup uses 2 generators
const Point& G1();
const Point& G2();

// key generation
KeyPair generate_keypair();

// encryption and decryption methods
CipherText pkc_encrypt(const Point& m, const PublicKey& k);
Point pkc_decrypt(const CipherText& c, const PrivateKey& k);

// methods to convert cipher to bytes and back
// i.e. serialize/deserialize so we can send over network
Bytes serialize(const CipherText& c);
CipherText deserialize(const Bytes& b);

#endif