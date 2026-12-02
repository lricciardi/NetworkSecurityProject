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

#include "paillier.h"
#include "utils.h"
#include <cstddef>

namespace Paillier {

// Helper functions
namespace {
mpz_class bytes_to_int(const Bytes& b) {
    mpz_class r = 0;
    if (!b.empty()) mpz_import(r.get_mpz_t(), b.size(), 1, 1, 1, 0, b.data());
    return r;
}

// generate random odd value with "bits" bits
mpz_class random_odd(unsigned int bits) {
	size_t num_bytes = (bits + 7) / 8;
	Bytes bytes = random_bytes(num_bytes);
	mpz_class val = bytes_to_int(bytes);

	// make it "bits" length via mod with 2^bits and setbit on largest bit
	mpz_fdiv_r_2exp(val.get_mpz_t(), val.get_mpz_t(), bits);
	mpz_setbit(val.get_mpz_t(), bits - 1);

	// make sure it is odd by setting least significant bit to 1
	mpz_setbit(val.get_mpz_t(), 0);

	return val;
}

// generate probable prime with "bits" bits
mpz_class generate_prime(unsigned int bits) {
	while (true) {
		mpz_class val = random_odd(bits);

		// use 50 reps for low false positive rate
		if (mpz_probab_prime_p(val.get_mpz_t(), 50) > 0) {
			return val;
		}
	}
}

// generate uniformly distributed random int r in Z*n
mpz_class random_in_Zn_star(const mpz_class& n) {
	const size_t bits = mpz_sizeinbase(n.get_mpz_t(), 2);
	const size_t num_bytes = (bits + 7) / 8;

	while (true) {
		Bytes bytes = random_bytes(num_bytes);
		mpz_class r = bytes_to_int(bytes);
		mpz_fdiv_r_2exp(r.get_mpz_t(), r.get_mpz_t(), bits);

		// need 1 <= r < n and gcd(r, n) = 1
		if (r == 0 || r >= n) {
			// skip and try again
			continue;
		}
		mpz_class gcd;
		mpz_gcd(gcd.get_mpz_t(), r.get_mpz_t(), n.get_mpz_t());
		if (gcd == 1) {
			return r;
		}
	}
}

// L(u) = (u-1) / n
// valid decryption expects u-1 mod n = 0 mod n (so division works)
mpz_class L(const mpz_class& u, const mpz_class& n) {
	if (u < 1 || (u-1) % n != 0) {
		throw PaillierError("Invalid input");
	}
	return (u - 1) / n;
}

bool valid_public_key(const PublicKey& k) {
	// valid n, n^2, and this implementation should use g = n+1
	if (k.n <= 2 || k.n_squared != k.n * k.n || k.g != k.n + 1) {
		return false;
	}
	return true;
}

// ciphertext is element of Z*n^2
bool valid_ciphertext(const CipherText& c, const PublicKey& k) {
	if (c.c <= 0 || c.c >= k.n_squared) {
		return false;
	}

	// valid c should be relatively prime to n
	mpz_class gcd;
	mpz_gcd(gcd.get_mpz_t(), c.c.get_mpz_t(), k.n.get_mpz_t());
	if (gcd != 1) {
		return false;
	}
	return true;
}

} // namespace

// Public functions

// key generation
// bits = desired mod size
KeyPair generate_keypair(unsigned int bits) {
	if (bits < 16) {
		throw PaillierError("Modulus size must be at least 16 bits");
	}

	const unsigned int p_bits = bits / 2;
	const unsigned int q_bits = bits - p_bits;
	mpz_class p, q, n, lambda, mu;

	while (true) {
		// prime p, q, p != q
		p = generate_prime(p_bits);
		q = generate_prime(q_bits);
		while (p == q) {
			q = generate_prime(q_bits);
		}

		// n = pq
		n = p * q;
		if (mpz_sizeinbase(n.get_mpz_t(), 2) != bits) {
			continue;
		}

		// lambda = lcm(p-1, q-1)
		mpz_class p_1 = p - 1;
		mpz_class q_1 = q - 1;
		mpz_lcm(lambda.get_mpz_t(), p_1.get_mpz_t(), q_1.get_mpz_t());

		// mu = lambda^(-1) mod n
		if (mpz_invert(mu.get_mpz_t(), lambda.get_mpz_t(), n.get_mpz_t()) == 0) {
			// inverse doesn't exist, get new p, q
			continue;
		}
		break;
	}

	KeyPair kp;

	// public key
	kp.publicKey.n = n;
	kp.publicKey.g = n+1;	// we choose g = n+1
	kp.publicKey.n_squared = n*n;

	// private key
	kp.privateKey.lambda = lambda;
	kp.privateKey.mu = mu;

	return kp;
}

// encryption and decryption
CipherText encrypt(const mpz_class&m, const PublicKey& k) {
	if (!valid_public_key(k)) {
		throw PaillierError("Invalid public key");
	}

	if (m < 0 || m >= k.n) {
		throw PaillierError("Plaintext not in Zn");
	}

	// generate r
	mpz_class r = random_in_Zn_star(k.n);

	// c = g^m*r^n mod n^2
	mpz_class gm, rn;
	mpz_powm(gm.get_mpz_t(), k.g.get_mpz_t(), m.get_mpz_t(), k.n_squared.get_mpz_t());
	mpz_powm(rn.get_mpz_t(), r.get_mpz_t(), k.n.get_mpz_t(), k.n_squared.get_mpz_t());

	CipherText c;
	mpz_mul(c.c.get_mpz_t(), gm.get_mpz_t(), rn.get_mpz_t());
	mpz_mod(c.c.get_mpz_t(), c.c.get_mpz_t(), k.n_squared.get_mpz_t());

	return c;
}

mpz_class decrypt(const CipherText& c, const KeyPair& kp) {
	// validate ciphertext, keys
	const PublicKey& publicKey = kp.publicKey;
	const PrivateKey& privateKey = kp.privateKey;
	if (!valid_public_key(publicKey)) {
		throw PaillierError("Invalid public key");
	}
	if (!valid_ciphertext(c, publicKey)) {
		throw PaillierError("Invalid ciphertext");
	}
	if (privateKey.lambda <= 0 || privateKey.mu <= 0 || privateKey.mu >= publicKey.n || 
		(privateKey.lambda * privateKey.mu) % publicKey.n != 1) {
		throw PaillierError("Invalid private key");
	}

	// u = c^lambda mod n^2
	mpz_class u;
	mpz_powm(u.get_mpz_t(), c.c.get_mpz_t(), privateKey.lambda.get_mpz_t(), publicKey.n_squared.get_mpz_t());

	// m = L(u)*mu mod n
	mpz_class Lu = L(u, publicKey.n);
	mpz_class m;
	mpz_mul(m.get_mpz_t(), Lu.get_mpz_t(), privateKey.mu.get_mpz_t());
	mpz_mod(m.get_mpz_t(), m.get_mpz_t(), publicKey.n.get_mpz_t());
	return m;
}

// homomorphic operations
CipherText add(const CipherText& c1, const CipherText& c2, const PublicKey& k) {
	if (!valid_public_key(k)) {
		throw PaillierError("Invalid public key");
	}
	if (!valid_ciphertext(c1, k) || !valid_ciphertext(c2, k)) {
		throw PaillierError("Invalid ciphertext");
	}

	// c1 * c2 mod n^2
	CipherText result;
	mpz_mul(result.c.get_mpz_t(), c1.c.get_mpz_t(), c2.c.get_mpz_t());
	mpz_mod(result.c.get_mpz_t(), result.c.get_mpz_t(), k.n_squared.get_mpz_t());
	return result;
}

CipherText multiply(const CipherText& c, const mpz_class& scalar, const PublicKey& k) {
	if (!valid_public_key(k)) {
		throw PaillierError("Invalid public key");
	}
	if (!valid_ciphertext(c, k)) {
		throw PaillierError("Invalid ciphertext");
	}
	if (scalar < 0) {
		throw PaillierError("Must have non-negative scalar");
	}

	// c^scalar mod n^2
	CipherText result;
	mpz_powm(result.c.get_mpz_t(), c.c.get_mpz_t(), scalar.get_mpz_t(), k.n_squared.get_mpz_t());
	return result;
}

} // namespace