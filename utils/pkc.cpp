// PKC system
// At grad level must defend against IND-CPA and IND-CCA
// so we choose to use Cramer-Shoup

#include "pkc.h"
#include "utils.h"
#include <stdexcept>

// x mod curve order n
static mpz_class mod_n(const mpz_class& x) {
	mpz_class result;
	mpz_mod(result.get_mpz_t(), x.get_mpz_t(), curve_n().get_mpz_t());
	return result;
}

// get random nonzero value in [1, n-1]
static mpz_class random_in_n() {
	while (true) {
		Bytes b = random_bytes(32);
		mpz_class k = bytes_to_int(b);

		// skip values not in desired range and try again
		// this ensures no statistical bias in k, unlike
		// if we were to do k % n
		if (k > 0 && k < curve_n()) {
			return k;
		}
	}
}

// Cramer-Shoup hash function to get alpha
// alpha = H(u1 || u2 || e) mod n
static mpz_class alpha(
	const Point& u1, const Point& u2, const Point& e) {
	Bytes input = to_bytes("Cramer-Shoup-alpha");
	input = concat(input, encode_point(u1));
	input = concat(input, encode_point(u2));
	input = concat(input, encode_point(e));

	Bytes hashed = sha256(input);
	return mod_n(bytes_to_int(hashed));
}

// Generators
const Point& G1() {
	return curve_G();
}
const Point& G2() {
	// get another point on curve with unknown relation
	// to G1
	static const Point g2 = bytes_to_curve(to_bytes("Cramer-Shoup-G2"));
	return g2;
}

// key generation
KeyPair generate_keypair() {
	// private key: 
	// get random x1, x2, y1, y2, z
	KeyPair kp;
	kp.privateKey.x1 = random_in_n();
	kp.privateKey.x2 = random_in_n();
	kp.privateKey.y1 = random_in_n();
	kp.privateKey.y2 = random_in_n();
	kp.privateKey.z = random_in_n();

	// public key:
	// compute c, d, h
	// c = g1^x1*g2^x2 = g1*x1 + g2*x2 in ECC
	kp.publicKey.C = point_add(
		scalar_mult(kp.privateKey.x1, G1()),
		scalar_mult(kp.privateKey.x2, G2())
	);
	// d = g1^y1*g2^y2 = g1*y1 + g2*y2
	kp.publicKey.D = point_add(
		scalar_mult(kp.privateKey.y1, G1()),
		scalar_mult(kp.privateKey.y2, G2())
	);
	// h = z^g1 = z*g1
	kp.publicKey.H = scalar_mult(kp.privateKey.z, G1());

	return kp;
}

// encryption and decryption methods
CipherText pkc_encrypt(const Point& m, const PublicKey& k) {
	if (!on_curve(m) || !on_curve(k.C) || !on_curve(k.D) || 
		!on_curve(k.H) || k.H.infinity) {
		throw std::invalid_argument("Invalid message or public key");
	}

	// C = (u1, u2, e, v)
	CipherText c;

	// choose random r
	mpz_class r = random_in_n();

	// get u1, u2, e, alpha, v
	// u1 = g1^r
	c.u1 = scalar_mult(r, G1());
	// u2 = g2^r
	c.u2 = scalar_mult(r, G2());
	// e = h^r*m
	c.e = point_add(scalar_mult(r, k.H), m);
	// v = c^r*d^{r*alpha}
	c.v = point_add(
		scalar_mult(r, k.C),
		scalar_mult(mod_n(r*alpha(c.u1, c.u2, c.e)), k.D)
	);

	return c;
}

static bool point_equal(const Point& p1, const Point& p2) {
	if (p1.infinity || p2.infinity) {
		return p1.infinity == p2.infinity;
	}
	return p1.x == p2.x && p1.y == p2.y;
}

Point pkc_decrypt(const CipherText& c, const PrivateKey& k) {
	// validate inputs
	if (!on_curve(c.u1) || !on_curve(c.u2) || !on_curve(c.e) || 
		!on_curve(c.v) || c.u1.infinity || c.u2.infinity) {
		throw std::invalid_argument("Invalid ciphertext");
	}
	if (k.x1 <= 0 || k.x1 >= curve_n() ||
		k.x2 <= 0 || k.x2 >= curve_n() ||
		k.y1 <= 0 || k.y1 >= curve_n() ||
		k.y2 <= 0 || k.y2 >= curve_n() ||
		k.z <= 0 || k.z >= curve_n()) {
		throw std::invalid_argument("Invalid private key");
	}

	// compute alpha = H(u1, u2, e)
	mpz_class a = alpha(c.u1, c.u2, c.e);

	// check if valid
	// u1^{x1 + y1*alpha} * u2^{x2 + y2*alpha} = v holds
	Point expected_v = point_add(
		scalar_mult(mod_n(k.x1 + a*k.y1), c.u1),
		scalar_mult(mod_n(k.x2 + a*k.y2), c.u2)
	);
	if (!point_equal(expected_v, c.v)) {
		throw std::invalid_argument("Invalid ciphertext");
	}

	// m = e / u1^z
	// to negate point: nP = 0, so (n-1)P = nP - P = -P
	Point m = point_add(
		c.e,
		scalar_mult(curve_n()-1, scalar_mult(k.z, c.u1))
	);
	return m;
}

// methods to convert cipher to bytes and back
// i.e. serialize/deserialize so we can send over network
Bytes serialize(const CipherText& c) {
	Bytes out = encode_point(c.u1);
	out = concat(out, encode_point(c.u2));
	out = concat(out, encode_point(c.e));
	out = concat(out, encode_point(c.v));
	return out;
}

// helper for deserialization
// reads point from bytes at the given offset, updates offset
static Point read_point(const Bytes& b, size_t& offset) {
	if (offset >= b.size()) {
		throw std::invalid_argument("Bad offset");
	}

	size_t enc_len;
	if (b[offset] == 0x00) {
		// point at infinity
		enc_len = 1;
	} else if (b[offset] == 0x04) {
		enc_len = 65;
	} else {
		throw std::invalid_argument("Bad point encoding");
	}

	if (offset + enc_len > b.size()) {
		throw std::invalid_argument("Bad ciphertext length");
	}

	Bytes encoded(b.begin() + offset, b.begin() + offset + enc_len);
	offset += enc_len;
	return decode_point(encoded);
}

CipherText deserialize(const Bytes& b) {
	CipherText c;
	size_t offset = 0;
	c.u1 = read_point(b, offset);
	c.u2 = read_point(b, offset);
	c.e = read_point(b, offset);
	c.v = read_point(b, offset);

	if (offset != b.size()) {
		// extra bytes
		throw std::invalid_argument("Bad ciphertext length");
	}

	return c;
}