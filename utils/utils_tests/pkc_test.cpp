// Run some basic tests for our PKC system (Cramer-Shoup)
#include "../pkc.h"
#include "../utils.h"
#include <cassert>
#include <iostream>
#include <string>

static bool point_equal(const Point& p1, const Point& p2) {
	return encode_point(p1) == encode_point(p2);
}

static void test_tamper_reject(const CipherText& c, const PrivateKey& k) {
	bool rejected = false;
	try {
		(void)pkc_decrypt(c, k);
	} catch (const std::invalid_argument&) {
		rejected = true;
	}
	assert(rejected);
}

static void test_serialization_reject(const Bytes& b) {
	bool rejected = false;
	try {
		(void)deserialize(b);
	} catch (const std::invalid_argument&) {
		rejected = true;
	}
	assert(rejected);
}

int main() {
	std::cout << "Test basic encryption-decryption match\n";
	KeyPair kp = generate_keypair();
	Point message = scalar_mult(
	    mpz_class(12345),
	    G1()
	);
	CipherText encrypted = pkc_encrypt(message, kp.publicKey);
	Point decrypted = pkc_decrypt(encrypted, kp.privateKey);
	assert(point_equal(message, decrypted));
	std::cout << "PASS\n";

	std::cout << "\nTest basic serialization and deserialization\n";
	Bytes serialized = serialize(encrypted);
	CipherText deserialized = deserialize(serialized);
	Point decrypted2 = pkc_decrypt(deserialized, kp.privateKey);
	assert(point_equal(message, decrypted2));
	std::cout << "PASS\n";

	std::cout << "\nTest tampered ciphertext is rejected for decryption\n";
	CipherText tampered = encrypted;
    tampered.u1 = point_add(tampered.u1, G1());
    test_tamper_reject(tampered, kp.privateKey);
    std::cout << "u1 tamper: PASS\n";

    tampered = encrypted;
    tampered.u2 = point_add(tampered.u2, G1());
    test_tamper_reject(tampered, kp.privateKey);
    std::cout << "u2 tamper: PASS\n";

    tampered = encrypted;
    tampered.e = point_add(tampered.e, G1());
    test_tamper_reject(tampered, kp.privateKey);
    std::cout << "e tamper: PASS\n";

    tampered = encrypted;
    tampered.v = point_add(tampered.v, G1());
    test_tamper_reject(tampered, kp.privateKey);
    std::cout << "v tamper: PASS\n";

    std::cout << "\nTest tampered serialization is rejected for deserialization\n";
    Bytes malformed = serialized;
    malformed.pop_back();
    test_serialization_reject(malformed);
    std::cout << "shortened tamper: PASS\n";

    malformed = serialized;
    malformed.push_back(0x00);
    test_serialization_reject(malformed);
    std::cout << "lengthened tamper: PASS\n";

    malformed = serialized;
    malformed[0] = 0x03;
    test_serialization_reject(malformed);
    std::cout << "point encoding tamper: PASS\n";

    std::cout << "\nTest decryption fails with wrong private key\n";
    KeyPair diffKp = generate_keypair();
    test_tamper_reject(encrypted, diffKp.privateKey);
    std::cout << "decryption fails with wrong private key: PASS\n";
	return 0;
}