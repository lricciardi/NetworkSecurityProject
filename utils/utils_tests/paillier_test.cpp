// Run some basic tests for Paillier PKC system

#include "../paillier.h"
#include <cassert>
#include <iostream>

using namespace Paillier;

template <typename Function>
static void expect_reject(Function&& func) {
	bool rejected = false;
	try {
		func();
	} catch (const PaillierError&) {
		rejected = true;
	}
	assert(rejected);
}

int main() {
	// small key for testing
	KeyPair kp = generate_keypair(256);
	const mpz_class& n = kp.publicKey.n;

	// encryption-decryption match
	std::cout << "Test encryption and decryption\n";
	mpz_class ms[] = {
        0,
        1,
        27,
        12345,
        n - 1
    };
    for (const mpz_class& m : ms) {
    	CipherText c = encrypt(m, kp.publicKey);
    	mpz_class decrypted = decrypt(c, kp);
    	assert(decrypted == m);
    	std::cout << "m = " << m << ": PASS\n";
    }

	// encrypting same m twice --> different c
	std::cout << "\nTest encryption is random\n";
	mpz_class m = 27;
	CipherText c1 = encrypt(m, kp.publicKey);
	CipherText c2 = encrypt(m, kp.publicKey);
	assert(c1.c != c2.c);
	std::cout << "PASS\n";

	// test homomorphic add
	std::cout << "\nTest homomorphic addition\n";
	mpz_class m1 = 100;
	mpz_class m2 = 200;
	c1 = encrypt(m1, kp.publicKey);
	c2 = encrypt(m2, kp.publicKey);
	CipherText sum = add(c1, c2, kp.publicKey);
	assert(decrypt(sum, kp) == m1 + m2);
	std::cout << "D(E(100) + E(200)) = 100 + 200: PASS\n";

	c1 = encrypt(n - 1, kp.publicKey);
	c2 = encrypt(2, kp.publicKey);
	sum = add(c1, c2, kp.publicKey);
	assert(decrypt(sum, kp) == 1);
	std::cout << "D(E(n-1) + E(2)) = n + 1 mod n = 1: PASS\n";

	// test homomorphic multiplication
	std::cout << "\nTest homomorphic multiplication\n";
	mpz_class scalar = 7;
	c1 = encrypt(m1, kp.publicKey);
	CipherText product = multiply(c1, scalar, kp.publicKey);
	assert(decrypt(product, kp) == m1 * scalar);
	std::cout << "mult by 7: PASS\n";

	product = multiply(c1, 0, kp.publicKey);
	assert(decrypt(product, kp) == 0);
	std::cout << "mult by 0: PASS\n";

	c1 = encrypt(n - 1, kp.publicKey);
	product = multiply(c1, 2, kp.publicKey);
	// 2n - 2 = n + n - 2 mod n = n - 2
	assert(decrypt(product, kp) == n - 2);
	std::cout << "mult uses mod n: PASS\n";

	// rejection tests (invalid inputs)
	std::cout << "\nTest invalid inputs\n";
	expect_reject([&]() {
        encrypt(-1, kp.publicKey);
    });
    expect_reject([&]() {
        encrypt(n, kp.publicKey);
    });
    std::cout << "invalid plaintext: PASS\n";

    CipherText bad_c;
    bad_c.c = 0;
    expect_reject([&]() {
        decrypt(bad_c, kp);
    });
    bad_c.c = n;
    expect_reject([&]() {
        decrypt(bad_c, kp);
    });
    std::cout << "invalid ciphertext: PASS\n";

    expect_reject([&]() {
        add(c1, bad_c, kp.publicKey);
    });
    std::cout << "invalid add input: PASS\n";

    expect_reject([&]() {
        multiply(c1, -1, kp.publicKey);
    });
    std::cout << "invalid mult input: PASS\n\n";

	return 0;
}