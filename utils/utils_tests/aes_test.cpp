// Test AES class on both single-block encryption/decryption and CBC
#include "../aes.h"
#include "../utils.h"
#include <cassert>
#include <iostream>
#include <string>

// Class declared friend by AES so it can have access to the block
// encrypt/decrypt methods and CBC encryption with a fixed IV.
class AES_Tester {
public:
	static Bytes encryptBlock(AES& aes, const Bytes& block) {
		Bytes c;
		aes.encryptBlock(block, c);
		return c;
	}
	static Bytes decryptBlock(AES& aes, const Bytes& block) {
		Bytes p;
		aes.decryptBlock(block, p);
		return p;
	}
	static Bytes encryptWithIV(AES& aes, const Bytes& p, const Bytes& iv) {
		return aes.encryptWithIV(p, iv);
	}
};

template <typename Function>
static void expect_reject(Function&& func) {
	bool rejected = false;
	try {
		func();
	} catch (const std::invalid_argument&) {
		rejected = true;
	}
	assert(rejected);
}

int main() {
	// test block encryption and decryption
	std::cout << "Test AES-256 known-answer blocks\n";
	
	Bytes plaintext = from_hex("00000000000000000000000000000000");
	Bytes key = from_hex("8000000000000000000000000000000000000000000000000000000000000000");
	Bytes expected_cipher = from_hex("e35a6dcb19b201a01ebcfa8aa22b5759");
	AES aes(key);
	Bytes actual_cipher = AES_Tester::encryptBlock(aes, plaintext);
	assert(expected_cipher == actual_cipher);
	std::cout << "Encryption: PASS\n";

	Bytes actual_plaintext = AES_Tester::decryptBlock(aes, actual_cipher);
	assert(plaintext == actual_plaintext);
	std::cout << "Decryption: PASS\n";

	key = from_hex("ffc0000000000000000000000000000000000000000000000000000000000000");
	expected_cipher = from_hex("a3f599d63a82a968c33fe26590745970");
	aes.setKey(key);
	actual_cipher = AES_Tester::encryptBlock(aes, plaintext);
	assert(expected_cipher == actual_cipher);
	std::cout << "Encryption: PASS\n";

	actual_plaintext = AES_Tester::decryptBlock(aes, actual_cipher);
	assert(plaintext == actual_plaintext);
	std::cout << "Decryption: PASS\n";

	// test invalid block sizes
	std::cout << "\nTest invalid AES block sizes\n";
	expect_reject([&]() {
        AES_Tester::encryptBlock(aes, Bytes(15, 0));
    });
    expect_reject([&]() {
        AES_Tester::encryptBlock(aes, Bytes(17, 0));
    });
    expect_reject([&]() {
        AES_Tester::decryptBlock(aes, Bytes(15, 0));
    });
    expect_reject([&]() {
        AES_Tester::decryptBlock(aes, Bytes(17, 0));
    });
    std::cout << "PASS\n";

	// Test CBC encryption and decryption using NIST AES-256
	// known answer vector (F.2.5: CBC-AES256.Encrypt block 1 and 2)
	std::cout << "\nTest CBC with known-answer vector\n";
	key = from_hex(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
    );
    Bytes iv = from_hex("000102030405060708090a0b0c0d0e0f");
    plaintext = from_hex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
    );
    aes.setKey(key);
    Bytes cbc_ciphertext = AES_Tester::encryptWithIV(aes, plaintext, iv);

    // The first 16 bytes of the output should be the IV
    assert(Bytes(cbc_ciphertext.begin(), cbc_ciphertext.begin() + 16) == iv);

    // Check the encrypted blocks
    Bytes expected_c1 = from_hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6");
    Bytes expected_c2 = from_hex("9cfc4e967edb808d679f777bc6702c7d");
    assert(Bytes(cbc_ciphertext.begin() + 16, cbc_ciphertext.begin() + 32) == expected_c1);
    assert(Bytes(cbc_ciphertext.begin() + 32, cbc_ciphertext.begin() + 48) == expected_c2);

    // PKCS#7 adds another complete block because the plaintext was
    // already a multiple of the AES block size
    assert(cbc_ciphertext.size() == 64);

    Bytes cbc_plaintext = aes.decrypt(cbc_ciphertext);
    assert(cbc_plaintext == plaintext);
    std::cout << "PASS\n";

    // other CBC tests
    std::cout << "\nTest CBC with different plaintext lengths\n";
    const size_t test_lengths[] = {0, 1, 15, 16, 17, 31, 32, 33, 100};
    for (size_t len : test_lengths) {
        Bytes p(len);
        for (size_t i = 0; i < len; i++) {
            p[i] = static_cast<uint8_t>(i & 0xff);
        }

        Bytes encrypted = AES_Tester::encryptWithIV(aes, p, iv);
        Bytes decrypted = aes.decrypt(encrypted);
        assert(decrypted == p);

        // IV plus at least one encrypted block
        assert(encrypted.size() >= 2 * AES_256_BLOCK_SIZE);
        assert(encrypted.size() % AES_256_BLOCK_SIZE == 0);
    }
    std::cout << "PASS\n";

    std::cout << "\nTest CBC encryption with random IV\n";
    plaintext = from_hex("00112233445566778899aabbccddeeff");
    Bytes random_iv_ciphertext = aes.encrypt(plaintext);

    assert(random_iv_ciphertext.size() >= 2 * AES_256_BLOCK_SIZE);
    assert(random_iv_ciphertext.size() % AES_256_BLOCK_SIZE == 0);

    actual_plaintext = aes.decrypt(random_iv_ciphertext);
    assert(actual_plaintext == plaintext);
    std::cout << "PASS\n";

    // Test malformed ciphertext lengths
    std::cout << "\nTest invalid CBC ciphertext lengths\n";
    expect_reject([&]() {
        (void)aes.decrypt(Bytes{});
    });
    expect_reject([&]() {
        (void)aes.decrypt(Bytes(16, 0));
    });
    expect_reject([&]() {
        (void)aes.decrypt(Bytes(17, 0));
    });
    expect_reject([&]() {
        (void)aes.decrypt(Bytes(31, 0));
    });
    expect_reject([&]() {
        (void)aes.decrypt(Bytes(33, 0));
    });
    std::cout << "PASS\n";

    // Test invalid PKCS#7 padding
    std::cout << "\nTest invalid PKCS#7 padding\n";

    // Construct a ciphertext that decrypts to a plaintext block whose final
    // byte is zero, which is never valid PKCS#7 padding
    iv = from_hex("000102030405060708090a0b0c0d0e0f");

    Bytes bad_plaintext(AES_256_BLOCK_SIZE, 0x42);
    bad_plaintext.back() = 0x00;

    // CBC decryption computes D(C1) XOR IV
    // so (bad_plaintext XOR IV) = ciphertext that 
    // decrypts to bad_plaintext
    Bytes block_to_encrypt = bad_plaintext;
    for (size_t i = 0; i < AES_256_BLOCK_SIZE; i++) {
        block_to_encrypt[i] ^= iv[i];
    }
    Bytes encrypted_bad_block = AES_Tester::encryptBlock(aes, block_to_encrypt);

    Bytes bad_padding_ciphertext = iv;
    bad_padding_ciphertext.insert(
        bad_padding_ciphertext.end(),
        encrypted_bad_block.begin(),
        encrypted_bad_block.end()
    );

    expect_reject([&]() {
        (void)aes.decrypt(bad_padding_ciphertext);
    });
    std::cout << "PASS\n";

    // Test invalid key sizes
    std::cout << "\nTest invalid AES key sizes\n";
    expect_reject([&]() {
        AES invalid_aes(Bytes(16, 0));
    });
    expect_reject([&]() {
        AES invalid_aes(Bytes(31, 0));
    });
    expect_reject([&]() {
        aes.setKey(Bytes(33, 0));
    });
    std::cout << "PASS\n\n";
	return 0;
}