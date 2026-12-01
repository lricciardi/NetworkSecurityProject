// Test AES class on both single-block encryption/decryption and CBC
#include "../aes.h"
#include "../../utils.h" // TODO: move utils.cpp and utils.h into utils folder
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

	// test CBC encryption and decryption
	// todo

	// test invalid inputs for decryption are thrown
	// todo
	return 0;
}