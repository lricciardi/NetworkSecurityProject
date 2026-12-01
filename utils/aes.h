// AES
#ifndef AES_H
#define AES_H

// For AES 256
#define AES_256_KEY_SIZE 32 // 32-byte key (256 bit)
#define AES_256_BLOCK_SIZE 16 // 128 bit
#define AES_256_ROUNDS 14

#include "../utils.h"
#include <cstdint>
#include <string>

// AES-256 implementation, as defined in NIST FIPS 197
class AES : public Cipher {
	// Give test class access to some private helper functions
	friend class AES_Tester;

private:
	// key values
	Bytes key;
	Bytes subkeys[15];

	// AES constants
	// parameters converted to 4-byte word size
	int Nk = AES_256_KEY_SIZE / 4;
	int Nb = AES_256_BLOCK_SIZE / 4;
	int Nr = AES_256_ROUNDS;

	// AES tables
	static const uint8_t Sbox[16][16];
	static const uint8_t inverseSbox[16][16];

	// helper functions
	void keyExpansion();
	void addRoundKey(Bytes& state, int round);
	void subBytes(Bytes& state);
	void shiftRows(Bytes& state);
	void mixColumns(Bytes& state);
	
	void inverseSubBytes(Bytes& state);
	void inverseShiftRows(Bytes& state);
	void inverseMixColumns(Bytes& state);

	void encryptBlock(const Bytes& p, Bytes& c);
	void decryptBlock(const Bytes& c, Bytes& p);
	Bytes encryptWithIV(const Bytes& plaintext, const Bytes& IV);

public:
	// public AES functions
	AES(const Bytes& k);
	void setKey(const Bytes& k);
	Bytes encrypt(const Bytes& plaintext) override;
	Bytes decrypt(const Bytes& ciphertext) override;
};

#endif