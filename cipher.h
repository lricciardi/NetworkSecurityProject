// cipher.h - the spot where our symmetric cipher plugs into the channel
//
// The channel doesn't care which cipher we use, it just calls encrypt/decrypt.
// Right now make_cipher() returns a placeholder that does NOTHING (plaintext on the wire),
// so the banking part could be built and tested before the real cipher was done.
//
// TODO(team): write a class like  class DESCipher : public Cipher { ... }
// (DES in CBC mode with a random IV prepended to the ciphertext is the easy option)
// and change make_cipher() in cipher.cpp to return it. Nothing else has to change.
#pragma once
#include "common.h"
#include <memory>

class Cipher {
public:
    virtual ~Cipher() = default;
    virtual Bytes encrypt(const Bytes& plaintext) = 0;
    virtual Bytes decrypt(const Bytes& ciphertext) = 0;
};

// key is 32 bytes coming from the key derivation in channel.cpp.
// use as many bytes as the cipher needs (DES only needs 8).
std::unique_ptr<Cipher> make_cipher(const Bytes& key);
