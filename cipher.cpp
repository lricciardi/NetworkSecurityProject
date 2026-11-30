// cipher.cpp
#include "cipher.h"

namespace {

// PLACEHOLDER - NOT ENCRYPTION. Only here so we can test the banking messages.
class PlaceholderCipher : public Cipher {
public:
    explicit PlaceholderCipher(const Bytes& key) : key_(key) {}
    Bytes encrypt(const Bytes& plaintext) override { return plaintext; }
    Bytes decrypt(const Bytes& ciphertext) override { return ciphertext; }

private:
    Bytes key_;
};

}  // namespace

std::unique_ptr<Cipher> make_cipher(const Bytes& key) {
    // TODO(team): return std::make_unique<DESCipher>(key);
    return std::make_unique<PlaceholderCipher>(key);
}
