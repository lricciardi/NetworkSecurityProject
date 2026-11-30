// hmac.cpp - HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))
#include "hmac.h"
#include "sha256.h"

static const size_t BLOCK_SIZE = 64;  // SHA-256 block size in bytes

Bytes hmac_sha256(const Bytes& key, const Bytes& msg) {
    Bytes k = key;
    if (k.size() > BLOCK_SIZE) k = sha256(k);  // long keys get hashed first
    k.resize(BLOCK_SIZE, 0);                     // then padded with zeros

    Bytes ipad(BLOCK_SIZE), opad(BLOCK_SIZE);
    for (size_t i = 0; i < BLOCK_SIZE; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    Bytes inner = sha256(concat(ipad, msg));
    return sha256(concat(opad, inner));
}

bool constant_time_equal(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); i++) diff |= a[i] ^ b[i];
    return diff == 0;
}
