#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept>
#include <memory>

// ===== common =====
// small shared helpers used everywhere

using Bytes = std::vector<uint8_t>;

inline Bytes to_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
inline std::string to_string(const Bytes& b) { return std::string(b.begin(), b.end()); }

inline Bytes concat(const Bytes& a, const Bytes& b) {
    Bytes out(a);
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// 64 bit number -> 8 bytes, big endian (used for sequence numbers)
inline Bytes u64_be(uint64_t x) {
    Bytes out(8);
    for (int i = 7; i >= 0; i--) { out[i] = x & 0xff; x >>= 8; }
    return out;
}

inline std::string to_hex(const Bytes& b) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t c : b) { s += d[c >> 4]; s += d[c & 15]; }
    return s;
}

inline Bytes from_hex(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::runtime_error("bad hex");
    };
    if (s.size() % 2) throw std::runtime_error("bad hex length");
    Bytes out;
    for (size_t i = 0; i < s.size(); i += 2) out.push_back(val(s[i]) * 16 + val(s[i + 1]));
    return out;
}

// ===== sha256 =====
// our own SHA-256 (FIPS 180-4), no outside crypto libraries

Bytes sha256(const Bytes& data);

// ===== hmac =====
// HMAC-SHA256 (RFC 2104) on top of our sha256

Bytes hmac_sha256(const Bytes& key, const Bytes& msg);

// compares two tags without stopping early, so timing doesn't leak how many bytes matched
bool constant_time_equal(const Bytes& a, const Bytes& b);

// ===== private files =====
// for private keys and other secret stuff. The file gets permissions 600
// (only the owner can read/write it), so other users on the machine can't read it.
// A normal ofstream would make it 644, which anyone can read.
void write_private_file(const std::string& path, const std::string& contents);
void append_private_file(const std::string& path, const std::string& contents);

// ===== rng =====
// our own random number generator (hash based DRBG)

// Returns n random bytes. Thread safe (server handles clients on separate threads).
Bytes random_bytes(size_t n);

// ===== cipher =====
// the spot where our symmetric cipher plugs into the channel
//
// The channel doesn't care which cipher we use, it just calls encrypt/decrypt.
// make_cipher() returns our AES-256 (CBC, random IV), see aes.h

class Cipher {
public:
    virtual ~Cipher() = default;
    virtual Bytes encrypt(const Bytes& plaintext) = 0;
    virtual Bytes decrypt(const Bytes& ciphertext) = 0;
};

// key is 32 bytes coming from the key derivation in the channel section of ssh.cpp.
// AES-256 uses all 32 bytes.
std::unique_ptr<Cipher> make_cipher(const Bytes& key);
