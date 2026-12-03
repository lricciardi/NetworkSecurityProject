#include <chrono>
#include <fstream>
#include <mutex>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "utils.h"
#include "aes.h"

// ===== sha256 =====
// SHA-256 written from the FIPS 180-4 spec

namespace {

const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

}  // namespace

Bytes sha256(const Bytes& data) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    // padding: append 0x80, then zeros until length = 56 mod 64, then the bit length
    Bytes msg = data;
    uint64_t bitlen = (uint64_t)data.size() * 8;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    for (int i = 7; i >= 0; i--) msg.push_back((bitlen >> (i * 8)) & 0xff);

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t)msg[off + 4 * i] << 24) | ((uint32_t)msg[off + 4 * i + 1] << 16) |
                   ((uint32_t)msg[off + 4 * i + 2] << 8) | (uint32_t)msg[off + 4 * i + 3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    Bytes out(32);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = h[i] >> 24;
        out[4 * i + 1] = h[i] >> 16;
        out[4 * i + 2] = h[i] >> 8;
        out[4 * i + 3] = h[i];
    }
    return out;
}

// ===== hmac =====
// HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))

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

// ===== private files =====

static void write_with_mode_600(const std::string& path, const std::string& contents, int flags) {
    int fd = open(path.c_str(), flags | O_WRONLY | O_CREAT, 0600);
    if (fd < 0) throw std::runtime_error("could not write " + path);
    // if the file already existed with looser permissions, open() doesn't change them, so fix them
    fchmod(fd, 0600);
    size_t done = 0;
    while (done < contents.size()) {
        ssize_t n = write(fd, contents.data() + done, contents.size() - done);
        if (n <= 0) {
            close(fd);
            throw std::runtime_error("could not write " + path);
        }
        done += n;
    }
    close(fd);
    // set it again by name too, some file systems (like the Windows drive in WSL)
    // ignore fchmod on an open file but do respect chmod
    chmod(path.c_str(), 0600);
}

void write_private_file(const std::string& path, const std::string& contents) {
    write_with_mode_600(path, contents, O_TRUNC);
}

void append_private_file(const std::string& path, const std::string& contents) {
    write_with_mode_600(path, contents, O_APPEND);
}

// ===== rng =====
// hash based DRBG built on our SHA-256.
//
// state is a 32 byte secret. To make output we hash (state || counter) over and over.
// After every request we replace the state with H(state || "next") so if someone
// steals the state later they can't go backwards and get old outputs (old session keys).
//
// Seed comes from /dev/urandom + the time + pid. The seed is just entropy input,
// the generator itself is ours.

namespace {

std::mutex rng_mutex;
Bytes state;
uint64_t counter = 0;
bool seeded = false;

void seed_rng() {
    Bytes seed(32, 0);
    std::ifstream f("/dev/urandom", std::ios::binary);
    if (f) f.read(reinterpret_cast<char*>(seed.data()), seed.size());

    auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    seed = concat(seed, u64_be((uint64_t)now));
    seed = concat(seed, u64_be((uint64_t)getpid()));
    state = sha256(seed);
    seeded = true;
}

}  // namespace

Bytes random_bytes(size_t n) {
    std::lock_guard<std::mutex> lock(rng_mutex);
    if (!seeded) seed_rng();

    Bytes out;
    while (out.size() < n) {
        counter++;
        Bytes block = sha256(concat(state, u64_be(counter)));
        out.insert(out.end(), block.begin(), block.end());
    }
    out.resize(n);
    state = sha256(concat(state, to_bytes("next")));  // move state forward
    return out;
}

// ===== cipher =====
// the symmetric cipher the secure channel uses

std::unique_ptr<Cipher> make_cipher(const Bytes& key) {
    // AES-256 in CBC mode with a random IV per message (see aes.cpp).
    // key is the 32 byte key from the handshake's key derivation
    return std::make_unique<AES>(key);
}
