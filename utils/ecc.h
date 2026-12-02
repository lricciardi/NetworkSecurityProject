#pragma once
#include <gmpxx.h>
#include <string>
#include "utils.h"

// ===== ecc =====
// elliptic curve math on the NIST P-256 curve
//
//     y^2 = x^3 - 3x + b  (mod p)
//
// GMP (mpz_class) is only used for big number arithmetic: +, *, mod, inverse.
// The curve math, ECDH and ECDSA are all our own code.

struct EccError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

struct Point {
    mpz_class x, y;
    bool infinity = false;  // the "point at infinity", works like zero for point addition
};

struct EccKeyPair {
    mpz_class priv;  // random number d, 1 <= d < n
    Point pub;       // d * G
};

const Point& curve_G();      // the generator point
const mpz_class& curve_n();  // order of G (how many multiples of G there are)

// Bytes --> point on curve. Useful to get second generator
// in pkc.h with unknown relation to curve_G
Point bytes_to_curve(const Bytes& b);

bool on_curve(const Point& P);
Point point_add(const Point& P, const Point& Q);
Point scalar_mult(const mpz_class& k, const Point& P);

EccKeyPair ecc_generate_keypair();

mpz_class bytes_to_int(const Bytes& b);
Bytes int_to_bytes(const mpz_class& x, size_t len);
Bytes encode_point(const Point& P);  // 65 bytes: 0x04 || x || y
Point decode_point(const Bytes& b);  // throws EccError if it's not a real point on the curve

// ECDSA with SHA-256 (this is our PKC based digital signature). signature = r || s, 64 bytes
Bytes ecdsa_sign(const mpz_class& priv, const Bytes& msg);
bool ecdsa_verify(const Point& pub, const Bytes& msg, const Bytes& sig);

// the bank's long term key is saved as hex in text files
void save_private_key(const std::string& path, const EccKeyPair& kp);
EccKeyPair load_private_key(const std::string& path);
void save_public_key(const std::string& path, const Point& pub);
Point load_public_key(const std::string& path);
