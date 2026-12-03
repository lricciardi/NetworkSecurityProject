#include <fstream>
#include "ecc.h"

// ===== ecc =====
// P-256 curve math, ECDSA, key files

namespace {

// curve constants straight from the NIST spec (FIPS 186-4, D.1.2.3)
const mpz_class P256_P("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
const mpz_class P256_A(-3);
const mpz_class P256_B("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
const mpz_class P256_N("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
const mpz_class P256_GX("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16);
const mpz_class P256_GY("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16);

// C++ % can give a negative answer, so fix it up to be 0..m-1
mpz_class mod(const mpz_class& a, const mpz_class& m) {
    mpz_class r = a % m;
    if (r < 0) r += m;
    return r;
}

mpz_class inverse(const mpz_class& a, const mpz_class& m) {
    mpz_class r;
    if (mpz_invert(r.get_mpz_t(), a.get_mpz_t(), m.get_mpz_t()) == 0)
        throw std::runtime_error("no modular inverse");
    return r;
}

// random number in [1, n-1]. if the 32 random bytes are >= n we just try again
mpz_class random_scalar() {
    while (true) {
        mpz_class d = bytes_to_int(random_bytes(32));
        if (d >= 1 && d < P256_N) return d;
    }
}

}  // namespace

const Point& curve_G() {
    static const Point G{P256_GX, P256_GY, false};
    return G;
}

const mpz_class& curve_n() { return P256_N; }

bool on_curve(const Point& P) {
    if (P.infinity) return true;
    if (P.x < 0 || P.x >= P256_P || P.y < 0 || P.y >= P256_P) return false;
    mpz_class lhs = mod(P.y * P.y, P256_P);
    mpz_class rhs = mod(P.x * P.x * P.x + P256_A * P.x + P256_B, P256_P);
    return lhs == rhs;
}

// Bytes --> point on curve. Useful to get second generator
// in pkc.h with unknown relation to curve_G
Point bytes_to_curve(const Bytes& b) {
    // Hash the bytes + a counter via sha256, get x coordinate from hash, then
    // find y such that it is on the curve. Iteratively gets x, y
    // until it gets valid point on curve and returns it (or gives up
    // after 1000 tries, though this is unlikely)
    // 
    // For finding y:
    // P-256 has p = 3 (mod 4). Via Fermat's little theorem
    // (y^2)^(p-1) = 1 (mod p). So the square root y^((p-1)/2) = +-1.
    // Note (y^2)^((p+1)/4) = y * y^((p-1)/2) = +-y
    // Above can be used to find y (if square root exists)

    const mpz_class exponent = (P256_P + 1) / 4;

    for (int i = 0; i < 1000; i++) {
        // we use u64_be to get fixed-length append to b
        // this ensures different input/i produce different hashes
        Bytes input = concat(b, u64_be(i));
        Bytes hash = sha256(input);

        // make sure valid x coordinate (skip if not)
        // we choose not to do x = x mod p as this introduces
        // slight bias in x values
        mpz_class x = bytes_to_int(hash);
        if (x >= P256_P) {
            continue;
        }

        mpz_class y_squared = mod(
            x * x * x + P256_A * x + P256_B,
            P256_P
        );

        // try to find y
        mpz_class y;
        mpz_powm(
            y.get_mpz_t(),
            y_squared.get_mpz_t(),
            exponent.get_mpz_t(),
            P256_P.get_mpz_t()
        );

        // not every x corresponds to curve point,
        // verify this y is valid
        if (mod(y*y, P256_P) != y_squared) {
            continue;
        }
        Point P{x, y, false};
        if (on_curve(P)) {
            return P;
        }
    }
    throw EccError("Failed to find point");
}

// the usual chord-and-tangent rule from class
Point point_add(const Point& P, const Point& Q) {
    if (P.infinity) return Q;
    if (Q.infinity) return P;

    mpz_class lambda;
    if (P.x == Q.x) {
        // P + (-P) = infinity (this also covers doubling a point with y = 0)
        if (mod(P.y + Q.y, P256_P) == 0) return Point{0, 0, true};
        // doubling: slope of the tangent line
        lambda = mod((3 * P.x * P.x + P256_A) * inverse(mod(2 * P.y, P256_P), P256_P), P256_P);
    } else {
        // adding two different points: slope of the line through them
        lambda = mod((Q.y - P.y) * inverse(mod(Q.x - P.x, P256_P), P256_P), P256_P);
    }
    Point R;
    R.x = mod(lambda * lambda - P.x - Q.x, P256_P);
    R.y = mod(lambda * (P.x - R.x) - P.y, P256_P);
    return R;
}

// double-and-add, going through the bits of k from the top.
// note: this isn't constant time (it does an extra add on 1 bits), which a real
// implementation would fix to stop timing attacks. fine for this project.
Point scalar_mult(const mpz_class& k, const Point& P) {
    Point R{0, 0, true};
    if (k <= 0) return R;
    size_t bits = mpz_sizeinbase(k.get_mpz_t(), 2);
    for (size_t i = bits; i-- > 0;) {
        R = point_add(R, R);
        if (mpz_tstbit(k.get_mpz_t(), i)) R = point_add(R, P);
    }
    return R;
}

EccKeyPair ecc_generate_keypair() {
    EccKeyPair kp;
    kp.priv = random_scalar();
    kp.pub = scalar_mult(kp.priv, curve_G());
    return kp;
}

mpz_class bytes_to_int(const Bytes& b) {
    mpz_class r = 0;
    if (!b.empty()) mpz_import(r.get_mpz_t(), b.size(), 1, 1, 1, 0, b.data());
    return r;
}

Bytes int_to_bytes(const mpz_class& x, size_t len) {
    if (x < 0 || mpz_sizeinbase(x.get_mpz_t(), 256) > len) throw std::runtime_error("number too big");
    Bytes out(len, 0);
    size_t count = 0;
    Bytes tmp(len, 0);
    mpz_export(tmp.data(), &count, 1, 1, 1, 0, x.get_mpz_t());
    // mpz_export writes the minimum number of bytes, so shift it to the right end
    for (size_t i = 0; i < count; i++) out[len - count + i] = tmp[i];
    return out;
}

Bytes encode_point(const Point& P) {
    if (!on_curve(P)) {
        throw EccError("point not on curve");
    }
    if (P.infinity) {
        // SEC 1 encoding for point at infinity
        return Bytes{0x00};
    }
    Bytes out{0x04};
    out = concat(out, int_to_bytes(P.x, 32));
    return concat(out, int_to_bytes(P.y, 32));
}

Point decode_point(const Bytes& b) {
    // check for point at infinity
    if (b.size() == 1 && b[0] == 0x00) {
        return Point{0, 0, true};
    }
    // otherwise must be in uncompressed point format
    if (b.size() != 65 || b[0] != 0x04) throw EccError("bad point encoding");
    Point P;
    P.x = bytes_to_int(Bytes(b.begin() + 1, b.begin() + 33));
    P.y = bytes_to_int(Bytes(b.begin() + 33, b.end()));
    // really important: if we don't check this, an attacker can send a point on a
    // different (weak) curve and learn our secret key bit by bit (invalid curve attack)
    if (!on_curve(P)) throw EccError("point is not on the curve");
    return P;
}

Bytes ecdsa_sign(const mpz_class& priv, const Bytes& msg) {
    Bytes h = sha256(msg);
    mpz_class z = bytes_to_int(h);
    Bytes x = int_to_bytes(priv, 32);
    while (true) {
        // k must never repeat or leak, or the private key can be solved for:
        //     d = (s*k - h) * r^-1 mod n
        // so we use a "hedged" nonce: k = HMAC(private key, H(m) || random).
        // even if our RNG was broken, k still depends on the secret key and the message.
        mpz_class k = bytes_to_int(hmac_sha256(x, concat(h, random_bytes(32))));
        if (k < 1 || k >= P256_N) continue;
        mpz_class r = mod(scalar_mult(k, curve_G()).x, P256_N);
        if (r == 0) continue;
        mpz_class s = mod(inverse(k, P256_N) * (z + r * priv), P256_N);
        if (s == 0) continue;
        return concat(int_to_bytes(r, 32), int_to_bytes(s, 32));
    }
}

bool ecdsa_verify(const Point& pub, const Bytes& msg, const Bytes& sig) {
    if (sig.size() != 64 || pub.infinity || !on_curve(pub)) return false;
    mpz_class r = bytes_to_int(Bytes(sig.begin(), sig.begin() + 32));
    mpz_class s = bytes_to_int(Bytes(sig.begin() + 32, sig.end()));
    if (r < 1 || r >= P256_N || s < 1 || s >= P256_N) return false;

    mpz_class z = bytes_to_int(sha256(msg));
    mpz_class w = inverse(s, P256_N);
    mpz_class u1 = mod(z * w, P256_N);
    mpz_class u2 = mod(r * w, P256_N);
    Point X = point_add(scalar_mult(u1, curve_G()), scalar_mult(u2, pub));
    if (X.infinity) return false;
    return mod(X.x, P256_N) == r;
}

static std::string read_first_line(const std::string& path) {
    std::ifstream f(path);
    std::string line;
    if (!f || !std::getline(f, line)) throw std::runtime_error("could not read " + path);
    return line;
}

void save_private_key(const std::string& path, const EccKeyPair& kp) {
    write_private_file(path, to_hex(int_to_bytes(kp.priv, 32)) + "\n");
}

EccKeyPair load_private_key(const std::string& path) {
    EccKeyPair kp;
    kp.priv = bytes_to_int(from_hex(read_first_line(path)));
    if (kp.priv < 1 || kp.priv >= P256_N) throw std::runtime_error("bad private key in " + path);
    kp.pub = scalar_mult(kp.priv, curve_G());
    return kp;
}

void save_public_key(const std::string& path, const Point& pub) {
    std::ofstream(path) << to_hex(encode_point(pub)) << "\n";
}

Point load_public_key(const std::string& path) {
    return decode_point(from_hex(read_first_line(path)));
}
