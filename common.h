// common.h - small shared helpers used everywhere
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <stdexcept>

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
