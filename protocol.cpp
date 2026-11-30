// protocol.cpp
#include "protocol.h"
#include <cctype>

Bytes Message::encode() const {
    std::string out;
    for (auto& kv : fields) {
        // keys can't have '=' or newlines, values can't have newlines, or decode breaks
        if (kv.first.empty() || kv.first.find_first_of("=\n") != std::string::npos ||
            kv.second.find('\n') != std::string::npos)
            throw std::runtime_error("bad message field");
        out += kv.first + "=" + kv.second + "\n";
    }
    return to_bytes(out);
}

Message Message::decode(const Bytes& data) {
    Message m;
    std::string s = to_string(data);
    size_t pos = 0;
    while (pos < s.size()) {
        size_t end = s.find('\n', pos);
        if (end == std::string::npos) throw std::runtime_error("message missing newline");
        std::string line = s.substr(pos, end - pos);
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) throw std::runtime_error("bad message line");
        std::string key = line.substr(0, eq);
        if (m.fields.count(key)) throw std::runtime_error("duplicate key");
        m.fields[key] = line.substr(eq + 1);
        pos = end + 1;
    }
    return m;
}

bool parse_int(const std::string& s, int64_t& out) {
    if (s.empty() || s.size() > 15) return false;  // 15 digits is way more than any balance
    out = 0;
    for (char c : s) {
        if (!isdigit((unsigned char)c)) return false;
        out = out * 10 + (c - '0');
    }
    return true;
}

bool parse_dollars(const std::string& text, int64_t& cents) {
    size_t dot = text.find('.');
    std::string whole = text.substr(0, dot);
    std::string frac = dot == std::string::npos ? "" : text.substr(dot + 1);
    if (frac.size() > 2) return false;  // no fractions of a cent
    while (frac.size() < 2) frac += '0';

    int64_t w, f;
    if (whole.empty()) whole = "0";
    if (!parse_int(whole, w) || !parse_int(frac, f)) return false;
    if (w > 1000000000) return false;  // sanity limit
    cents = w * 100 + f;
    return cents > 0;
}

std::string format_cents(int64_t cents) {
    std::string sign = cents < 0 ? "-" : "";
    if (cents < 0) cents = -cents;
    std::string c = std::to_string(cents % 100);
    if (c.size() < 2) c = "0" + c;
    return sign + "$" + std::to_string(cents / 100) + "." + c;
}
