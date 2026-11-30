// protocol.h - banking message format
//
// A message is a list of key=value pairs, one per line, e.g.
//     op=WITHDRAW
//     amount=2000
// Money is always sent as an integer number of CENTS so we never deal with
// floating point rounding.
#pragma once
#include "common.h"
#include <map>

struct Message {
    std::map<std::string, std::string> fields;

    void set(const std::string& k, const std::string& v) { fields[k] = v; }
    std::string get(const std::string& k) const {
        auto it = fields.find(k);
        return it == fields.end() ? "" : it->second;
    }
    bool has(const std::string& k) const { return fields.count(k) > 0; }

    Bytes encode() const;
    static Message decode(const Bytes& data);  // throws on bad format
};

// request ops (ATM -> bank)
namespace Op {
const std::string LOGIN = "LOGIN";        // account, pin
const std::string BALANCE = "BALANCE";
const std::string DEPOSIT = "DEPOSIT";    // amount (cents)
const std::string WITHDRAW = "WITHDRAW";  // amount (cents)
const std::string LOGOUT = "LOGOUT";
}  // namespace Op

// response status (bank -> ATM)
const std::string STATUS_OK = "OK";
const std::string STATUS_ERROR = "ERROR";

// "12.50" -> 1250. returns false if the text isn't a valid positive amount
bool parse_dollars(const std::string& text, int64_t& cents);
// 1250 -> "$12.50"
std::string format_cents(int64_t cents);
// strict parse of a non-negative integer, used on the server side
bool parse_int(const std::string& s, int64_t& out);
