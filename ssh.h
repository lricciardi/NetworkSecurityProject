#pragma once
#include <map>
#include <memory>
#include "utils.h"

// ----------------------------------------------------------------------------
// net: socket helpers + length prefixed framing
//
// TCP is a byte stream, so we need to know where one message ends.
// Every frame on the wire is: [4 byte length, big endian][that many bytes]

struct NetError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

const uint32_t MAX_FRAME = 64 * 1024;  // refuse anything bigger so nobody can make us allocate 4GB

void send_frame(int fd, const Bytes& data);
Bytes recv_frame(int fd);

int connect_to(const std::string& host, int port);
int listen_on(int port);

// ----------------------------------------------------------------------------
// protocol: banking message format
//
// A message is a list of key=value pairs, one per line, e.g.
//     op=WITHDRAW
//     amount=2000
// Money is always sent as an integer number of CENTS so we never deal with
// floating point rounding.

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

// ----------------------------------------------------------------------------
// handshake: negotiates the shared master secret for a session
//
// Both functions return the same 32 byte master secret on each side.
// the channel code turns that into the actual encryption and MAC keys.
//
// TODO(team): the handshake in ssh.cpp is a STUB. It sends random nonces in the clear
// and hashes them, so anyone watching the wire can compute the secret.
// Replace the insides with the real ECC key exchange (ECDH) + signature check on the
// server's public key. As long as both sides end up with the same 32 bytes,
// the banking code doesn't need to change.

Bytes client_handshake(int fd);
Bytes server_handshake(int fd);

// ----------------------------------------------------------------------------
// channel: secure channel used for all banking messages after the handshake
//
// What one record looks like on the wire:
//     frame = ciphertext || HMAC-SHA256(mac_key, seq || ciphertext)
// where seq is a 64 bit counter that each side keeps for each direction.
// The counter is NOT sent, both sides just know it. So if an attacker replays,
// drops, or reorders a record, the receiver computes the MAC with the wrong seq and rejects it.
//
// Encrypt-then-MAC: we check the MAC before we even try to decrypt.

struct ChannelError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

class SecureChannel {
public:
    SecureChannel(int fd, const Bytes& master_secret, bool is_client);

    void send(const Message& m);
    Message recv();

    // seal() builds the frame without sending it. Used by send(), and by the tests
    // to tamper with / replay frames on purpose.
    Bytes seal(const Message& m);
    int fd() const { return fd_; }

private:
    int fd_;
    std::unique_ptr<Cipher> send_cipher_, recv_cipher_;
    Bytes send_mac_key_, recv_mac_key_;
    uint64_t send_seq_ = 0, recv_seq_ = 0;
};
