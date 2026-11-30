// channel.h - secure channel used for all banking messages after the handshake
//
// What one record looks like on the wire:
//     frame = ciphertext || HMAC-SHA256(mac_key, seq || ciphertext)
// where seq is a 64 bit counter that each side keeps for each direction.
// The counter is NOT sent, both sides just know it. So if an attacker replays,
// drops, or reorders a record, the receiver computes the MAC with the wrong seq and rejects it.
//
// Encrypt-then-MAC: we check the MAC before we even try to decrypt.
#pragma once
#include "cipher.h"
#include "protocol.h"
#include <memory>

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
