// channel.cpp
#include "channel.h"
#include "hmac.h"
#include "net.h"
#include "sha256.h"

static const size_t TAG_LEN = 32;

// key derivation: each key = SHA256(master || label).
// 4 different keys so the two directions never share a key, and the
// encryption key is never the same as the MAC key.
static Bytes derive(const Bytes& master, const std::string& label) {
    return sha256(concat(master, to_bytes(label)));
}

SecureChannel::SecureChannel(int fd, const Bytes& master, bool is_client) : fd_(fd) {
    std::string out_dir = is_client ? "client->server" : "server->client";
    std::string in_dir = is_client ? "server->client" : "client->server";
    send_cipher_ = make_cipher(derive(master, "enc " + out_dir));
    recv_cipher_ = make_cipher(derive(master, "enc " + in_dir));
    send_mac_key_ = derive(master, "mac " + out_dir);
    recv_mac_key_ = derive(master, "mac " + in_dir);
}

Bytes SecureChannel::seal(const Message& m) {
    Bytes ct = send_cipher_->encrypt(m.encode());
    Bytes tag = hmac_sha256(send_mac_key_, concat(u64_be(send_seq_), ct));
    send_seq_++;
    return concat(ct, tag);
}

void SecureChannel::send(const Message& m) { send_frame(fd_, seal(m)); }

Message SecureChannel::recv() {
    Bytes frame = recv_frame(fd_);
    if (frame.size() < TAG_LEN) throw ChannelError("record too short");

    Bytes ct(frame.begin(), frame.end() - TAG_LEN);
    Bytes tag(frame.end() - TAG_LEN, frame.end());
    Bytes expected = hmac_sha256(recv_mac_key_, concat(u64_be(recv_seq_), ct));
    if (!constant_time_equal(tag, expected))
        throw ChannelError("MAC check failed (tampered, replayed or out of order)");
    recv_seq_++;

    return Message::decode(recv_cipher_->decrypt(ct));
}
